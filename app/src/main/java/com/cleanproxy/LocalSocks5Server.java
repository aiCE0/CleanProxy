package com.cleanproxy;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Loopback-only SOCKS5 endpoint used between hev-socks5-tunnel and an
 * HTTP/HTTPS CONNECT upstream. It deliberately has no Android dependencies and
 * is covered by a plain-JVM integration test.
 *
 * Supported client commands:
 *   - CONNECT (TCP)
 * Every TCP CONNECT is authenticated again to the configured upstream HTTP
 * proxy. For HTTPS proxies the connection to the proxy itself uses TLS and
 * normal hostname/certificate verification.
 *
 * UDP is intentionally not advertised by this bridge: HTTP CONNECT cannot
 * transport arbitrary UDP. DNS is handled before this class by hev mapdns and
 * therefore arrives here as domain-name CONNECT requests.
 */
public final class LocalSocks5Server implements AutoCloseable {
    private static final int CONNECT_TIMEOUT_MS = 20_000;
    private static final int HANDSHAKE_TIMEOUT_MS = 30_000;
    private static final int MAX_HTTP_HEADER = 32 * 1024;

    private final String upstreamHost;
    private final int upstreamPort;
    private final String upstreamUser;
    private final String upstreamPassword;
    private final boolean upstreamTls;
    private final String localUser;
    private final String localPassword;

    private final ExecutorService workers = Executors.newCachedThreadPool(new ThreadFactory() {
        private final AtomicInteger number = new AtomicInteger();

        @Override
        public Thread newThread(Runnable r) {
            Thread t = new Thread(r, "cleanproxy-bridge-" + number.incrementAndGet());
            t.setDaemon(true);
            return t;
        }
    });

    private ServerSocket listener;
    private Thread acceptThread;
    private volatile boolean running;

    public LocalSocks5Server(String upstreamHost, int upstreamPort,
                             String upstreamUser, String upstreamPassword,
                             boolean upstreamTls,
                             String localUser, String localPassword) {
        this.upstreamHost = upstreamHost;
        this.upstreamPort = upstreamPort;
        this.upstreamUser = upstreamUser == null ? "" : upstreamUser;
        this.upstreamPassword = upstreamPassword == null ? "" : upstreamPassword;
        this.upstreamTls = upstreamTls;
        this.localUser = localUser == null ? "" : localUser;
        this.localPassword = localPassword == null ? "" : localPassword;
    }

    /** Binds 127.0.0.1 on an ephemeral port and starts accepting clients. */
    public synchronized void start() throws IOException {
        if (running) {
            return;
        }
        listener = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        listener.setReuseAddress(true);
        running = true;
        acceptThread = new Thread(this::acceptLoop, "cleanproxy-bridge-accept");
        acceptThread.setDaemon(true);
        acceptThread.start();
    }

    public int getPort() {
        ServerSocket s = listener;
        if (s == null) {
            throw new IllegalStateException("Server is not started");
        }
        return s.getLocalPort();
    }

    private void acceptLoop() {
        while (running) {
            try {
                Socket client = listener.accept();
                client.setTcpNoDelay(true);
                workers.execute(() -> handleClient(client));
            } catch (SocketException e) {
                if (running) {
                    // A transient accept error must not kill the VPN silently.
                    continue;
                }
                break;
            } catch (IOException e) {
                if (!running) {
                    break;
                }
            } catch (Throwable ignored) {
                if (!running) {
                    break;
                }
            }
        }
    }

    private void handleClient(Socket client) {
        Socket upstream = null;
        try {
            client.setSoTimeout(HANDSHAKE_TIMEOUT_MS);
            DataInputStream in = new DataInputStream(client.getInputStream());
            OutputStream out = client.getOutputStream();

            // RFC 1928 greeting.
            if (in.readUnsignedByte() != 0x05) {
                return;
            }
            int methodCount = in.readUnsignedByte();
            if (methodCount == 0) {
                return;
            }
            byte[] methods = new byte[methodCount];
            in.readFully(methods);
            boolean authRequired = !localUser.isEmpty();
            int chosen = authRequired ? 0x02 : 0x00;
            boolean offered = false;
            for (byte m : methods) {
                if ((m & 0xff) == chosen) {
                    offered = true;
                    break;
                }
            }
            if (!offered) {
                out.write(new byte[]{0x05, (byte) 0xff});
                out.flush();
                return;
            }
            out.write(new byte[]{0x05, (byte) chosen});
            out.flush();
            if (authRequired) {
                if (!authenticate(in, out)) {
                    return;
                }
            }

            // RFC 1928 request.
            int ver = in.readUnsignedByte();
            int cmd = in.readUnsignedByte();
            int rsv = in.readUnsignedByte();
            if (ver != 0x05 || rsv != 0x00) {
                return;
            }
            int atyp = in.readUnsignedByte();
            String destination;
            if (atyp == 0x01) {
                byte[] a = new byte[4];
                in.readFully(a);
                destination = InetAddress.getByAddress(a).getHostAddress();
            } else if (atyp == 0x04) {
                byte[] a = new byte[16];
                in.readFully(a);
                destination = InetAddress.getByAddress(a).getHostAddress();
            } else if (atyp == 0x03) {
                int len = in.readUnsignedByte();
                if (len == 0) {
                    sendReply(out, 0x01);
                    return;
                }
                byte[] a = new byte[len];
                in.readFully(a);
                destination = new String(a, StandardCharsets.US_ASCII);
                if (destination.indexOf('\r') >= 0 || destination.indexOf('\n') >= 0
                        || destination.indexOf('\0') >= 0) {
                    sendReply(out, 0x01);
                    return;
                }
            } else {
                sendReply(out, 0x08);
                return;
            }
            int destinationPort = in.readUnsignedShort();
            if (cmd != 0x01) {
                // BIND and UDP ASSOCIATE are not supported by an HTTP CONNECT bridge.
                sendReply(out, 0x07);
                return;
            }

            try {
                upstream = openHttpTunnel(destination, destinationPort);
            } catch (ProxyAuthException e) {
                sendReply(out, 0x02);
                return;
            } catch (IOException e) {
                sendReply(out, 0x01);
                return;
            }
            sendReply(out, 0x00);
            client.setSoTimeout(0);
            upstream.setSoTimeout(0);
            client.setTcpNoDelay(true);
            upstream.setTcpNoDelay(true);
            relay(client, upstream);
        } catch (EOFException | SocketException ignored) {
            // Peer disconnected.
        } catch (Throwable ignored) {
            // Never include client payload or credentials in a log message.
            if (Boolean.getBoolean("cleanproxy.debug")) {
                ignored.printStackTrace();
            }
        } finally {
            closeQuietly(upstream);
            closeQuietly(client);
        }
    }

    private boolean authenticate(DataInputStream in, OutputStream out) throws IOException {
        int version = in.readUnsignedByte();
        if (version != 0x01) {
            out.write(new byte[]{0x01, 0x01});
            out.flush();
            return false;
        }
        int ulen = in.readUnsignedByte();
        byte[] user = new byte[ulen];
        in.readFully(user);
        int plen = in.readUnsignedByte();
        byte[] pass = new byte[plen];
        in.readFully(pass);
        boolean ok = MessageDigest.isEqual(user, localUser.getBytes(StandardCharsets.UTF_8))
                && MessageDigest.isEqual(pass, localPassword.getBytes(StandardCharsets.UTF_8));
        out.write(new byte[]{0x01, (byte) (ok ? 0x00 : 0x01)});
        out.flush();
        return ok;
    }

    private static void sendReply(OutputStream out, int code) throws IOException {
        out.write(new byte[]{
                0x05, (byte) code, 0x00, 0x01,
                0x00, 0x00, 0x00, 0x00,
                0x00, 0x00
        });
        out.flush();
    }

    private static final class ProxyAuthException extends IOException {
        ProxyAuthException(String message) {
            super(message);
        }
    }

    /**
     * Opens a TCP tunnel to destination through the configured HTTP CONNECT
     * proxy. Package-private so a JVM integration test can exercise it.
     */
    Socket openHttpTunnel(String destination, int destinationPort) throws IOException {
        if (destination.isEmpty() || destinationPort < 1 || destinationPort > 65535
                || destination.indexOf('\r') >= 0 || destination.indexOf('\n') >= 0
                || destination.indexOf('\0') >= 0) {
            throw new IOException("Invalid CONNECT target");
        }
        Socket raw = new Socket();
        Socket socket = raw;
        boolean success = false;
        try {
            raw.connect(new InetSocketAddress(upstreamHost, upstreamPort), CONNECT_TIMEOUT_MS);
            raw.setSoTimeout(HANDSHAKE_TIMEOUT_MS);
            raw.setTcpNoDelay(true);
            if (upstreamTls) {
                SSLSocket ssl = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault())
                        .createSocket(raw, upstreamHost, upstreamPort, true);
                SSLParameters params = ssl.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                ssl.setSSLParameters(params);
                ssl.startHandshake();
                socket = ssl;
            }
            String authority = formatAuthority(destination, destinationPort);
            StringBuilder req = new StringBuilder();
            req.append("CONNECT ").append(authority).append(" HTTP/1.1\r\n");
            req.append("Host: ").append(authority).append("\r\n");
            req.append("Proxy-Connection: keep-alive\r\n");
            req.append("User-Agent: CleanProxy/1.0\r\n");
            if (!upstreamUser.isEmpty() || !upstreamPassword.isEmpty()) {
                String token = Base64.getEncoder().encodeToString(
                        (upstreamUser + ":" + upstreamPassword).getBytes(StandardCharsets.UTF_8));
                req.append("Proxy-Authorization: Basic ").append(token).append("\r\n");
            }
            req.append("\r\n");
            OutputStream out = socket.getOutputStream();
            out.write(req.toString().getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            String header = readHttpHeader(socket.getInputStream());
            int status = parseStatusCode(header);
            if (status == 407) {
                throw new ProxyAuthException("Upstream proxy requires authentication");
            }
            if (status < 200 || status >= 300) {
                throw new IOException("Upstream CONNECT returned HTTP " + status);
            }
            socket.setSoTimeout(0);
            socket.setTcpNoDelay(true);
            success = true;
            return socket;
        } finally {
            if (!success) {
                closeQuietly(socket);
                closeQuietly(raw);
            }
        }
    }

    private static String formatAuthority(String host, int port) {
        if (host.indexOf(':') >= 0 && !host.startsWith("[")) {
            return "[" + host + "]:" + port;
        }
        return host + ":" + port;
    }

    private static String readHttpHeader(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream(256);
        final byte[] terminator = {'\r', '\n', '\r', '\n'};
        int matched = 0;
        while (buf.size() < MAX_HTTP_HEADER) {
            int b = in.read();
            if (b < 0) {
                throw new EOFException("Upstream proxy closed before CONNECT reply");
            }
            buf.write(b);
            if ((byte) b == terminator[matched]) {
                matched++;
                if (matched == terminator.length) {
                    return new String(buf.toByteArray(), StandardCharsets.ISO_8859_1);
                }
            } else if (b == '\r') {
                matched = 1;
            } else {
                matched = 0;
            }
        }
        throw new IOException("Upstream proxy CONNECT reply is too large");
    }

    private static int parseStatusCode(String header) throws IOException {
        int end = header.indexOf("\r\n");
        String first = end >= 0 ? header.substring(0, end) : header;
        String[] parts = first.split(" ", 3);
        if (parts.length < 2 || !parts[0].startsWith("HTTP/") || parts[1].length() != 3) {
            throw new IOException("Malformed upstream proxy reply");
        }
        try {
            return Integer.parseInt(parts[1]);
        } catch (NumberFormatException e) {
            throw new IOException("Malformed upstream proxy status");
        }
    }

    private static void relay(Socket client, Socket upstream) {
        final boolean[] closed = {false};
        final Object closeLock = new Object();
        Runnable closer = () -> {
            synchronized (closeLock) {
                if (!closed[0]) {
                    closed[0] = true;
                    closeQuietly(client);
                    closeQuietly(upstream);
                }
            }
        };
        Thread upload = new Thread(() -> {
            try {
                copy(client, upstream);
            } catch (IOException e) {
                closer.run();
            }
        }, "cleanproxy-bridge-upload");
        upload.setDaemon(true);
        upload.start();
        try {
            copy(upstream, client);
        } catch (IOException ignored) {
            // The other side or the peer closed the connection.
        } finally {
            closer.run();
        }
    }

    private static void copy(Socket from, Socket to) throws IOException {
        InputStream in = from.getInputStream();
        OutputStream out = to.getOutputStream();
        byte[] buf = new byte[16 * 1024];
        int n;
        while ((n = in.read(buf)) != -1) {
            out.write(buf, 0, n);
            out.flush();
        }
        try {
            to.shutdownOutput();
        } catch (IOException | UnsupportedOperationException ignored) {
            // Some TLS implementations do not implement half-close. The outer
            // relay closes both sockets when the other direction finishes.
        }
    }

    private static void closeQuietly(AutoCloseable c) {
        if (c == null) {
            return;
        }
        try {
            c.close();
        } catch (Exception ignored) {
        }
    }

    @Override
    public synchronized void close() {
        running = false;
        closeQuietly(listener);
        listener = null;
        workers.shutdownNow();
    }
}
