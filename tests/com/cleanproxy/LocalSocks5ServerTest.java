package com.cleanproxy;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Plain-JVM integration test for the local SOCKS5 -> HTTP CONNECT bridge.
 * It uses a real loopback TCP echo server and a fake HTTP CONNECT proxy.
 */
public final class LocalSocks5ServerTest {
    public static void main(String[] args) throws Exception {
        ServerSocket echo = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"));
        Thread echoThread = new Thread(() -> {
            try (Socket s = echo.accept()) {
                s.setTcpNoDelay(true);
                InputStream in = s.getInputStream();
                OutputStream out = s.getOutputStream();
                byte[] b = new byte[4096];
                int n;
                while ((n = in.read(b)) != -1) {
                    out.write(b, 0, n);
                    out.flush();
                }
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        });
        echoThread.setDaemon(true);
        echoThread.start();
        ServerSocket echoDomain = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"));
        Thread echoDomainThread = new Thread(() -> {
            try (Socket s = echoDomain.accept()) {
                s.setTcpNoDelay(true);
                InputStream in = s.getInputStream();
                OutputStream out = s.getOutputStream();
                byte[] b = new byte[4096];
                int n;
                while ((n = in.read(b)) != -1) {
                    out.write(b, 0, n);
                    out.flush();
                }
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        });
        echoDomainThread.setDaemon(true);
        echoDomainThread.start();

        FakeConnectProxy proxy = new FakeConnectProxy("proxy-user", "proxy-pass", 200);
        proxy.start();
        String localUser = "local-user-123";
        String localPass = "local-pass-456";
        LocalSocks5Server bridge = new LocalSocks5Server(
                "127.0.0.1", proxy.getPort(), "proxy-user", "proxy-pass",
                false, localUser, localPass);
        bridge.start();

        // 1. Authentication is mandatory on the loopback bridge.
        try (Socket s = new Socket("127.0.0.1", bridge.getPort())) {
            s.setSoTimeout(5000);
            DataInputStream in = new DataInputStream(s.getInputStream());
            OutputStream out = s.getOutputStream();
            out.write(new byte[]{5, 1, 2});
            out.flush();
            check(in.readUnsignedByte() == 5, "greeting version");
            check(in.readUnsignedByte() == 2, "auth method selected");
            byte[] u = "wrong-user".getBytes(StandardCharsets.UTF_8);
            byte[] p = "wrong-pass".getBytes(StandardCharsets.UTF_8);
            out.write(1);
            out.write(u.length);
            out.write(u);
            out.write(p.length);
            out.write(p);
            out.flush();
            check(in.readUnsignedByte() == 1, "auth sub-version");
            check(in.readUnsignedByte() == 1, "wrong credentials rejected");
        }

        // 2. Correct auth, SOCKS CONNECT, end-to-end echo through HTTP CONNECT.
        try (Socket s = new Socket("127.0.0.1", bridge.getPort())) {
            s.setSoTimeout(5000);
            DataInputStream in = new DataInputStream(s.getInputStream());
            OutputStream out = s.getOutputStream();
            socksAuth(in, out, localUser, localPass);
            // ATYP=IPv4 carries four binary octets, not printable digits.
            byte[] host = new byte[]{127, 0, 0, 1};
            ByteArrayOutputStream req = new ByteArrayOutputStream();
            req.write(5);
            req.write(1);
            req.write(0);
            req.write(1);
            req.write(host);
            req.write((echo.getLocalPort() >> 8) & 255);
            req.write(echo.getLocalPort() & 255);
            out.write(req.toByteArray());
            out.flush();
            check(in.readUnsignedByte() == 5, "connect reply version");
            check(in.readUnsignedByte() == 0, "connect reply success");
            in.readUnsignedByte();
            in.readUnsignedByte();
            in.readFully(new byte[4]);
            in.readUnsignedShort();

            byte[] payload = "CleanProxy end-to-end echo test".getBytes(StandardCharsets.UTF_8);
            out.write(payload);
            out.flush();
            byte[] answer = new byte[payload.length];
            in.readFully(answer);
            check(java.util.Arrays.equals(payload, answer), "echo payload");
            check(proxy.lastAuthorization.get().equals(
                    "Basic " + Base64.getEncoder().encodeToString(
                            "proxy-user:proxy-pass".getBytes(StandardCharsets.UTF_8))),
                    "upstream Proxy-Authorization");
            check(proxy.lastTarget.get().equals("127.0.0.1:" + echo.getLocalPort()),
                    "CONNECT authority forwarded unchanged");
        }

        // 2b. A mapdns-style domain request (ATYP=DOMAINNAME) reaches the
        // upstream HTTP proxy as CONNECT example.test:port, without local DNS.
        try (Socket s = new Socket("127.0.0.1", bridge.getPort())) {
            s.setSoTimeout(5000);
            DataInputStream in = new DataInputStream(s.getInputStream());
            OutputStream out = s.getOutputStream();
            socksAuth(in, out, localUser, localPass);
            byte[] domain = "example.test".getBytes(StandardCharsets.US_ASCII);
            ByteArrayOutputStream req = new ByteArrayOutputStream();
            req.write(5);
            req.write(1);
            req.write(0);
            req.write(3);
            req.write(domain.length);
            req.write(domain);
            req.write((echoDomain.getLocalPort() >> 8) & 255);
            req.write(echoDomain.getLocalPort() & 255);
            out.write(req.toByteArray());
            out.flush();
            check(in.readUnsignedByte() == 5, "domain connect reply version");
            check(in.readUnsignedByte() == 0, "domain connect success");
            in.readUnsignedByte();
            in.readUnsignedByte();
            in.readFully(new byte[4]);
            in.readUnsignedShort();
            byte[] payload = "domain path through mapdns".getBytes(StandardCharsets.UTF_8);
            out.write(payload);
            out.flush();
            byte[] answer = new byte[payload.length];
            in.readFully(answer);
            check(java.util.Arrays.equals(payload, answer), "domain echo payload");
            check(proxy.lastTarget.get().equals("example.test:" + echoDomain.getLocalPort()),
                    "CONNECT carried the domain, not a local pre-resolution");
        }

        // 3. A 407 reply becomes SOCKS5 "not allowed" (0x02).
        FakeConnectProxy rejecting = new FakeConnectProxy("u", "p", 407);
        rejecting.start();
        LocalSocks5Server rejectedBridge = new LocalSocks5Server(
                "127.0.0.1", rejecting.getPort(), "u", "p", false, "l", "p");
        rejectedBridge.start();
        try (Socket s = new Socket("127.0.0.1", rejectedBridge.getPort())) {
            s.setSoTimeout(5000);
            DataInputStream in = new DataInputStream(s.getInputStream());
            OutputStream out = s.getOutputStream();
            socksAuth(in, out, "l", "p");
            out.write(new byte[]{5, 1, 0, 1, 127, 0, 0, 1, 0, 80});
            out.flush();
            check(in.readUnsignedByte() == 5, "reject version");
            check(in.readUnsignedByte() == 2, "407 mapped to not-allowed");
        }

        // 4. UDP ASSOCIATE is explicitly declined, not silently misrouted.
        try (Socket s = new Socket("127.0.0.1", bridge.getPort())) {
            s.setSoTimeout(5000);
            DataInputStream in = new DataInputStream(s.getInputStream());
            OutputStream out = s.getOutputStream();
            socksAuth(in, out, localUser, localPass);
            out.write(new byte[]{5, 3, 0, 1, 0, 0, 0, 0, 0, 0});
            out.flush();
            check(in.readUnsignedByte() == 5, "udp reply version");
            check(in.readUnsignedByte() == 7, "UDP command not supported");
        }

        bridge.close();
        rejectedBridge.close();
        proxy.close();
        rejecting.close();
        echo.close();
        echoDomain.close();
        System.out.println("PASS: 5 bridge integration scenarios");
    }

    private static void socksAuth(DataInputStream in, OutputStream out,
                                  String user, String pass) throws IOException {
        out.write(new byte[]{5, 1, 2});
        out.flush();
        check(in.readUnsignedByte() == 5, "auth greeting version");
        check(in.readUnsignedByte() == 2, "auth greeting method");
        byte[] u = user.getBytes(StandardCharsets.UTF_8);
        byte[] p = pass.getBytes(StandardCharsets.UTF_8);
        out.write(1);
        out.write(u.length);
        out.write(u);
        out.write(p.length);
        out.write(p);
        out.flush();
        check(in.readUnsignedByte() == 1, "auth reply version");
        check(in.readUnsignedByte() == 0, "auth accepted");
    }

    private static void check(boolean condition, String label) {
        if (!condition) {
            throw new AssertionError("FAILED: " + label);
        }
        System.out.println("ok - " + label);
    }

    private static final class FakeConnectProxy implements AutoCloseable {
        final String expectedUser;
        final String expectedPass;
        final int status;
        final AtomicReference<String> lastAuthorization = new AtomicReference<>("");
        final AtomicReference<String> lastTarget = new AtomicReference<>("");
        final AtomicBoolean running = new AtomicBoolean(true);
        ServerSocket server;
        Thread thread;

        FakeConnectProxy(String user, String pass, int status) {
            this.expectedUser = user;
            this.expectedPass = pass;
            this.status = status;
        }

        void start() throws IOException {
            server = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"));
            thread = new Thread(() -> {
                while (running.get()) {
                    try {
                        Socket client = server.accept();
                        Thread t = new Thread(() -> handle(client));
                        t.setDaemon(true);
                        t.start();
                    } catch (IOException e) {
                        if (!running.get()) {
                            break;
                        }
                    }
                }
            });
            thread.setDaemon(true);
            thread.start();
        }

        int getPort() {
            return server.getLocalPort();
        }

        private void handle(Socket client) {
            Socket target = null;
            try {
                InputStream in = client.getInputStream();
                OutputStream out = client.getOutputStream();
                String header = readHeader(in);
                String[] lines = header.split("\r\n");
                String[] first = lines[0].split(" ");
                check(first[0].equals("CONNECT") && first.length == 3, "proxy got CONNECT");
                lastTarget.set(first[1]);
                String auth = "";
                for (String line : lines) {
                    if (line.toLowerCase().startsWith("proxy-authorization:")) {
                        auth = line.substring(line.indexOf(':') + 1).trim();
                    }
                }
                lastAuthorization.set(auth);
                String expected = "Basic " + Base64.getEncoder().encodeToString(
                        (expectedUser + ":" + expectedPass).getBytes(StandardCharsets.UTF_8));
                if (status != 200 || !auth.equals(expected)) {
                    out.write(("HTTP/1.1 " + (status == 200 ? 407 : status)
                            + " Test\r\nContent-Length: 0\r\n\r\n")
                            .getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    return;
                }
                String[] hostPort = first[1].split(":");
                String connectHost = hostPort[0].equals("example.test")
                        ? "127.0.0.1" : hostPort[0];
                target = new Socket(connectHost, Integer.parseInt(hostPort[1]));
                target.setTcpNoDelay(true);
                out.write("HTTP/1.1 200 Connection established\r\n\r\n"
                        .getBytes(StandardCharsets.US_ASCII));
                out.flush();
                final InputStream tin = target.getInputStream();
                final OutputStream tout = target.getOutputStream();
                final InputStream cin = in;
                final OutputStream cout = out;
                Thread up = new Thread(() -> {
                    try {
                        copy(cin, tout);
                    } catch (IOException ignored) {
                    }
                });
                up.setDaemon(true);
                up.start();
                copy(tin, cout);
            } catch (SocketException ignored) {
                // Expected while shutting the fake proxy down.
            } catch (Throwable e) {
                e.printStackTrace();
            } finally {
                try {
                    if (target != null) target.close();
                } catch (IOException ignored) {
                }
                try {
                    client.close();
                } catch (IOException ignored) {
                }
            }
        }

        private static String readHeader(InputStream in) throws IOException {
            BufferedInputStream bin = new BufferedInputStream(in);
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            int state = 0;
            while (b.size() < 65536) {
                int x = bin.read();
                if (x < 0) throw new IOException("EOF");
                b.write(x);
                state = (x == (state % 2 == 0 ? '\r' : '\n')) ? state + 1 : (x == '\r' ? 1 : 0);
                if (state == 4) return b.toString(StandardCharsets.ISO_8859_1.name());
            }
            throw new IOException("Header too large");
        }

        private static void copy(InputStream in, OutputStream out) throws IOException {
            byte[] b = new byte[8192];
            int n;
            while ((n = in.read(b)) != -1) {
                out.write(b, 0, n);
                out.flush();
            }
            try {
                out.close();
            } catch (IOException ignored) {
            }
        }

        @Override
        public void close() throws IOException {
            running.set(false);
            server.close();
        }
    }
}
