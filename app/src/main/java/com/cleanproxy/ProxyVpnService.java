package com.cleanproxy;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.Set;

import hev.htproxy.TProxyService;

/**
 * Android VpnService front-end.
 *
 * Packet transport is performed in-process by the MIT-licensed
 * hev-socks5-tunnel (mitmproxy-free tun2socks): it accepts raw IP packets from
 * the local TUN device and carries TCP/UDP through SOCKS5. For HTTP and HTTPS
 * proxy modes a loopback-only, authenticated SOCKS5 bridge converts each
 * CONNECT to HTTP CONNECT (optionally inside verified TLS) to the user's VPS.
 *
 * There is no VPN server, account, license check, analytics or remote logging
 * in this application. The only configured proxy is the one entered by the user.
 */
public final class ProxyVpnService extends VpnService {
    public static final String ACTION_START = "com.cleanproxy.action.START";
    public static final String ACTION_STOP = "com.cleanproxy.action.STOP";

    private static final String CHANNEL_ID = "cleanproxy_vpn";
    private static final int NOTIFICATION_ID = 1001;
    private static final String NOTIFICATION_TITLE = "CleanProxy";

    private static final String TUN_IPV4 = "198.18.0.1";
    private static final String TUN_IPV6 = "fc00::1";
    private static final String MAPPED_DNS = "198.18.0.2";
    private static final String MAPPED_DNS_NETWORK = "100.64.0.0";
    private static final String MAPPED_DNS_MASK = "255.192.0.0";
    private static final int MTU = 8500;
    private static final int UPSTREAM_CONNECT_TIMEOUT_MS = 4500;

    private ParcelFileDescriptor tunFd;
    private LocalSocks5Server localBridge;
    private boolean startForegroundDone;

    @Override
    public void onCreate() {
        super.onCreate();
        createNotificationChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            stopTunnel();
            return START_NOT_STICKY;
        }
        if (ACTION_START.equals(action)) {
            startAsForeground("Подготовка VPN…");
            if (tunFd == null) {
                startTunnel();
            }
            return START_NOT_STICKY;
        }
        return START_NOT_STICKY;
    }

    private void startAsForeground(String text) {
        Notification n = buildNotification(text);
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, n,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIFICATION_ID, n);
        }
        startForegroundDone = true;
    }

    private void updateNotification(String text) {
        if (!startForegroundDone) {
            return;
        }
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm != null) {
            nm.notify(NOTIFICATION_ID, buildNotification(text));
        }
    }

    private Notification buildNotification(String text) {
        Intent open = new Intent(this, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent openPi = PendingIntent.getActivity(
                this, 0, open, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Intent stop = new Intent(this, ProxyVpnService.class).setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(
                this, 1, stop, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        return new Notification.Builder(this, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_stat_proxy)
                .setContentTitle(NOTIFICATION_TITLE)
                .setContentText(text)
                .setContentIntent(openPi)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setShowWhen(false)
                .setCategory(Notification.CATEGORY_SERVICE)
                .addAction(R.drawable.ic_stat_proxy, "Отключить", stopPi)
                .build();
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT < 26) {
            return;
        }
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm == null) {
            return;
        }
        NotificationChannel channel = new NotificationChannel(
                CHANNEL_ID, "Состояние VPN", NotificationManager.IMPORTANCE_LOW);
        channel.setDescription("Уведомление о работе CleanProxy");
        channel.setShowBadge(false);
        channel.setSound(null, null);
        nm.createNotificationChannel(channel);
    }

    private void startTunnel() {
        ProxyConfig cfg = ProxyConfig.load(this);
        String error = cfg.validate();
        if (error != null) {
            fail(error);
            return;
        }

        // Do not bring up a full-device TUN when the user's upstream proxy is
        // unreachable. Without this check android would route every selected
        // app into a black hole until the user notices and stops the VPN.
        try {
            preflightUpstream(cfg.host, cfg.port);
        } catch (UnknownHostException e) {
            fail("Не удалось найти адрес прокси. VPN не включён.");
            return;
        } catch (SocketTimeoutException e) {
            fail("Прокси не отвечает (тайм-аут). VPN не включён, чтобы не оставить телефон без сети.");
            return;
        } catch (IOException | RuntimeException e) {
            fail("Не удалось подключиться к прокси. VPN не включён. Проверьте адрес, порт и доступность сервера.");
            return;
        }

        String hevHost;
        int hevPort;
        String hevUser;
        String hevPassword;

        try {
            if (ProxyConfig.TYPE_SOCKS5.equals(cfg.type)) {
                // hev takes a numeric upstream address. Resolve the VPS name
                // once while the app itself is outside the VPN.
                InetAddress chosen = resolveUpstream(cfg.host);
                hevHost = chosen.getHostAddress();
                hevPort = cfg.port;
                hevUser = cfg.username;
                hevPassword = cfg.password;
            } else {
                // A per-run random credential protects the loopback bridge from
                // other apps on the same device. It never leaves the process.
                String localUser = randomToken();
                String localPassword = randomToken();
                LocalSocks5Server bridge = new LocalSocks5Server(
                        cfg.host, cfg.port, cfg.username, cfg.password,
                        ProxyConfig.TYPE_HTTPS.equals(cfg.type),
                        localUser, localPassword);
                bridge.start();
                localBridge = bridge;
                hevHost = "127.0.0.1";
                hevPort = bridge.getPort();
                hevUser = localUser;
                hevPassword = localPassword;
            }
        } catch (Exception e) {
            cleanupTunnel();
            fail("Не удалось подготовить прокси. Проверьте адрес сервера и повторите.");
            return;
        }

        try {
            VpnService.Builder builder = new VpnService.Builder();
            builder.setSession("CleanProxy")
                    .setMtu(MTU)
                    .setBlocking(false)
                    .addAddress(TUN_IPV4, 32)
                    .addAddress(TUN_IPV6, 128)
                    .addRoute("0.0.0.0", 0)
                    .addRoute("::", 0)
                    .addDnsServer(MAPPED_DNS);

            String self = getPackageName();
            boolean includeOnly = ProxyConfig.MODE_ONLY.equals(cfg.mode);
            Set<String> selected = cfg.selectedPackages;
            if (includeOnly) {
                int allowedCount = 0;
                for (String pkg : selected) {
                    if (self.equals(pkg)) {
                        continue;
                    }
                    try {
                        builder.addAllowedApplication(pkg);
                        allowedCount++;
                    } catch (PackageManager.NameNotFoundException ignored) {
                        // App was uninstalled after selection.
                    }
                }
                if (allowedCount == 0) {
                    cleanupTunnel();
                    fail("Выбранные приложения не найдены. Выберите установленные приложения.");
                    return;
                }
            } else {
                for (String pkg : selected) {
                    if (self.equals(pkg)) {
                        continue;
                    }
                    try {
                        builder.addDisallowedApplication(pkg);
                    } catch (PackageManager.NameNotFoundException ignored) {
                    }
                }
                // In allow-list mode the self package is simply absent from the
                // allow list. Android forbids mixing addAllowedApplication and
                // addDisallowedApplication; in deny-list mode explicitly exclude
                // self so the upstream tunnel can never recurse into its own TUN.
                try {
                    builder.addDisallowedApplication(self);
                } catch (PackageManager.NameNotFoundException ignored) {
                }
            }

            tunFd = builder.establish();
            if (tunFd == null) {
                cleanupTunnel();
                fail("Android не разрешил создать VPN. Подтвердите запрос VPN при включении.");
                return;
            }

            String configText = buildHevConfig(hevHost, hevPort, hevUser, hevPassword);
            File cfgFile = new File(getCacheDir(), "hev-session.conf");
            boolean started;
            try {
                FileOutputStream fos = new FileOutputStream(cfgFile, false);
                try {
                    fos.write(configText.getBytes(StandardCharsets.UTF_8));
                    fos.flush();
                } finally {
                    fos.close();
                }
                // hev parses the document synchronously; remove credentials
                // immediately even if the start call reports an error.
                started = TProxyService.TProxyStartService(
                        cfgFile.getAbsolutePath(), tunFd.getFd());
            } finally {
                //noinspection ResultOfMethodCallIgnored
                cfgFile.delete();
            }
            if (!started) {
                cleanupTunnel();
                fail("Не удалось запустить туннель. Проверьте параметры прокси и повторите.");
                return;
            }

            ProxyConfig.setRuntime(this, true, "");
            updateNotification("VPN включён: " + cfg.typeLabel() + " " + cfg.host + ":" + cfg.port);
        } catch (Throwable e) {
            cleanupTunnel();
            fail("Ошибка запуска VPN. Проверьте настройки и повторите.");
        }
    }

    /**
     * mapdns keeps DNS names on the VPS side: hev intercepts queries addressed
     * to MAPPED_DNS and emits SOCKS5 CONNECT requests carrying the domain name.
     * A SOCKS5 VPS resolves the name itself; in HTTP/HTTPS mode the bridge sends
     * CONNECT domain:port to the VPS proxy. No Google DNS is hard-coded.
     */
    private String buildHevConfig(String host, int port, String username, String password) {
        StringBuilder b = new StringBuilder(768);
        b.append("tunnel:\n")
                .append("  mtu: ").append(MTU).append('\n')
                .append("  ipv4: ").append(TUN_IPV4).append('\n')
                .append("  ipv6: ").append(ProxyConfig.yamlQuote(TUN_IPV6)).append('\n')
                .append("  icmp: 'off'\n")
                .append("misc:\n")
                .append("  log-level: error\n")
                .append("  task-stack-size: 86016\n")
                .append("socks5:\n")
                .append("  address: ").append(ProxyConfig.yamlQuote(host)).append('\n')
                .append("  port: ").append(port).append('\n')
                .append("  domain-address-type: 'unspec'\n")
                .append("  udp: 'udp'\n");
        if (!username.isEmpty() || !password.isEmpty()) {
            b.append("  username: ").append(ProxyConfig.yamlQuote(username)).append('\n')
                    .append("  password: ").append(ProxyConfig.yamlQuote(password)).append('\n');
        }
        b.append("mapdns:\n")
                .append("  address: ").append(MAPPED_DNS).append('\n')
                .append("  port: 53\n")
                .append("  network: ").append(MAPPED_DNS_NETWORK).append('\n')
                .append("  netmask: ").append(MAPPED_DNS_MASK).append('\n')
                .append("  cache-size: 10000\n");
        return b.toString();
    }

    private static InetAddress resolveUpstream(String host) throws Exception {
        InetAddress[] all = InetAddress.getAllByName(ProxyConfig.normalizeHost(host));
        if (all.length == 0) {
            throw new Exception("No address");
        }
        for (InetAddress address : all) {
            if (address instanceof Inet4Address) {
                return address;
            }
        }
        return all[0];
    }

    /**
     * Probe only the reachability of the upstream TCP endpoint. No credentials
     * are sent and no proxy protocol is negotiated here. This runs before
     * VpnService.Builder.establish(), while CleanProxy is still outside VPN.
     */
    private static void preflightUpstream(String host, int port) throws IOException {
        Socket probe = new Socket();
        try {
            probe.connect(new InetSocketAddress(ProxyConfig.normalizeHost(host), port),
                    UPSTREAM_CONNECT_TIMEOUT_MS);
        } finally {
            try {
                probe.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static String randomToken() {
        byte[] bytes = new byte[24];
        new SecureRandom().nextBytes(bytes);
        StringBuilder s = new StringBuilder(64);
        for (byte x : bytes) {
            s.append(String.format(Locale.ROOT, "%02x", x & 0xff));
        }
        return s.toString();
    }

    private void fail(String message) {
        ProxyConfig.setRuntime(this, false, message);
        cleanupTunnel();
        if (startForegroundDone) {
            stopForeground(STOP_FOREGROUND_REMOVE);
            startForegroundDone = false;
        }
        stopSelf();
    }

    private void cleanupTunnel() {
        LocalSocks5Server bridge = localBridge;
        localBridge = null;
        if (bridge != null) {
            try {
                bridge.close();
            } catch (Throwable ignored) {
            }
        }
        if (tunFd != null) {
            try {
                TProxyService.TProxyStopService();
            } catch (Throwable ignored) {
            }
            try {
                tunFd.close();
            } catch (Throwable ignored) {
            }
            tunFd = null;
        }
    }

    private void stopTunnel() {
        cleanupTunnel();
        ProxyConfig.setRuntime(this, false, "");
        if (startForegroundDone) {
            stopForeground(STOP_FOREGROUND_REMOVE);
            startForegroundDone = false;
        }
        stopSelf();
    }

    @Override
    public void onRevoke() {
        stopTunnel();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        boolean wasRunning = tunFd != null;
        cleanupTunnel();
        if (wasRunning) {
            ProxyConfig.setRuntime(this, false, "");
        }
        super.onDestroy();
    }
}
