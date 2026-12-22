package com.cleanproxy;

import android.content.Context;
import android.content.SharedPreferences;

import java.security.GeneralSecurityException;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Settings of the standalone CleanProxy client.
 *
 * No component in this app talks to Google Play services, Firebase, an
 * analytics SDK or an update/telemetry endpoint. All preferences stay in the
 * app's private SharedPreferences file (backup is disabled in the manifest).
 */
public final class ProxyConfig {
    public static final String PREFS = "cleanproxy_settings";

    public static final String TYPE_SOCKS5 = "socks5";
    public static final String TYPE_HTTP = "http";
    public static final String TYPE_HTTPS = "https";

    public static final String MODE_ONLY = "only";
    public static final String MODE_EXCEPT = "except";

    public String type = TYPE_SOCKS5;
    public String host = "";
    public int port = 1080;
    public String username = "";
    public String password = "";
    public String mode = MODE_EXCEPT;
    public Set<String> selectedPackages = new HashSet<>();
    public boolean running = false;
    public String lastError = "";

    public static ProxyConfig load(Context context) {
        SharedPreferences sp = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        ProxyConfig c = new ProxyConfig();
        c.type = sp.getString("type", TYPE_SOCKS5);
        if (!TYPE_SOCKS5.equals(c.type) && !TYPE_HTTP.equals(c.type)
                && !TYPE_HTTPS.equals(c.type)) {
            c.type = TYPE_SOCKS5;
        }
        c.host = sp.getString("host", "");
        c.port = sp.getInt("port", 1080);
        c.username = sp.getString("username", "");
        c.mode = MODE_ONLY.equals(sp.getString("mode", MODE_EXCEPT))
                ? MODE_ONLY : MODE_EXCEPT;
        c.selectedPackages = new HashSet<>(
                sp.getStringSet("selected_packages", new HashSet<String>()));
        c.running = sp.getBoolean("running", false);
        c.lastError = sp.getString("last_error", "");

        String enc = sp.getString("password_enc", "");
        String iv = sp.getString("password_iv", "");
        if (enc.isEmpty() || iv.isEmpty()) {
            c.password = "";
        } else {
            try {
                c.password = SecurePasswordStore.decrypt(context, enc, iv);
            } catch (Exception ignored) {
                // Keystore keys do not survive a restore to another device.
                // The user simply enters the password again in that case.
                c.password = "";
            }
        }
        return c;
    }

    /**
     * Reads only non-secret fields used by live status and selection counters.
     * Polling the UI must never touch the Android Keystore or decrypt a password.
     */
    public static ProxyConfig loadRuntime(Context context) {
        SharedPreferences sp = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        ProxyConfig c = new ProxyConfig();
        c.type = sp.getString("type", TYPE_SOCKS5);
        if (!TYPE_SOCKS5.equals(c.type) && !TYPE_HTTP.equals(c.type)
                && !TYPE_HTTPS.equals(c.type)) {
            c.type = TYPE_SOCKS5;
        }
        c.host = sp.getString("host", "");
        c.port = sp.getInt("port", 1080);
        c.mode = MODE_ONLY.equals(sp.getString("mode", MODE_EXCEPT))
                ? MODE_ONLY : MODE_EXCEPT;
        c.selectedPackages = new HashSet<>(
                sp.getStringSet("selected_packages", new HashSet<String>()));
        c.running = sp.getBoolean("running", false);
        c.lastError = sp.getString("last_error", "");
        return c;
    }

    /** Saves the form. The plaintext password is never written to preferences. */
    public void saveSettings(Context context) throws GeneralSecurityException {
        String error = validate();
        if (error != null) {
            throw new IllegalArgumentException(error);
        }
        SharedPreferences.Editor e = context
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit();
        e.putString("type", type);
        e.putString("host", normalizeHost(host));
        e.putInt("port", port);
        e.putString("username", username);
        e.putString("mode", mode);
        if (password.isEmpty()) {
            e.remove("password_enc");
            e.remove("password_iv");
        } else {
            SecurePasswordStore.Sealed sealed = SecurePasswordStore.encrypt(context, password);
            e.putString("password_enc", sealed.ciphertextBase64);
            e.putString("password_iv", sealed.ivBase64);
        }
        e.apply();
        host = normalizeHost(host);
    }

    public void saveSelected(Context context) {
        SharedPreferences.Editor e = context
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit();
        e.putStringSet("selected_packages", new HashSet<>(selectedPackages));
        e.apply();
    }

    public static void setRuntime(Context context, boolean running, String error) {
        SharedPreferences.Editor e = context
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit();
        e.putBoolean("running", running);
        e.putString("last_error", error == null ? "" : error);
        e.apply();
    }

    /**
     * Returns a user-facing validation error, or null when settings are usable.
     * Validation is deliberately conservative because values are also written
     * into the small YAML document consumed by the in-process tunnel library.
     */
    public String validate() {
        String h = normalizeHost(host);
        if (h.isEmpty()) {
            return "Укажите адрес прокси-сервера.";
        }
        if (h.length() > 253 || !h.matches("[A-Za-z0-9:.\\-\\[\\]_%]+")) {
            return "Адрес должен быть IP-адресом или доменным именем без пробелов и пути.";
        }
        if (port < 1 || port > 65535) {
            return "Порт должен быть в диапазоне 1–65535.";
        }
        if (username.length() > 255 || password.length() > 255) {
            return "Логин и пароль не должны быть длиннее 255 символов.";
        }
        if (hasControl(username) || hasControl(password)) {
            return "Логин и пароль не должны содержать переводы строк.";
        }
        if (MODE_ONLY.equals(mode) && selectedPackages.isEmpty()) {
            return "Для режима «Только выбранные» выберите хотя бы одно приложение.";
        }
        return null;
    }

    public String typeLabel() {
        if (TYPE_SOCKS5.equals(type)) {
            return "SOCKS5";
        }
        if (TYPE_HTTPS.equals(type)) {
            return "HTTPS-прокси";
        }
        return "HTTP CONNECT";
    }

    public static String normalizeHost(String input) {
        if (input == null) {
            return "";
        }
        String h = input.trim();
        if (h.startsWith("[") && h.endsWith("]") && h.length() > 2) {
            h = h.substring(1, h.length() - 1);
        }
        return h;
    }

    private static boolean hasControl(String s) {
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch < 0x20 || ch == 0x7f) {
                return true;
            }
        }
        return false;
    }

    /** Safe for a single-quoted YAML scalar; input was validated beforehand. */
    public static String yamlQuote(String value) {
        String clean = value == null ? "" : value.replace("\r", "").replace("\n", "");
        return "'" + clean.replace("'", "''") + "'";
    }
}
