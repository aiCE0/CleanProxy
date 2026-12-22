package com.cleanproxy;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import java.security.GeneralSecurityException;

/**
 * The complete UI of CleanProxy. It is intentionally built from framework
 * widgets only: no Google, Firebase, analytics or billing libraries exist in
 * the application.
 */
public final class MainActivity extends Activity {
    private static final int REQ_VPN = 101;
    private static final int REQ_APPS = 102;
    private static final int REQ_NOTIFICATIONS = 103;

    private static final int COLOR_BG = 0xFFF3F6FA;
    private static final int COLOR_INK = 0xFF172033;
    private static final int COLOR_MUTED = 0xFF5E6A7D;
    private static final int COLOR_BLUE = 0xFF155EEF;
    private static final int COLOR_BLUE_DARK = 0xFF0D3B9E;
    private static final int COLOR_BORDER = 0xFFDCE3ED;
    private static final int COLOR_GREEN = 0xFF147A4B;
    private static final int COLOR_RED = 0xFFB42318;
    private static final int COLOR_ORANGE = 0xFF9A5B00;

    private EditText hostInput;
    private EditText portInput;
    private EditText userInput;
    private EditText passwordInput;
    private Spinner typeSpinner;
    private TextView typeHint;
    private RadioButton onlyRadio;
    private RadioButton exceptRadio;
    private Button chooseAppsButton;
    private TextView selectionSummary;
    private TextView statusText;
    private Button toggleButton;
    private boolean pendingStart;
    private boolean refreshing;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Runnable runtimeRefresher = new Runnable() {
        @Override
        public void run() {
            refreshRuntimeUi();
            ui.postDelayed(this, 500L);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Window window = getWindow();
        window.setStatusBarColor(COLOR_BG);
        window.setNavigationBarColor(COLOR_BG);
        window.setSoftInputMode(android.view.WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(COLOR_BG);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        final int padH = dp(18);
        final int padTop = dp(22);
        final int padBottom = dp(28);
        root.setPadding(padH, padTop, padH, padBottom);
        // Android 15+ enforces edge-to-edge for targetSdk 35. Consume the real
        // status/navigation/cutout/IME insets so controls never sit under the
        // clock, gesture bar or keyboard on modern vivo/Android builds.
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            int top;
            int bottom;
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets bars = insets.getInsets(
                        android.view.WindowInsets.Type.systemBars()
                                | android.view.WindowInsets.Type.displayCutout()
                                | android.view.WindowInsets.Type.ime());
                top = bars.top;
                bottom = bars.bottom;
            } else {
                top = insets.getSystemWindowInsetTop();
                bottom = insets.getSystemWindowInsetBottom();
            }
            v.setPadding(padH, padTop + top, padH, padBottom + bottom);
            return insets;
        });
        scroll.addView(root, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView title = text("CleanProxy", 30, COLOR_INK);
        title.setTypeface(Typeface.create("sans-serif", Typeface.BOLD));
        root.addView(title);
        TextView subtitle = text(
                "Личный прокси для Android. Без аккаунта, рекламы и телеметрии.",
                14, COLOR_MUTED);
        root.addView(subtitle);

        buildProxyCard(root);
        buildRoutingCard(root);
        buildActionCard(root);

        TextView footer = text(
                "Пароль хранится зашифрованным в Android Keystore. Резервное копирование данных приложения отключено. "
                        + "Приложение не связано с Google Play, Firebase или Proxifier.",
                12, COLOR_MUTED);
        LinearLayout.LayoutParams footerLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        footerLp.setMargins(dp(4), dp(16), dp(4), 0);
        footer.setLayoutParams(footerLp);
        root.addView(footer);

        setContentView(scroll);
        root.requestApplyInsets();
        loadUi();
    }

    private void buildProxyCard(LinearLayout root) {
        LinearLayout card = addCard(root, "Прокси-сервер");

        card.addView(smallLabel("Тип"));
        typeSpinner = new Spinner(this);
        ArrayAdapter<String> typeAdapter = new ArrayAdapter<>(
                this, android.R.layout.simple_spinner_item,
                new String[]{"SOCKS5", "HTTP CONNECT", "HTTPS-прокси (TLS)"});
        typeAdapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        typeSpinner.setAdapter(typeAdapter);
        card.addView(typeSpinner, matchWrap());

        typeHint = text("", 12, COLOR_MUTED);
        typeHint.setPadding(0, dp(4), 0, dp(4));
        card.addView(typeHint);
        typeSpinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                updateTypeHint(position);
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });

        card.addView(smallLabel("Адрес (IP или домен)"));
        hostInput = edit("Например, 203.0.113.10", InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_VARIATION_URI);
        card.addView(hostInput, matchWrap());

        card.addView(smallLabel("Порт"));
        portInput = edit("1080", InputType.TYPE_CLASS_NUMBER);
        card.addView(portInput, matchWrap());

        card.addView(smallLabel("Логин (необязательно)"));
        userInput = edit("Имя пользователя", InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        card.addView(userInput, matchWrap());

        card.addView(smallLabel("Пароль (необязательно)"));
        passwordInput = edit("Пароль прокси", InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        passwordInput.setSingleLine(true);
        card.addView(passwordInput, matchWrap());
    }

    private void buildRoutingCard(LinearLayout root) {
        LinearLayout card = addCard(root, "Какие приложения проксировать");

        RadioGroup group = new RadioGroup(this);
        group.setOrientation(RadioGroup.VERTICAL);
        onlyRadio = new RadioButton(this);
        onlyRadio.setId(View.generateViewId());
        onlyRadio.setText("Только выбранные приложения");
        onlyRadio.setTextColor(COLOR_INK);
        onlyRadio.setTextSize(15);
        exceptRadio = new RadioButton(this);
        exceptRadio.setId(View.generateViewId());
        exceptRadio.setText("Все приложения, кроме выбранных");
        exceptRadio.setTextColor(COLOR_INK);
        exceptRadio.setTextSize(15);
        group.addView(onlyRadio);
        group.addView(exceptRadio);
        exceptRadio.setChecked(true);
        card.addView(group, matchWrap());

        chooseAppsButton = new Button(this);
        chooseAppsButton.setAllCaps(false);
        chooseAppsButton.setText("Выбрать приложения");
        chooseAppsButton.setTextSize(15);
        chooseAppsButton.setTextColor(COLOR_BLUE);
        chooseAppsButton.setBackgroundTintList(ColorStateList.valueOf(0xFFE8F0FF));
        chooseAppsButton.setOnClickListener(v ->
                startActivityForResult(new Intent(this, AppSelectActivity.class), REQ_APPS));
        card.addView(chooseAppsButton, matchWrap());

        selectionSummary = text("", 13, COLOR_MUTED);
        selectionSummary.setPadding(0, dp(4), 0, 0);
        card.addView(selectionSummary);
        group.setOnCheckedChangeListener((g, checkedId) -> updateSelectionSummary());
    }

    private void buildActionCard(LinearLayout root) {
        LinearLayout card = addCard(root, "Состояние");
        statusText = text("VPN выключен", 16, COLOR_MUTED);
        statusText.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        card.addView(statusText);

        Button saveButton = new Button(this);
        saveButton.setAllCaps(false);
        saveButton.setText("Сохранить настройки");
        saveButton.setTextSize(15);
        saveButton.setOnClickListener(v -> {
            if (saveForm()) {
                Toast.makeText(this, "Настройки сохранены", Toast.LENGTH_SHORT).show();
                if (ProxyConfig.loadRuntime(this).running) {
                    Toast.makeText(this, "Для применения изменений переподключите VPN.",
                            Toast.LENGTH_LONG).show();
                }
            }
        });
        LinearLayout.LayoutParams saveLp = matchWrap();
        saveLp.setMargins(0, dp(12), 0, 0);
        card.addView(saveButton, saveLp);

        toggleButton = new Button(this);
        toggleButton.setAllCaps(false);
        toggleButton.setTextSize(17);
        toggleButton.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        toggleButton.setTextColor(Color.WHITE);
        toggleButton.setOnClickListener(v -> onToggleClicked());
        LinearLayout.LayoutParams toggleLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(54));
        toggleLp.setMargins(0, dp(10), 0, 0);
        card.addView(toggleButton, toggleLp);

        TextView routingNote = text(
                "DNS-имена передаются вашему прокси-серверу для удалённого разрешения. "
                        + "SOCKS5 поддерживает TCP и UDP. HTTP/HTTPS CONNECT проксирует TCP; произвольный UDP в этих режимах недоступен.",
                12, COLOR_MUTED);
        routingNote.setPadding(0, dp(10), 0, 0);
        card.addView(routingNote);
    }

    private void loadUi() {
        ProxyConfig cfg = ProxyConfig.load(this);
        typeSpinner.setSelection(typeIndex(cfg.type), false);
        updateTypeHint(typeIndex(cfg.type));
        hostInput.setText(cfg.host);
        portInput.setText(String.valueOf(cfg.port));
        userInput.setText(cfg.username);
        passwordInput.setText(cfg.password);
        if (ProxyConfig.MODE_ONLY.equals(cfg.mode)) {
            onlyRadio.setChecked(true);
        } else {
            exceptRadio.setChecked(true);
        }
        updateSelectionSummary();
        refreshRuntimeUi();
    }

    private static int typeIndex(String type) {
        if (ProxyConfig.TYPE_HTTP.equals(type)) {
            return 1;
        }
        if (ProxyConfig.TYPE_HTTPS.equals(type)) {
            return 2;
        }
        return 0;
    }

    private static String typeAt(int index) {
        if (index == 1) {
            return ProxyConfig.TYPE_HTTP;
        }
        if (index == 2) {
            return ProxyConfig.TYPE_HTTPS;
        }
        return ProxyConfig.TYPE_SOCKS5;
    }

    private void updateTypeHint(int index) {
        if (typeHint == null) {
            return;
        }
        if (index == 0) {
            typeHint.setText("SOCKS5: TCP и UDP через ваш сервер, включая DNS на стороне прокси.");
        } else if (index == 1) {
            typeHint.setText("HTTP CONNECT: TCP через ваш HTTP-прокси, без шифрования соединения с прокси.");
        } else {
            typeHint.setText("HTTPS-прокси: HTTP CONNECT внутри TLS. Сертификат прокси проверяется системным хранилищем.");
        }
    }

    private boolean saveForm() {
        int port;
        try {
            port = Integer.parseInt(portInput.getText().toString().trim());
        } catch (Exception e) {
            Toast.makeText(this, "Введите корректный порт.", Toast.LENGTH_LONG).show();
            return false;
        }
        ProxyConfig old = ProxyConfig.load(this);
        ProxyConfig cfg = new ProxyConfig();
        cfg.type = typeAt(typeSpinner.getSelectedItemPosition());
        cfg.host = hostInput.getText().toString();
        cfg.port = port;
        cfg.username = userInput.getText().toString();
        cfg.password = passwordInput.getText().toString();
        cfg.mode = onlyRadio.isChecked() ? ProxyConfig.MODE_ONLY : ProxyConfig.MODE_EXCEPT;
        cfg.selectedPackages = old.selectedPackages;
        String error = cfg.validate();
        if (error != null) {
            Toast.makeText(this, error, Toast.LENGTH_LONG).show();
            return false;
        }
        try {
            cfg.saveSettings(this);
            hostInput.setText(cfg.host);
            return true;
        } catch (GeneralSecurityException | RuntimeException e) {
            Toast.makeText(this, "Не удалось зашифровать и сохранить пароль.", Toast.LENGTH_LONG)
                    .show();
            return false;
        }
    }

    private void onToggleClicked() {
        ProxyConfig now = ProxyConfig.loadRuntime(this);
        if (now.running || pendingStart) {
            pendingStart = false;
            startService(new Intent(this, ProxyVpnService.class)
                    .setAction(ProxyVpnService.ACTION_STOP));
            refreshRuntimeUi();
            return;
        }
        if (!saveForm()) {
            return;
        }
        ProxyConfig cfg = ProxyConfig.loadRuntime(this);
        if (cfg.validate() != null) {
            Toast.makeText(this, cfg.validate(), Toast.LENGTH_LONG).show();
            return;
        }
        requestNotificationPermissionIfNeeded();
        Intent prepare = VpnService.prepare(this);
        if (prepare != null) {
            startActivityForResult(prepare, REQ_VPN);
        } else {
            launchVpn();
        }
    }

    private void requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission("android.permission.POST_NOTIFICATIONS")
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"},
                    REQ_NOTIFICATIONS);
        }
    }

    private void launchVpn() {
        pendingStart = true;
        ProxyConfig.setRuntime(this, false, "");
        Intent i = new Intent(this, ProxyVpnService.class)
                .setAction(ProxyVpnService.ACTION_START);
        startForegroundService(i);
        refreshRuntimeUi();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK) {
                launchVpn();
            } else {
                pendingStart = false;
                Toast.makeText(this, "Без разрешения Android VPN подключение невозможно.",
                        Toast.LENGTH_LONG).show();
                refreshRuntimeUi();
            }
        } else if (requestCode == REQ_APPS) {
            updateSelectionSummary();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        updateSelectionSummary();
        ui.removeCallbacks(runtimeRefresher);
        ui.post(runtimeRefresher);
    }

    @Override
    protected void onPause() {
        ui.removeCallbacks(runtimeRefresher);
        super.onPause();
    }

    private void updateSelectionSummary() {
        if (chooseAppsButton == null) {
            return;
        }
        int count = ProxyConfig.loadRuntime(this).selectedPackages.size();
        chooseAppsButton.setText(count == 0
                ? "Выбрать приложения" : "Выбрать приложения (" + count + ")");
        boolean only = onlyRadio.isChecked();
        if (count == 0) {
            selectionSummary.setText(only
                    ? "Приложения не выбраны — подключение в этом режиме невозможно."
                    : "Ничего не исключено: будут проксироваться все приложения, кроме самого CleanProxy.");
            selectionSummary.setTextColor(only ? COLOR_RED : COLOR_MUTED);
        } else {
            selectionSummary.setText("Выбрано приложений: " + count + ". Нажмите кнопку, чтобы изменить список.");
            selectionSummary.setTextColor(COLOR_MUTED);
        }
    }

    private void refreshRuntimeUi() {
        if (refreshing || toggleButton == null) {
            return;
        }
        refreshing = true;
        try {
            ProxyConfig cfg = ProxyConfig.loadRuntime(this);
            if (cfg.running) {
                pendingStart = false;
            }
            if (pendingStart && (cfg.lastError != null && !cfg.lastError.isEmpty())) {
                pendingStart = false;
            }
            if (cfg.running) {
                statusText.setText("VPN включён\n" + cfg.typeLabel() + "  " + cfg.host + ":" + cfg.port);
                statusText.setTextColor(COLOR_GREEN);
                toggleButton.setText("Отключить VPN");
                toggleButton.setBackgroundTintList(ColorStateList.valueOf(COLOR_RED));
            } else if (pendingStart) {
                statusText.setText("Подключение VPN…");
                statusText.setTextColor(COLOR_ORANGE);
                toggleButton.setText("Отменить подключение");
                toggleButton.setBackgroundTintList(ColorStateList.valueOf(COLOR_ORANGE));
            } else if (cfg.lastError != null && !cfg.lastError.isEmpty()) {
                statusText.setText(cfg.lastError);
                statusText.setTextColor(COLOR_RED);
                toggleButton.setText("Включить VPN");
                toggleButton.setBackgroundTintList(ColorStateList.valueOf(COLOR_BLUE));
            } else {
                statusText.setText("VPN выключен");
                statusText.setTextColor(COLOR_MUTED);
                toggleButton.setText("Включить VPN");
                toggleButton.setBackgroundTintList(ColorStateList.valueOf(COLOR_BLUE));
            }
        } finally {
            refreshing = false;
        }
    }

    private TextView text(String value, int sp, int color) {
        TextView v = new TextView(this);
        v.setText(value);
        v.setTextSize(sp);
        v.setTextColor(color);
        v.setLineSpacing(0, 1.08f);
        return v;
    }

    private TextView smallLabel(String value) {
        TextView v = text(value, 13, COLOR_MUTED);
        LinearLayout.LayoutParams lp = matchWrap();
        lp.setMargins(0, dp(12), 0, dp(4));
        v.setLayoutParams(lp);
        return v;
    }

    private EditText edit(String hint, int inputType) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setHintTextColor(0xFF98A2B3);
        e.setTextColor(COLOR_INK);
        e.setTextSize(16);
        e.setSingleLine(true);
        e.setInputType(inputType);
        e.setBackgroundTintList(ColorStateList.valueOf(COLOR_BLUE));
        e.setPadding(dp(4), dp(8), dp(4), dp(8));
        return e;
    }

    private LinearLayout addCard(LinearLayout root, String title) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(15), dp(16), dp(16));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.WHITE);
        bg.setCornerRadius(dp(18));
        bg.setStroke(dp(1), COLOR_BORDER);
        card.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(14), 0, 0);
        card.setLayoutParams(lp);
        TextView heading = text(title, 18, COLOR_INK);
        heading.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        card.addView(heading);
        root.addView(card);
        return card;
    }

    private LinearLayout.LayoutParams matchWrap() {
        return new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}
