package com.cleanproxy;

import android.app.Activity;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.util.SparseBooleanArray;
import android.view.View;
import android.view.ViewGroup;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import java.text.Collator;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Multiple-choice list of launchable/user-visible installed applications. */
public final class AppSelectActivity extends Activity {
    private static final int COLOR_BG = 0xFFF3F6FA;
    private static final int COLOR_INK = 0xFF172033;
    private static final int COLOR_MUTED = 0xFF5E6A7D;
    private static final int COLOR_BLUE = 0xFF155EEF;

    private ListView listView;
    private ProgressBar progress;
    private Button saveButton;
    private final List<AppItem> items = new ArrayList<>();

    private static final class AppItem {
        final String label;
        final String packageName;

        AppItem(String label, String packageName) {
            this.label = label;
            this.packageName = packageName;
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        final float density = getResources().getDisplayMetrics().density;
        int pad = Math.round(18 * density);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, pad, pad, pad);
        root.setBackgroundColor(COLOR_BG);

        TextView title = new TextView(this);
        title.setText("Выбор приложений");
        title.setTextSize(24);
        title.setTextColor(COLOR_INK);
        title.setTypeface(Typeface.create("sans-serif", Typeface.BOLD));
        root.addView(title);

        TextView hint = new TextView(this);
        hint.setText("Отметьте приложения. В режиме «Только выбранные» будут проксироваться только отмеченные, "
                + "в режиме «Все, кроме выбранных» — все остальные. Сам CleanProxy всегда исключён.");
        hint.setTextSize(13);
        hint.setTextColor(COLOR_MUTED);
        hint.setPadding(0, Math.round(6 * density), 0, Math.round(10 * density));
        root.addView(hint);

        LinearLayout quick = new LinearLayout(this);
        quick.setOrientation(LinearLayout.HORIZONTAL);
        Button all = new Button(this);
        all.setAllCaps(false);
        all.setText("Выбрать все");
        all.setOnClickListener(v -> setAllChecked(true));
        quick.addView(all, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        Button none = new Button(this);
        none.setAllCaps(false);
        none.setText("Снять все");
        none.setOnClickListener(v -> setAllChecked(false));
        quick.addView(none, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        root.addView(quick);

        progress = new ProgressBar(this);
        LinearLayout.LayoutParams progressLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        progressLp.gravity = android.view.Gravity.CENTER_HORIZONTAL;
        progressLp.topMargin = Math.round(24 * density);
        root.addView(progress, progressLp);

        listView = new ListView(this);
        listView.setChoiceMode(ListView.CHOICE_MODE_MULTIPLE);
        listView.setFastScrollEnabled(true);
        listView.setDividerHeight(0);
        listView.setBackgroundColor(Color.WHITE);
        root.addView(listView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        saveButton = new Button(this);
        saveButton.setAllCaps(false);
        saveButton.setText("Сохранить выбор");
        saveButton.setTextSize(16);
        saveButton.setTextColor(Color.WHITE);
        saveButton.setBackgroundTintList(
                android.content.res.ColorStateList.valueOf(COLOR_BLUE));
        saveButton.setEnabled(false);
        saveButton.setOnClickListener(v -> saveSelection());
        LinearLayout.LayoutParams saveLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, Math.round(52 * density));
        saveLp.topMargin = Math.round(10 * density);
        root.addView(saveButton, saveLp);

        setContentView(root);
        loadApplications();
    }

    private void loadApplications() {
        final Set<String> selected = ProxyConfig.loadRuntime(this).selectedPackages;
        new Thread(() -> {
            PackageManager pm = getPackageManager();
            List<ApplicationInfo> installed = pm.getInstalledApplications(0);
            List<AppItem> loaded = new ArrayList<>();
            String self = getPackageName();
            for (ApplicationInfo ai : installed) {
                if (self.equals(ai.packageName)) {
                    continue;
                }
                String label;
                try {
                    label = pm.getApplicationLabel(ai).toString();
                } catch (Throwable ignored) {
                    label = ai.packageName;
                }
                loaded.add(new AppItem(label, ai.packageName));
            }
            final Collator collator = Collator.getInstance(Locale.getDefault());
            Collections.sort(loaded, (a, b) -> {
                int c = collator.compare(a.label, b.label);
                return c != 0 ? c : a.packageName.compareTo(b.packageName);
            });
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed()) {
                    return;
                }
                items.clear();
                items.addAll(loaded);
                List<String> rows = new ArrayList<>(items.size());
                for (AppItem item : items) {
                    rows.add(item.label + "\n" + item.packageName);
                }
                ArrayAdapter<String> adapter = new ArrayAdapter<>(
                        this, android.R.layout.simple_list_item_multiple_choice, rows);
                listView.setAdapter(adapter);
                for (int i = 0; i < items.size(); i++) {
                    listView.setItemChecked(i, selected.contains(items.get(i).packageName));
                }
                progress.setVisibility(View.GONE);
                saveButton.setEnabled(true);
            });
        }, "cleanproxy-app-list").start();
    }

    private void setAllChecked(boolean checked) {
        if (items.isEmpty()) {
            return;
        }
        for (int i = 0; i < items.size(); i++) {
            listView.setItemChecked(i, checked);
        }
        ArrayAdapter<?> adapter = (ArrayAdapter<?>) listView.getAdapter();
        if (adapter != null) {
            adapter.notifyDataSetChanged();
        }
    }

    private void saveSelection() {
        Set<String> selected = new HashSet<>();
        SparseBooleanArray checked = listView.getCheckedItemPositions();
        for (int i = 0; i < items.size(); i++) {
            if (checked.get(i)) {
                selected.add(items.get(i).packageName);
            }
        }
        ProxyConfig cfg = new ProxyConfig();
        cfg.selectedPackages = selected;
        cfg.saveSelected(this);
        Toast.makeText(this, "Выбрано приложений: " + selected.size(), Toast.LENGTH_SHORT).show();
        setResult(RESULT_OK);
        finish();
    }
}
