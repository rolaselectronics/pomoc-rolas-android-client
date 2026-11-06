/*
 * Pomoc Rolas - Android client (screen sharing + remote control for Rolas Electronics support).
 *
 * Copyright (C) 2026 Rolas Electronics
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */
package pl.rolas.pomoc.client;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.preference.PreferenceManager;

import net.christianbeier.droidvnc_ng.BuildConfig;
import net.christianbeier.droidvnc_ng.Constants;
import net.christianbeier.droidvnc_ng.Defaults;
import net.christianbeier.droidvnc_ng.MainService;
import net.christianbeier.droidvnc_ng.R;

import java.security.SecureRandom;
import java.util.Locale;

/**
 * Single screen of the Pomoc Rolas client: shows a 6-digit ID, starts the encrypted
 * (SecureVNCPlugin) server and connects it to the Rolas UltraVNC repeater in Mode II,
 * exactly like the Windows "Pomoc Rolas" client.
 */
public class PomocActivity extends AppCompatActivity {

    private static final String PREF_SESSION_ID = "pomoc_rolas_session_id";
    private static final String REQ_START = "pomoc-rolas-start";
    private static final String REQ_REPEATER = "pomoc-rolas-repeater";
    private static final int RECONNECT_TRIES = 100000;
    private static final long FIRST_CONNECT_RETRY_MS = 5000;

    private TextView mIdText;
    private TextView mStatusText;
    private Button mButton;
    private final Handler mHandler = new Handler(Looper.getMainLooper());
    private volatile boolean mKeyReady = false;
    private boolean mStarting = false;
    private boolean mRepeaterConnected = false;

    private final BroadcastReceiver mReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            String action = intent.getAction();
            String requestId = intent.getStringExtra(MainService.EXTRA_REQUEST_ID);
            boolean success = intent.getBooleanExtra(MainService.EXTRA_REQUEST_SUCCESS, false);

            if (MainService.ACTION_START.equals(action) && REQ_START.equals(requestId)) {
                mStarting = false;
                if (success) {
                    setStatus(R.string.pomoc_status_connecting);
                    connectRepeater();
                } else {
                    setStatus(R.string.pomoc_status_start_failed);
                }
                updateUi();
            } else if (MainService.ACTION_CONNECT_REPEATER.equals(action) && REQ_REPEATER.equals(requestId)) {
                mRepeaterConnected = success;
                if (success) {
                    setStatus(R.string.pomoc_status_ready);
                } else if (MainService.isServerActive()) {
                    // first connection failed (no network / server down): keep trying
                    setStatus(R.string.pomoc_status_retrying);
                    mHandler.postDelayed(PomocActivity.this::connectRepeater, FIRST_CONNECT_RETRY_MS);
                }
                updateUi();
            } else if (MainService.ACTION_STOP.equals(action)) {
                mHandler.removeCallbacksAndMessages(null);
                mStarting = false;
                mRepeaterConnected = false;
                if (!MainService.isServerActive()) {
                    newSessionId();
                    setStatus(R.string.pomoc_status_stopped);
                }
                updateUi();
            }
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_pomoc);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);

        mIdText = findViewById(R.id.pomoc_id);
        mStatusText = findViewById(R.id.pomoc_status);
        mButton = findViewById(R.id.pomoc_button);
        mButton.setOnClickListener(this::onButton);

        if (!MainService.isServerActive() || sessionId() == null) {
            newSessionId();
        }

        if (!isConfigured()) {
            setStatus(R.string.pomoc_status_not_configured);
        } else {
            setStatus(MainService.isServerActive() ? R.string.pomoc_status_ready : R.string.pomoc_status_preparing);
            // RSA key generation takes a moment on slower phones: do it now, off the UI thread.
            new Thread(() -> {
                boolean ok = MainService.vncSecurePrepare(BuildConfig.ROLAS_ACCESS_PASSWORD);
                mHandler.post(() -> {
                    mKeyReady = ok;
                    if (!MainService.isServerActive()) {
                        setStatus(ok ? R.string.pomoc_status_idle : R.string.pomoc_status_start_failed);
                    }
                    updateUi();
                });
            }, "pomoc-securevnc-keygen").start();
        }

        IntentFilter filter = new IntentFilter();
        filter.addAction(MainService.ACTION_START);
        filter.addAction(MainService.ACTION_STOP);
        filter.addAction(MainService.ACTION_CONNECT_REPEATER);
        ContextCompat.registerReceiver(this, mReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED);
        updateUi();
    }

    @Override
    protected void onResume() {
        super.onResume();
        updateUi();
    }

    @Override
    protected void onDestroy() {
        mHandler.removeCallbacksAndMessages(null);
        try {
            unregisterReceiver(mReceiver);
        } catch (IllegalArgumentException ignored) {
        }
        super.onDestroy();
    }

    private void onButton(View v) {
        if (MainService.isServerActive() || mStarting) {
            stopSupport();
        } else {
            startSupport();
        }
    }

    private void startSupport() {
        if (!isConfigured() || !mKeyReady) {
            return;
        }
        mStarting = true;
        mRepeaterConnected = false;
        setStatus(R.string.pomoc_status_permissions);
        Intent intent = new Intent(this, MainService.class);
        intent.setAction(MainService.ACTION_START);
        intent.putExtra(MainService.EXTRA_ACCESS_KEY, accessKey());
        intent.putExtra(MainService.EXTRA_REQUEST_ID, REQ_START);
        intent.putExtra(MainService.EXTRA_PORT, -1);              // no listening port, outbound only
        intent.putExtra(MainService.EXTRA_PASSWORD, BuildConfig.ROLAS_ACCESS_PASSWORD);
        intent.putExtra(MainService.EXTRA_VIEW_ONLY, false);
        intent.putExtra(MainService.EXTRA_FILE_TRANSFER, false);
        intent.putExtra(MainService.EXTRA_SHOW_POINTERS, true);
        ContextCompat.startForegroundService(this, intent);
        updateUi();
    }

    private void connectRepeater() {
        if (!MainService.isServerActive()) {
            return;
        }
        Intent intent = new Intent(this, MainService.class);
        intent.setAction(MainService.ACTION_CONNECT_REPEATER);
        intent.putExtra(MainService.EXTRA_ACCESS_KEY, accessKey());
        intent.putExtra(MainService.EXTRA_REQUEST_ID, REQ_REPEATER);
        intent.putExtra(MainService.EXTRA_HOST, BuildConfig.ROLAS_REPEATER_HOST);
        intent.putExtra(MainService.EXTRA_PORT, BuildConfig.ROLAS_REPEATER_PORT);
        intent.putExtra(MainService.EXTRA_REPEATER_ID, sessionId());   // sent as "ID:<id>"
        intent.putExtra(MainService.EXTRA_RECONNECT_TRIES, RECONNECT_TRIES);
        ContextCompat.startForegroundService(this, intent);
    }

    private void stopSupport() {
        mHandler.removeCallbacksAndMessages(null);
        Intent intent = new Intent(this, MainService.class);
        intent.setAction(MainService.ACTION_STOP);
        intent.putExtra(MainService.EXTRA_ACCESS_KEY, accessKey());
        startService(intent);
        mStarting = false;
        mRepeaterConnected = false;
        setStatus(R.string.pomoc_status_stopping);
        updateUi();
    }

    private void updateUi() {
        String id = sessionId();
        if (id != null && id.length() == 6) {
            mIdText.setText(String.format(Locale.ROOT, "%s %s", id.substring(0, 3), id.substring(3)));
        } else {
            mIdText.setText("--- ---");
        }
        boolean active = MainService.isServerActive() || mStarting;
        mButton.setText(active ? R.string.pomoc_button_stop : R.string.pomoc_button_start);
        mButton.setEnabled(active || (isConfigured() && mKeyReady));
    }

    private void setStatus(int resId) {
        mStatusText.setText(resId);
    }

    private boolean isConfigured() {
        return !BuildConfig.ROLAS_REPEATER_HOST.isEmpty()
                && BuildConfig.ROLAS_REPEATER_PORT > 0
                && !BuildConfig.ROLAS_ACCESS_PASSWORD.isEmpty();
    }

    private String accessKey() {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
        return prefs.getString(Constants.PREFS_KEY_SETTINGS_ACCESS_KEY, new Defaults(this).getAccessKey());
    }

    private String sessionId() {
        return PreferenceManager.getDefaultSharedPreferences(this).getString(PREF_SESSION_ID, null);
    }

    private void newSessionId() {
        int id = 100000 + new SecureRandom().nextInt(900000);
        PreferenceManager.getDefaultSharedPreferences(this).edit()
                .putString(PREF_SESSION_ID, Integer.toString(id))
                .apply();
    }
}
