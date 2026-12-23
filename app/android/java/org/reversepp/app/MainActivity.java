package org.reversepp.app;

import android.app.NativeActivity;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.Settings;
import android.system.Os;
import android.util.Log;
import android.view.ViewGroup;
import android.webkit.ConsoleMessage;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.security.SecureRandom;

/**
 * The whole app is the Reverse++ web UI in a WebView. The native library (started by NativeActivity)
 * runs the same local web server as `reversepp serve`; this activity picks a free port and a random
 * access token, hands them to the native side through the environment before it starts, and then
 * points the WebView at the server.
 */
public class MainActivity extends NativeActivity {
    private static final String TAG = "ReversePP";
    private WebView web;
    private String url;
    private int attempts = 0;

    private static int freePort() {
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            return socket.getLocalPort();
        } catch (Exception e) {
            return 18765;
        }
    }

    private static String randomToken() {
        byte[] bytes = new byte[16];
        new SecureRandom().nextBytes(bytes);
        StringBuilder out = new StringBuilder();
        for (byte b : bytes) out.append(String.format("%02x", b));
        return out.toString();
    }

    /** Called from the page (window.Android). */
    public class Bridge {
        @JavascriptInterface
        public boolean hasFileAccess() {
            return Build.VERSION.SDK_INT < 30 || Environment.isExternalStorageManager();
        }

        @JavascriptInterface
        public void openFileAccessSettings() {
            runOnUiThread(() -> {
                try {
                    startActivity(new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                            Uri.parse("package:" + getPackageName())));
                } catch (Exception e) {
                    startActivity(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION));
                }
            });
        }
    }

    @Override
    protected void onCreate(Bundle state) {
        int port = freePort();
        String token = randomToken();
        try {
            // Must happen before NativeActivity starts the native thread, which reads these.
            Os.setenv("RPP_PORT", Integer.toString(port), true);
            Os.setenv("RPP_TOKEN", token, true);
        } catch (Exception e) {
            Log.e(TAG, "cannot pass the port and token to the native side", e);
        }
        url = "http://127.0.0.1:" + port + "/?t=" + token;
        super.onCreate(state);
        getWindow().setStatusBarColor(0xFF0F131B);
        getWindow().setNavigationBarColor(0xFF0F131B);
        buildWebView();
    }

    private void buildWebView() {
        web = new WebView(this);
        web.setBackgroundColor(0xFF090C12);
        WebSettings settings = web.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setUseWideViewPort(true);
        settings.setLoadWithOverviewMode(false);
        settings.setSupportZoom(false);
        settings.setBuiltInZoomControls(false);
        web.addJavascriptInterface(new Bridge(), "Android");
        web.setWebViewClient(new WebViewClient() {
            @Override
            public void onPageFinished(WebView view, String finished) {
                int q = finished.indexOf("?t=");
                Log.i(TAG, "page finished " + (q >= 0 ? finished.substring(0, q) : finished));
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (request.isForMainFrame()) {
                    // The native server may still be starting: try again for a while.
                    Log.w(TAG, "load error " + error.getDescription() + ", attempt " + attempts);
                    if (attempts++ < 80) view.postDelayed(() -> view.loadUrl(url), 400);
                }
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return !"127.0.0.1".equals(request.getUrl().getHost());
            }
        });
        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onConsoleMessage(ConsoleMessage message) {
                Log.i(TAG, "js " + message.messageLevel() + ": " + message.message());
                return true;
            }
        });
        addContentView(web, new ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        web.loadUrl(url);
    }

    @Override
    public void onBackPressed() {
        if (web == null) {
            super.onBackPressed();
            return;
        }
        // Let the page close a dialog or step back a screen; leave the app only when it has nothing to close.
        web.evaluateJavascript("(window.__rppBack && window.__rppBack()) === true", value -> {
            if (!"true".equals(value)) MainActivity.super.onBackPressed();
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (web != null) web.onResume();
    }

    @Override
    protected void onPause() {
        if (web != null) web.onPause();
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        if (web != null) {
            web.destroy();
            web = null;
        }
        super.onDestroy();
    }
}
