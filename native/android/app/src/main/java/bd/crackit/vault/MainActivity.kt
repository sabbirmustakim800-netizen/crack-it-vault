package bd.crackit.vault

import android.os.Bundle
import android.view.WindowManager
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.ComponentActivity

/**
 * CRACK IT — Android shell.
 *
 * Three platform guarantees the browser cannot give:
 *  1. The manifest has no INTERNET permission, so the OS blocks every socket.
 *  2. FLAG_SECURE keeps the window out of screenshots and screen recording.
 *  3. The WebView loads only bundled assets and refuses every http(s) request.
 *
 * The web app is copied into app/src/main/assets/www/ before the build.
 */
class MainActivity : ComponentActivity() {

    private lateinit var webView: WebView

    @Suppress("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Block screenshots, screen recording and the recent-apps preview.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )

        webView = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.domStorageEnabled = true
            settings.databaseEnabled = true
            settings.blockNetworkLoads = true   // belt and braces: no network at all
            settings.mediaPlaybackRequiresUserGesture = true
            settings.setSupportMultipleWindows(false)

            webViewClient = LocalOnlyClient()
            loadUrl("file:///android_asset/www/index.html")
        }

        setContentView(webView)
    }

    /** Only bundled assets are served. Everything else is refused. */
    private class LocalOnlyClient : WebViewClient() {
        override fun shouldInterceptRequest(
            view: WebView,
            request: WebResourceRequest,
        ): WebResourceResponse? {
            val uri = request.url
            if (uri.scheme != "file" && uri.scheme != "data" && uri.scheme != "blob") {
                // The app is not allowed to reach the network. Log and refuse.
                return WebResourceResponse("text/plain", "utf-8", 403, "blocked",
                    mapOf("Cache-Control" to "no-store"),
                    "network access is blocked".byteInputStream())
            }
            return null
        }

        override fun shouldOverrideUrlLoading(
            view: WebView,
            request: WebResourceRequest,
        ): Boolean = true // never navigate away from the bundled app
    }

    override fun onPause() {
        super.onPause()
        // The web app locks itself when the tab is hidden; drop the WebView state too.
        webView.evaluateJavascript("window.dispatchEvent(new Event('pagehide'))", null)
    }

    override fun onDestroy() {
        webView.destroy()
        super.onDestroy()
    }
}
