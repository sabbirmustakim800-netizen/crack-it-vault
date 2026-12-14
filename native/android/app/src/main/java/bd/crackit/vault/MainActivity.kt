package bd.crackit.vault

import android.annotation.SuppressLint
import android.os.Bundle
import android.view.WindowManager
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.ComponentActivity
import androidx.webkit.WebViewAssetLoader

/**
 * CRACK IT — Android shell.
 *
 * Platform guarantees the browser cannot give:
 *  1. The manifest has no INTERNET permission, so the OS refuses every socket.
 *  2. FLAG_SECURE keeps the window out of screenshots, screen recording and the
 *     recent-apps preview.
 *  3. The page is served from the bundled assets through WebViewAssetLoader on
 *     https://appassets.androidplatform.net, and every other request gets HTTP 403.
 *     That origin is a real secure origin, so WebCrypto and IndexedDB work; a
 *     file:// page would lose both.
 *
 * The web app is copied into app/src/main/assets/www/ before the build.
 */
class MainActivity : ComponentActivity() {

    private lateinit var webView: WebView

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Block screenshots, screen recording and the recent-apps preview.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )

        val assets = WebViewAssetLoader.Builder()
            .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this))
            .build()

        webView = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.domStorageEnabled = true
            settings.databaseEnabled = true
            settings.mediaPlaybackRequiresUserGesture = true
            settings.setSupportMultipleWindows(false)
            settings.javaScriptCanOpenWindowsAutomatically = false
            // No INTERNET permission and no http(s) response: nothing can leave.
            settings.blockNetworkLoads = false

            webViewClient = LocalOnlyClient(assets)
            loadUrl("https://appassets.androidplatform.net/assets/www/index.html")
        }

        setContentView(webView)
    }

    /** Only bundled assets are served. Every other request is refused. */
    private class LocalOnlyClient(
        private val assets: WebViewAssetLoader,
    ) : WebViewClient() {

        override fun shouldInterceptRequest(
            view: WebView,
            request: WebResourceRequest,
        ): WebResourceResponse? {
            val uri = request.url
            // blobs and data URLs live inside the engine; they never touch a socket.
            if (uri.scheme == "blob" || uri.scheme == "data") return null

            if (uri.scheme == "https" && uri.host == "appassets.androidplatform.net") {
                val fromAssets = assets.shouldInterceptRequest(uri)
                if (fromAssets != null) return fromAssets
            }
            return blocked()
        }

        override fun shouldOverrideUrlLoading(
            view: WebView,
            request: WebResourceRequest,
        ): Boolean = true // never navigate away from the bundled app

        private fun blocked(): WebResourceResponse = WebResourceResponse(
            "text/plain",
            "utf-8",
            403,
            "Blocked",
            mapOf("Cache-Control" to "no-store"),
            "network access is blocked".byteInputStream(),
        )
    }

    override fun onPause() {
        super.onPause()
        // The web app locks itself when the page is hidden; drop the WebView state too.
        webView.evaluateJavascript("window.dispatchEvent(new Event('pagehide'))", null)
        webView.onPause()
    }

    override fun onResume() {
        super.onResume()
        webView.onResume()
    }

    override fun onDestroy() {
        webView.destroy()
        super.onDestroy()
    }
}
