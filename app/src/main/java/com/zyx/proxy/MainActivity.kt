package com.zyx.proxy

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {
    private lateinit var webView: WebView
    private val VPN_CONSENT = 1001
    private var pending: (() -> Unit)? = null
    private val stateReceiver = object : BroadcastReceiver() {
        override fun onReceive(c: Context?, i: Intent?) {
            val r = i?.getBooleanExtra("running", false) ?: false
            webView.post { webView.evaluateJavascript("onVpnStateChanged($r)", null) }
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        webView = WebView(this)
        setContentView(webView)
        webView.settings.javaScriptEnabled = true
        webView.settings.domStorageEnabled = true
        webView.settings.mediaPlaybackRequiresUserGesture = false
        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(v: WebView?, r: WebResourceRequest?): Boolean {
                val u = r?.url?.toString() ?: return false
                if (u.startsWith("http://") || u.startsWith("https://")) return false
                try { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(u))) } catch (_: Exception) {}
                return true
            }
        }

        webView.addJavascriptInterface(object {
            @JavascriptInterface fun startVpn(user: String, pass: String, host: String, port: Int, proto: String) {
                runOnUiThread {
                    val prepare = VpnService.prepare(this@MainActivity)
                    if (prepare != null) {
                        pending = { doStart(user, pass, host, port) }
                        startActivityForResult(prepare, VPN_CONSENT)
                    } else doStart(user, pass, host, port)
                }
            }
            @JavascriptInterface fun stopVpn() {
                runOnUiThread {
                    val i = Intent(this@MainActivity, ProxyVpnService::class.java).apply { action = ProxyVpnService.ACTION_STOP }
                    startService(i)
                }
            }
            @JavascriptInterface fun isVpnRunning() = ProxyVpnService.isRunning
        }, "Android")

        val f = IntentFilter(ProxyVpnService.BROADCAST_STATE)
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(stateReceiver, f, Context.RECEIVER_NOT_EXPORTED)
        else registerReceiver(stateReceiver, f)

        webView.loadUrl("https://nikoxyztools.my.id/login.php")
    }

    private fun doStart(u: String, p: String, h: String, pt: Int) {
        val i = Intent(this, ProxyVpnService::class.java).apply {
            action = ProxyVpnService.ACTION_START
            putExtra(ProxyVpnService.EXTRA_USER, u)
            putExtra(ProxyVpnService.EXTRA_PASS, p)
            putExtra(ProxyVpnService.EXTRA_HOST, h)
            putExtra(ProxyVpnService.EXTRA_PORT, pt)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) startForegroundService(i) else startService(i)
    }

    override fun onActivityResult(req: Int, res: Int, data: Intent?) {
        super.onActivityResult(req, res, data)
        if (req == VPN_CONSENT) {
            if (res == RESULT_OK) pending?.invoke()
            else Toast.makeText(this, "Izin VPN ditolak", Toast.LENGTH_SHORT).show()
            pending = null
        }
    }

    override fun onDestroy() {
        try { unregisterReceiver(stateReceiver) } catch (_: Exception) {}
        super.onDestroy()
    }
}
