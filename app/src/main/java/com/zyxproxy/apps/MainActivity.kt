package com.zyxproxy.apps

import android.annotation.SuppressLint
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {
    private lateinit var web: WebView

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(s: Bundle?) {
        super.onCreate(s)
        web = WebView(this)
        web.settings.javaScriptEnabled = true
        web.settings.domStorageEnabled = true
        web.settings.allowFileAccess = true
        web.settings.mediaPlaybackRequiresUserGesture = false
        web.webViewClient = WebViewClient()
        web.addJavascriptInterface(Bridge(), "Android")
        web.loadUrl("https://nikozyxofficial.my.id/dashboard.php")
        setContentView(web)
        VpnService.prepare(this)?.let { startActivityForResult(it, 101) }
    }

    override fun onActivityResult(req: Int, res: Int, data: Intent?) {
        super.onActivityResult(req, res, data)
        if (req == 101 && res != RESULT_OK) {
            runOnUiThread { web.loadUrl("javascript:alert('Izin VPN ditolak')") }
        }
    }

    inner class Bridge {
        @JavascriptInterface
        fun startVpn(user: String, pass: String, host: String, port: Int) {
            startForegroundService(Intent(this@MainActivity, HttpVpnService::class.java).apply {
                putExtra("u", user); putExtra("p", pass)
                putExtra("h", host); putExtra("port", port)
                putExtra("stop", false)
            })
        }

        @JavascriptInterface
        fun stopVpn() {
            startService(Intent(this@MainActivity, HttpVpnService::class.java).apply {
                putExtra("stop", true)
            })
        }
    }
}
