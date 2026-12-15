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
    private var pU: String? = null
    private var pP: String? = null
    private var pH: String? = null
    private var pPort = 0
    private var pProto = "http"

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
    }

    private fun launch(u: String, p: String, h: String, port: Int, proto: String) {
        startForegroundService(Intent(this, HttpVpnService::class.java).apply {
            putExtra("u", u); putExtra("p", p)
            putExtra("h", h); putExtra("port", port)
            putExtra("proto", proto); putExtra("stop", false)
        })
    }

    override fun onActivityResult(req: Int, res: Int, data: Intent?) {
        super.onActivityResult(req, res, data)
        if (req == 101) {
            if (res == RESULT_OK && pU != null && pP != null && pH != null && pPort > 0) {
                launch(pU!!, pP!!, pH!!, pPort, pProto)
            } else if (res != RESULT_OK) {
                runOnUiThread { web.loadUrl("javascript:alert('Izin VPN ditolak')") }
            }
            pU = null; pP = null; pH = null; pPort = 0
        }
    }

    inner class Bridge {
        @JavascriptInterface
        fun startVpn(user: String, pass: String, host: String, port: Int, proto: String) {
            runOnUiThread {
                val prep = VpnService.prepare(this@MainActivity)
                if (prep != null) {
                    pU = user; pP = pass; pH = host; pPort = port; pProto = proto
                    startActivityForResult(prep, 101)
                } else {
                    launch(user, pass, host, port, proto)
                }
            }
        }

        @JavascriptInterface
        fun stopVpn() {
            startService(Intent(this@MainActivity, HttpVpnService::class.java).apply {
                putExtra("stop", true)
            })
        }
    }
}
