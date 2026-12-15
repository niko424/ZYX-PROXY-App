package com.zyxproxy.apps

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.lang.reflect.Method
import java.net.Inet4Address
import java.net.InetAddress

class HttpVpnService : VpnService() {
    private var tun: ParcelFileDescriptor? = null
    private var proxyHost = ""
    private var proxyPort = 0

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.getBooleanExtra("stop", false) == true) {
            stopAll()
            try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) { stopForeground(true) }
            stopSelf()
            return START_NOT_STICKY
        }

        stopAll()

        val user = intent?.getStringExtra("u") ?: return START_NOT_STICKY
        val pass = intent?.getStringExtra("p") ?: return START_NOT_STICKY
        proxyHost = intent?.getStringExtra("h") ?: return START_NOT_STICKY
        proxyPort = intent?.getIntExtra("port", 8080) ?: 8080
        val proto = intent?.getStringExtra("proto") ?: "http"

        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, buildNotif(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(1, buildNotif())
        }

        Thread {
            try {
                val resolved = try {
                    InetAddress.getAllByName(proxyHost).toList()
                } catch (_: Exception) { emptyList() }

                val builder = Builder()
                    .setSession("ZYX Proxy")
                    .addAddress("10.111.222.1", 24)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer("8.8.8.8")
                    .addDnsServer("1.1.1.1")
                    .setMtu(1500)
                if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)

                if (Build.VERSION.SDK_INT >= 33) {
                    try {
                        builder.excludeRoute(IpPrefix(InetAddress.getByName("8.8.8.8"), 32))
                        builder.excludeRoute(IpPrefix(InetAddress.getByName("8.8.4.4"), 32))
                        builder.excludeRoute(IpPrefix(InetAddress.getByName("1.1.1.1"), 32))
                        builder.excludeRoute(IpPrefix(InetAddress.getByName("1.0.0.1"), 32))
                        for (a in resolved) {
                            if (a is Inet4Address) builder.excludeRoute(IpPrefix(a, 32))
                        }
                    } catch (_: Exception) {}
                }

                val pfd = builder.establish() ?: run { stopSelf(); return@Thread }
                tun = pfd

                val proxyType = if (proto.equals("socks5", true)) "socks5" else "http"
                val proxyAddr = "$proxyHost:$proxyPort"

                System.loadLibrary("gojni")

                val method = findStartMethod()
                if (method == null) {
                    android.util.Log.e("HttpVpnService", "startTun2Socks method not found")
                    stopSelf()
                    return@Thread
                }

                method.invoke(null, pfd.fd.toLong(), 1500L, proxyType, proxyAddr, user, pass, "drop")
                android.util.Log.i("HttpVpnService", "go-tun2socks started fd=${pfd.fd}")
            } catch (e: Throwable) {
                android.util.Log.e("HttpVpnService", "start fail: ${e.message}", e)
                stopSelf()
            }
        }.start()

        return START_STICKY
    }

    private fun findStartMethod(): Method? {
        val classes = listOf("mobile.Mobile", "tun2socks.Tun2Socks", "go.mobile.Mobile")
        for (cn in classes) {
            try {
                val cls = Class.forName(cn)
                for (m in cls.methods) {
                    if (m.name.equals("startTun2Socks", ignoreCase = true) && m.parameterTypes.size == 7) {
                        return m
                    }
                }
            } catch (_: Throwable) {}
        }
        return null
    }

    private fun stopAll() {
        try { tun?.close() } catch (_: Exception) {}
        tun = null
    }

    override fun onRevoke() {
        stopAll()
        try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) { stopForeground(true) }
        stopSelf()
        super.onRevoke()
    }

    private fun buildNotif(): Notification {
        val ch = "zyx_vpn"
        if (Build.VERSION.SDK_INT >= 26) {
            val mgr = getSystemService(NotificationManager::class.java)
            if (mgr.getNotificationChannel(ch) == null) {
                mgr.createNotificationChannel(NotificationChannel(ch, "VPN", NotificationManager.IMPORTANCE_LOW))
            }
        }
        val nb = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, ch) else Notification.Builder(this)
        return nb.setContentTitle("ZYX PROXY APPS")
            .setContentText("Tersambung: $proxyHost:$proxyPort")
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setOngoing(true)
            .build()
    }

    override fun onDestroy() {
        stopAll()
        try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) { stopForeground(true) }
        super.onDestroy()
    }
}
