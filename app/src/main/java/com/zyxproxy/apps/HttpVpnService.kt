package com.zyxproxy.apps

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.io.File
import java.net.InetAddress

class HttpVpnService : VpnService() {
    private var tun: ParcelFileDescriptor? = null
    private var rawFd = -1
    @Volatile private var alive = false
    private var procTun: Process? = null
    private var proxyHost = ""
    private var proxyPort = 0

    override fun onStartCommand(i: Intent?, f: Int, s: Int): Int {
        if (i?.getBooleanExtra("stop", false) == true) {
            stopAll()
            try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) { stopForeground(true) }
            stopSelf()
            return START_NOT_STICKY
        }

        stopAll()

        val user = i?.getStringExtra("u") ?: return START_NOT_STICKY
        val pass = i?.getStringExtra("p") ?: return START_NOT_STICKY
        proxyHost = i?.getStringExtra("h") ?: return START_NOT_STICKY
        proxyPort = i?.getIntExtra("port", 8080) ?: 8080

        startForeground(1, buildNotif())

        val b = Builder().setSession("ZYX Proxy")
            .addAddress("10.111.222.1", 24)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("8.8.8.8")
            .addDnsServer("1.1.1.1")
            .setMtu(1500)
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)
        if (Build.VERSION.SDK_INT >= 33) {
            try {
                b.excludeRoute(IpPrefix(InetAddress.getByName("8.8.8.8"), 32))
                b.excludeRoute(IpPrefix(InetAddress.getByName("8.8.4.4"), 32))
                b.excludeRoute(IpPrefix(InetAddress.getByName("1.1.1.1"), 32))
                b.excludeRoute(IpPrefix(InetAddress.getByName("1.0.0.1"), 32))
            } catch (_: Exception) {}
        }

        val pfd = b.establish()
        if (pfd == null) { stopSelf(); return START_NOT_STICKY }
        tun = pfd
        rawFd = pfd.detachFd()

        try {
            val bin = File(applicationInfo.nativeLibraryDir, "libtun2socks.so")
            bin.setExecutable(true)
            val proxyUrl = "http://$user:$pass@$proxyHost:$proxyPort"
            val cmd = listOf(
                bin.absolutePath,
                "-device", "fd://$rawFd",
                "-proxy", proxyUrl,
                "-loglevel", "info"
            )
            procTun = ProcessBuilder(cmd)
                .redirectErrorStream(true)
                .redirectOutput(File(filesDir, "tun2socks.log"))
                .start()
            alive = true
        } catch (e: Exception) {
            android.util.Log.e("HttpVpnService", "spawn fail: ${e.message}")
            stopSelf()
        }
        return START_STICKY
    }

    private fun stopAll() {
        alive = false
        try { procTun?.destroy() } catch (_: Exception) {}
        procTun = null
        if (rawFd >= 0) {
            try { ParcelFileDescriptor.adoptFd(rawFd).close() } catch (_: Exception) {}
            rawFd = -1
        }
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
            if (mgr.getNotificationChannel(ch) == null)
                mgr.createNotificationChannel(NotificationChannel(ch, "VPN", NotificationManager.IMPORTANCE_LOW))
        }
        return Notification.Builder(this, ch)
            .setContentTitle("ZYX PROXY APPS")
            .setContentText("Tersambung: $proxyHost:$proxyPort")
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .build()
    }

    override fun onDestroy() {
        stopAll()
        try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) { stopForeground(true) }
        super.onDestroy()
    }
}
