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
import java.io.File
import java.io.FileDescriptor
import java.net.Inet4Address
import java.net.InetAddress

class HttpVpnService : VpnService() {
    private var tun: ParcelFileDescriptor? = null
    private var procTun: Process? = null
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

        // Resolve proxy IP sekali di sini, exclude dari VPN route biar gak loop
        val resolvedIps = try {
            InetAddress.getAllByName(proxyHost).toList()
        } catch (_: Exception) {
            emptyList()
        }
        val proxyIp = resolvedIps.firstOrNull { it is Inet4Address }?.hostAddress ?: proxyHost

        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, buildNotif(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(1, buildNotif())
        }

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
                // DNS keluar lewat carrier (gak masuk tun)
                builder.excludeRoute(IpPrefix(InetAddress.getByName("8.8.8.8"), 32))
                builder.excludeRoute(IpPrefix(InetAddress.getByName("8.8.4.4"), 32))
                builder.excludeRoute(IpPrefix(InetAddress.getByName("1.1.1.1"), 32))
                builder.excludeRoute(IpPrefix(InetAddress.getByName("1.0.0.1"), 32))
                // PENTING: exclude IP proxy DataImpulse biar tun2socks gak loop
                for (addr in resolvedIps) {
                    if (addr is Inet4Address) {
                        builder.excludeRoute(IpPrefix(addr, 32))
                    }
                }
            } catch (_: Exception) {}
        }

        val pfd = try {
            builder.establish()
        } catch (e: Exception) {
            android.util.Log.e("HttpVpnService", "establish fail: ${e.message}")
            null
        }
        if (pfd == null) { stopSelf(); return START_NOT_STICKY }
        tun = pfd

        val rawFd = pfd.detachFd()
        try {
            val fdObj = FileDescriptor()
            fdObj.fd = rawFd
            android.system.Os.fcntlInt(fdObj, android.system.OsConstants.F_SETFD, 0)
        } catch (_: Exception) {}

        try {
            val bin = File(applicationInfo.nativeLibraryDir, "libtun2socks.so")
            bin.setExecutable(true)
            val scheme = if (proto.equals("socks5", true)) "socks5" else "http"
            val proxyUrl = "$scheme://$user:$pass@$proxyIp:$proxyPort"
            val logFile = File(filesDir, "tun2socks.log")
            procTun = ProcessBuilder(
                bin.absolutePath,
                "-device", "fd://$rawFd",
                "-proxy", proxyUrl,
                "-loglevel", "info"
            )
                .directory(filesDir)
                .redirectErrorStream(true)
                .redirectOutput(logFile)
                .start()
        } catch (e: Exception) {
            android.util.Log.e("HttpVpnService", "spawn fail: ${e.message}")
            stopSelf()
        }
        return START_STICKY
    }

    private fun stopAll() {
        try { procTun?.destroy() } catch (_: Exception) {}
        procTun = null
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
