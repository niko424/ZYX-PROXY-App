package com.zyxproxy.apps

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream

class HttpVpnService : VpnService() {
    private var tun: ParcelFileDescriptor? = null
    @Volatile private var alive = false
    private var tunnel: ProxyTunnel? = null
    private var proxyHost = ""
    private var proxyPort = 0

    override fun onStartCommand(i: Intent?, f: Int, s: Int): Int {
        if (i?.getBooleanExtra("stop", false) == true) {
            stopTun()
            try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) { stopForeground(true) }
            stopSelf()
            return START_NOT_STICKY
        }

        stopTun()

        val user = i?.getStringExtra("u") ?: return START_NOT_STICKY
        val pass = i?.getStringExtra("p") ?: return START_NOT_STICKY
        proxyHost = i?.getStringExtra("h") ?: return START_NOT_STICKY
        proxyPort = i?.getIntExtra("port", 8080) ?: 8080

        startForeground(1, buildNotif())

        val b = Builder().setSession("ZYX Proxy")
            .addAddress("10.111.222.1", 24)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")
            .setMtu(1500)
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)

        tun = b.establish()
        if (tun == null) {
            stopSelf()
            return START_NOT_STICKY
        }

        tunnel = ProxyTunnel(proxyHost, proxyPort, user, pass)
        alive = true
        Thread { loopTun() }.start()
        return START_STICKY
    }

    private fun loopTun() {
        val fd = tun?.fileDescriptor ?: return
        val inp = FileInputStream(fd)
        val out = FileOutputStream(fd)
        val buf = ByteArray(32767)
        while (alive) {
            val n = try { inp.read(buf) } catch (_: Exception) { -1 }
            if (n <= 0) break
            val packet = buf.copyOf(n)
            try { tunnel?.handlePacket(packet, out) } catch (_: Exception) {}
        }
    }

    private fun stopTun() {
        alive = false
        try { tunnel?.closeAll() } catch (_: Exception) {}
        tunnel = null
        try { tun?.close() } catch (_: Exception) {}
        tun = null
    }

    override fun onRevoke() {
        stopTun()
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
        return Notification.Builder(this, ch)
            .setContentTitle("ZYX PROXY APPS")
            .setContentText("Tersambung: $proxyHost:$proxyPort")
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .build()
    }

    override fun onDestroy() {
        stopTun()
        try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) { stopForeground(true) }
        super.onDestroy()
    }
}
