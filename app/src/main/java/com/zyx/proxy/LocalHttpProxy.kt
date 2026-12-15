package com.zyx.proxy

import android.util.Base64
import java.io.BufferedInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors

class LocalHttpProxy(
    private val upstreamHost: String,
    private val upstreamPort: Int,
    private val username: String,
    private val password: String
) {
    private var serverSocket: ServerSocket? = null
    private var running = false
    private val pool = Executors.newCachedThreadPool()
    private val authHeader = "Basic " + Base64.encodeToString("$username:$password".toByteArray(), Base64.NO_WRAP)

    fun start(): Int {
        serverSocket = ServerSocket(0, 100, InetAddress.getByName("127.0.0.1"))
        running = true
        pool.execute {
            while (running) {
                try {
                    val c = serverSocket?.accept() ?: break
                    pool.execute { handleClient(c) }
                } catch (_: Exception) {}
            }
        }
        return serverSocket?.localPort ?: 0
    }

    private fun handleClient(client: Socket) {
        var upstream: Socket? = null
        try {
            client.soTimeout = 30000
            val cin = BufferedInputStream(client.getInputStream())
            val cout = client.getOutputStream()
            val reqLine = readLine(cin) ?: return
            val headers = mutableListOf<String>()
            while (true) {
                val l = readLine(cin) ?: break
                if (l.isEmpty()) break
                headers.add(l)
            }
            val parts = reqLine.split(" ")
            if (parts.size < 3) return
            val method = parts[0]
            val target = parts[1]

            upstream = Socket()
            upstream.connect(InetSocketAddress(upstreamHost, upstreamPort), 10000)
            upstream.soTimeout = 30000
            val uin = BufferedInputStream(upstream.getInputStream())
            val uout = upstream.getOutputStream()

            if (method.equals("CONNECT", true)) {
                val req = "CONNECT $target HTTP/1.1\r\nHost: $target\r\nProxy-Authorization: $authHeader\r\nProxy-Connection: keep-alive\r\n\r\n"
                uout.write(req.toByteArray()); uout.flush()
                val respLine = readLine(uin) ?: return
                while (true) { val l = readLine(uin) ?: break; if (l.isEmpty()) break }
                if (!respLine.contains("200")) {
                    cout.write("HTTP/1.1 502 Bad Gateway\r\n\r\n".toByteArray()); cout.flush()
                    return
                }
                cout.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray()); cout.flush()
                val t1 = pool.submit { pipe(cin, uout) }
                val t2 = pool.submit { pipe(uin, cout) }
                try { t1.get() } catch (_: Exception) {}
                try { t2.get() } catch (_: Exception) {}
            } else {
                val sb = StringBuilder()
                sb.append("$reqLine\r\n")
                for (h in headers) { if (h.startsWith("Proxy-", true)) continue; sb.append("$h\r\n") }
                sb.append("Proxy-Authorization: $authHeader\r\n\r\n")
                uout.write(sb.toString().toByteArray()); uout.flush()
                pipe(uin, cout)
            }
        } catch (_: Exception) {
        } finally {
            try { upstream?.close() } catch (_: Exception) {}
            try { client.close() } catch (_: Exception) {}
        }
    }

    private fun readLine(i: InputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val b = i.read()
            if (b == -1) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\n'.code) return sb.toString().trimEnd('\r')
            sb.append(b.toChar())
        }
    }

    private fun pipe(i: InputStream, o: OutputStream) {
        try {
            val buf = ByteArray(8192)
            while (true) {
                val n = i.read(buf)
                if (n <= 0) break
                o.write(buf, 0, n); o.flush()
            }
        } catch (_: Exception) {}
    }

    fun stop() {
        running = false
        try { serverSocket?.close() } catch (_: Exception) {}
        pool.shutdownNow()
    }
}
