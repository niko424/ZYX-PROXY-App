package com.zyxproxy.apps

import android.util.Base64
import android.util.Log
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import kotlin.concurrent.thread

class ProxyTunnel(
    private val proxyHost: String,
    private val proxyPort: Int,
    private val proxyUser: String,
    private val proxyPass: String
) {
    private val pool = Executors.newCachedThreadPool()
    private val flows = ConcurrentHashMap<String, TcpFlow>()

    // ================= TUN entry =================
    fun handlePacket(packet: ByteArray, outTun: OutputStream) {
        if (packet.size < 20) return
        val ver = (packet[0].toInt() and 0xF0) shr 4
        if (ver != 4) return
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (packet.size < ihl) return
        val proto = packet[9].toInt() and 0xFF
        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)

        when (proto) {
            6 -> handleTcp(packet, ihl, srcIp, dstIp, outTun)
            17 -> handleUdp(packet, ihl, srcIp, dstIp, outTun)
        }
    }

    // ================= TCP =================
    private fun handleTcp(packet: ByteArray, ihl: Int, srcIp: ByteArray, dstIp: ByteArray, outTun: OutputStream) {
        if (packet.size < ihl + 20) return
        val srcPort = u16(packet, ihl)
        val dstPort = u16(packet, ihl + 2)
        val seq = u32(packet, ihl + 4)
        val ack = u32(packet, ihl + 8)
        val dataOff = ((packet[ihl + 12].toInt() and 0xF0) shr 4) * 4
        val flags = packet[ihl + 13].toInt() and 0x3F
        val payloadStart = ihl + dataOff
        val payload = if (payloadStart < packet.size) packet.copyOfRange(payloadStart, packet.size) else ByteArray(0)

        val dstIpStr = ipToStr(dstIp)
        val key = "$dstIpStr:$dstPort"
        val isSyn = (flags and 0x02) != 0
        val isFin = (flags and 0x01) != 0
        val isRst = (flags and 0x04) != 0
        val isAck = (flags and 0x10) != 0

        if (isSyn && !isAck) {
            if (flows.containsKey(key)) return
            pool.execute {
                val sock = Socket()
                try {
                    sock.connect(InetSocketAddress(proxyHost, proxyPort), 10000)
                    val o = sock.getOutputStream()
                    if (!doConnectHandshake(o, sock.getInputStream(), dstIpStr, dstPort)) {
                        sock.close(); return@execute
                    }
                    val flow = TcpFlow(key, sock, o, sock.getInputStream(), srcIp, dstIp, srcPort, dstPort)
                    flow.clientSeq = seq
                    flows[key] = flow
                    // SYN-ACK ke client
                    outTun.write(buildTcpPacket(dstIp, srcIp, dstPort, srcPort, 0, seq + 1, 0x12, ByteArray(0)))
                    startReader(flow, outTun)
                } catch (e: Exception) {
                    Log.w("ProxyTunnel", "SYN fail $key: ${e.message}")
                    try { sock.close() } catch (_: Exception) {}
                }
            }
            return
        }

        val flow = flows[key] ?: return

        if (isRst) {
            flow.close()
            flows.remove(key)
            return
        }

        if (isFin) {
            // ack FIN client
            outTun.write(buildTcpPacket(dstIp, srcIp, dstPort, srcPort, flow.serverSeq, seq + 1, 0x11, ByteArray(0)))
            flow.close()
            flows.remove(key)
            return
        }

        if (payload.isNotEmpty()) {
            pool.execute {
                try {
                    synchronized(flow.out) {
                        flow.out.write(payload)
                        flow.out.flush()
                    }
                    flow.clientSeq = seq + payload.size
                    outTun.write(buildTcpPacket(dstIp, srcIp, dstPort, srcPort, flow.serverSeq, flow.clientSeq, 0x10, ByteArray(0)))
                } catch (_: Exception) {}
            }
        }
    }

    private fun startReader(flow: TcpFlow, outTun: OutputStream) {
        thread {
            val buf = ByteArray(16384)
            try {
                while (true) {
                    val n = flow.input.read(buf)
                    if (n <= 0) break
                    val data = buf.copyOf(n)
                    val seqForClient = flow.serverSeq
                    flow.serverSeq += n
                    outTun.write(buildTcpPacket(
                        flow.dstIp, flow.srcIp, flow.dstPort, flow.srcPort,
                        seqForClient, flow.clientSeq + 1, 0x18, data
                    ))
                }
            } catch (_: Exception) {}
            try {
                outTun.write(buildTcpPacket(
                    flow.dstIp, flow.srcIp, flow.dstPort, flow.srcPort,
                    flow.serverSeq, flow.clientSeq + 1, 0x11, ByteArray(0)
                ))
            } catch (_: Exception) {}
            flow.close()
            flows.remove(flow.key)
        }
    }

    // ================= UDP (DNS only) =================
    private fun handleUdp(packet: ByteArray, ihl: Int, srcIp: ByteArray, dstIp: ByteArray, outTun: OutputStream) {
        if (packet.size < ihl + 8) return
        val srcPort = u16(packet, ihl)
        val dstPort = u16(packet, ihl + 2)
        val len = u16(packet, ihl + 4)
        val payloadStart = ihl + 8
        val payloadLen = maxOf(0, len - 8)
        if (payloadStart + payloadLen > packet.size) return
        val payload = packet.copyOfRange(payloadStart, payloadStart + payloadLen)

        // Cuma DNS (port 53) yang di-handle; UDP lain drop
        if (dstPort != 53) return

        pool.execute {
            val target = ipToStr(dstIp)
            var sock: Socket? = null
            try {
                sock = Socket()
                sock.connect(InetSocketAddress(proxyHost, proxyPort), 10000)
                val o = sock.getOutputStream()
                if (!doConnectHandshake(o, sock.getInputStream(), target, 53)) {
                    sock.close(); return@execute
                }
                // DNS over TCP: 2 byte length prefix
                val dnsTcp = ByteArray(2 + payload.size)
                dnsTcp[0] = ((payload.size shr 8) and 0xFF).toByte()
                dnsTcp[1] = (payload.size and 0xFF).toByte()
                System.arraycopy(payload, 0, dnsTcp, 2, payload.size)
                o.write(dnsTcp)
                o.flush()

                // baca response: 2 byte len + body
                val inp = sock.getInputStream()
                val lenHi = inp.read()
                val lenLo = inp.read()
                if (lenHi < 0 || lenLo < 0) return@execute
                val respLen = (lenHi shl 8) or lenLo
                val resp = ByteArray(respLen)
                var read = 0
                while (read < respLen) {
                    val r = inp.read(resp, read, respLen - read)
                    if (r <= 0) break
                    read += r
                }

                outTun.write(buildUdpPacket(dstIp, srcIp, 53, srcPort, resp))
            } catch (e: Exception) {
                Log.w("ProxyTunnel", "DNS fail: ${e.message}")
            } finally {
                try { sock?.close() } catch (_: Exception) {}
            }
        }
    }

    // ================= HTTP CONNECT helper =================
    private fun doConnectHandshake(out: OutputStream, input: InputStream, host: String, port: Int): Boolean {
        val auth = Base64.encodeToString("$proxyUser:$proxyPass".toByteArray(), Base64.NO_WRAP)
        val req = "CONNECT $host:$port HTTP/1.1\r\n" +
                  "Host: $host:$port\r\n" +
                  "Proxy-Authorization: Basic $auth\r\n" +
                  "Proxy-Connection: keep-alive\r\n\r\n"
        out.write(req.toByteArray())
        out.flush()

        val resp = ByteArray(512)
        var total = 0
        while (total < resp.size) {
            val b = input.read()
            if (b < 0) break
            resp[total++] = b.toByte()
            if (total >= 4 &&
                resp[total - 4] == '\r'.code.toByte() &&
                resp[total - 3] == '\n'.code.toByte() &&
                resp[total - 2] == '\r'.code.toByte() &&
                resp[total - 1] == '\n'.code.toByte()) break
        }
        val firstLine = String(resp, 0, minOf(total, 80)).substringBefore("\r\n")
        if (!firstLine.contains(" 200 ")) {
            Log.w("ProxyTunnel", "CONNECT rejected: $firstLine")
            return false
        }
        return true
    }

    // ================= packet builders =================
    private fun buildTcpPacket(
        srcIp: ByteArray, dstIp: ByteArray,
        srcPort: Int, dstPort: Int,
        seq: Int, ack: Int, flags: Int,
        payload: ByteArray
    ): ByteArray {
        val totalLen = 20 + 20 + payload.size
        val arr = ByteArray(totalLen)
        var p = 0
        arr[p++] = 0x45; arr[p++] = 0x00
        arr[p++] = ((totalLen shr 8) and 0xFF).toByte()
        arr[p++] = (totalLen and 0xFF).toByte()
        arr[p++] = 0; arr[p++] = 0
        arr[p++] = 0x40; arr[p++] = 0x00
        arr[p++] = 64; arr[p++] = 6
        arr[p++] = 0; arr[p++] = 0
        System.arraycopy(srcIp, 0, arr, p, 4); p += 4
        System.arraycopy(dstIp, 0, arr, p, 4); p += 4
        arr[p++] = ((srcPort shr 8) and 0xFF).toByte()
        arr[p++] = (srcPort and 0xFF).toByte()
        arr[p++] = ((dstPort shr 8) and 0xFF).toByte()
        arr[p++] = (dstPort and 0xFF).toByte()
        arr[p++] = ((seq ushr 24) and 0xFF).toByte()
        arr[p++] = ((seq ushr 16) and 0xFF).toByte()
        arr[p++] = ((seq ushr 8) and 0xFF).toByte()
        arr[p++] = (seq and 0xFF).toByte()
        arr[p++] = ((ack ushr 24) and 0xFF).toByte()
        arr[p++] = ((ack ushr 16) and 0xFF).toByte()
        arr[p++] = ((ack ushr 8) and 0xFF).toByte()
        arr[p++] = (ack and 0xFF).toByte()
        arr[p++] = (5 shl 4).toByte()
        arr[p++] = (flags and 0xFF).toByte()
        arr[p++] = 0xFF.toByte(); arr[p++] = 0xFF.toByte()
        arr[p++] = 0; arr[p++] = 0; arr[p++] = 0; arr[p++] = 0
        if (payload.isNotEmpty()) System.arraycopy(payload, 0, arr, p, payload.size)
        val ipChk = checksum(arr, 0, 20)
        arr[10] = ((ipChk shr 8) and 0xFF).toByte()
        arr[11] = (ipChk and 0xFF).toByte()
        val tcpChk = transportChecksum(srcIp, dstIp, 6, arr, 20, arr.size - 20)
        arr[36] = ((tcpChk shr 8) and 0xFF).toByte()
        arr[37] = (tcpChk and 0xFF).toByte()
        return arr
    }

    private fun buildUdpPacket(
        srcIp: ByteArray, dstIp: ByteArray,
        srcPort: Int, dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val totalLen = 20 + 8 + payload.size
        val arr = ByteArray(totalLen)
        var p = 0
        arr[p++] = 0x45; arr[p++] = 0x00
        arr[p++] = ((totalLen shr 8) and 0xFF).toByte()
        arr[p++] = (totalLen and 0xFF).toByte()
        arr[p++] = 0; arr[p++] = 0
        arr[p++] = 0x40; arr[p++] = 0x00
        arr[p++] = 64; arr[p++] = 17
        arr[p++] = 0; arr[p++] = 0
        System.arraycopy(srcIp, 0, arr, p, 4); p += 4
        System.arraycopy(dstIp, 0, arr, p, 4); p += 4
        arr[p++] = ((srcPort shr 8) and 0xFF).toByte()
        arr[p++] = (srcPort and 0xFF).toByte()
        arr[p++] = ((dstPort shr 8) and 0xFF).toByte()
        arr[p++] = (dstPort and 0xFF).toByte()
        val udpLen = 8 + payload.size
        arr[p++] = ((udpLen shr 8) and 0xFF).toByte()
        arr[p++] = (udpLen and 0xFF).toByte()
        arr[p++] = 0; arr[p++] = 0
        if (payload.isNotEmpty()) System.arraycopy(payload, 0, arr, p, payload.size)
        val ipChk = checksum(arr, 0, 20)
        arr[10] = ((ipChk shr 8) and 0xFF).toByte()
        arr[11] = (ipChk and 0xFF).toByte()
        val udpChk = transportChecksum(srcIp, dstIp, 17, arr, 20, arr.size - 20)
        arr[26] = ((udpChk shr 8) and 0xFF).toByte()
        arr[27] = (udpChk and 0xFF).toByte()
        return arr
    }

    // ================= helpers =================
    private fun u16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    private fun u32(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 24) or
        ((b[off + 1].toInt() and 0xFF) shl 16) or
        ((b[off + 2].toInt() and 0xFF) shl 8) or
        (b[off + 3].toInt() and 0xFF)

    private fun ipToStr(ip: ByteArray): String =
        "${ip[0].toInt() and 0xFF}.${ip[1].toInt() and 0xFF}.${ip[2].toInt() and 0xFF}.${ip[3].toInt() and 0xFF}"

    private fun checksum(data: ByteArray, off: Int, len: Int): Int {
        var sum = 0
        var i = off
        val end = off + len
        while (i < end) {
            val hi = data[i].toInt() and 0xFF
            val lo = if (i + 1 < end) data[i + 1].toInt() and 0xFF else 0
            sum += (hi shl 8) or lo
            i += 2
        }
        while ((sum shr 16) != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv() and 0xFFFF
    }

    private fun transportChecksum(src: ByteArray, dst: ByteArray, proto: Int, tcp: ByteArray, off: Int, len: Int): Int {
        var sum = 0
        for (i in 0 until 4) sum += ((src[i].toInt() and 0xFF) shl 8) or (dst[i].toInt() and 0xFF)
        sum += proto
        sum += len
        val end = off + len
        var i = off
        while (i < end) {
            val hi = tcp[i].toInt() and 0xFF
            val lo = if (i + 1 < end) tcp[i + 1].toInt() and 0xFF else 0
            sum += (hi shl 8) or lo
            i += 2
        }
        while ((sum shr 16) != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv() and 0xFFFF
    }

    fun closeAll() {
        flows.values.forEach { it.close() }
        flows.clear()
        pool.shutdownNow()
    }

    // ================= flow state =================
    inner class TcpFlow(
        val key: String,
        val socket: Socket,
        val out: OutputStream,
        val input: InputStream,
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int
    ) {
        @Volatile var clientSeq: Int = 0
        @Volatile var serverSeq: Int = 0
        fun close() {
            try { socket.close() } catch (_: Exception) {}
        }
    }
}
