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

    fun handlePacket(packet: ByteArray, outTun: OutputStream) {
        if (packet.size < 20) return
        val ver = (packet[0].toInt() and 0xF0) shr 4
        if (ver != 4) return
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (packet.size < ihl) return
        val proto = packet[9].toInt() and 0xFF
        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)

        if (proto == 6) handleTcp(packet, ihl, srcIp, dstIp, outTun)
        else if (proto == 17) handleUdp(packet, ihl, srcIp, dstIp, outTun)
    }

    private fun handleTcp(packet: ByteArray, ihl: Int, srcIp: ByteArray, dstIp: ByteArray, outTun: OutputStream) {
        if (packet.size < ihl + 20) return
        val srcPort = u16(packet, ihl)
        val dstPort = u16(packet, ihl + 2)
        val seq = u32(packet, ihl + 4)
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
                    sock.soTimeout = 30000
                    val o = sock.getOutputStream()
                    if (!doConnect(o, sock.getInputStream(), dstIpStr, dstPort)) {
                        sock.close(); return@execute
                    }
                    val flow = TcpFlow(key, sock, o, sock.getInputStream(), srcIp, dstIp, srcPort, dstPort)
                    flow.clientSeq = seq + 1
                    flow.serverSeq = 0
                    flows[key] = flow
                    outTun.write(buildTcp(dstIp, srcIp, dstPort, srcPort, 0, seq + 1, 0x12, ByteArray(0)))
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
            flow.close(); flows.remove(key); return
        }
        if (isFin) {
            outTun.write(buildTcp(dstIp, srcIp, dstPort, srcPort, flow.serverSeq, seq + 1, 0x11, ByteArray(0)))
            flow.close(); flows.remove(key); return
        }
        if (payload.isNotEmpty()) {
            pool.execute {
                try {
                    synchronized(flow.out) {
                        flow.out.write(payload); flow.out.flush()
                    }
                    flow.clientSeq = seq + payload.size
                    outTun.write(buildTcp(dstIp, srcIp, dstPort, srcPort, flow.serverSeq, flow.clientSeq, 0x10, ByteArray(0)))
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
                    val seqNow = flow.serverSeq
                    flow.serverSeq += n
                    outTun.write(buildTcp(
                        flow.dstIp, flow.srcIp, flow.dstPort, flow.srcPort,
                        seqNow, flow.clientSeq, 0x18, buf.copyOf(n)
                    ))
                }
            } catch (_: Exception) {}
            try {
                outTun.write(buildTcp(
                    flow.dstIp, flow.srcIp, flow.dstPort, flow.srcPort,
                    flow.serverSeq, flow.clientSeq, 0x11, ByteArray(0)
                ))
            } catch (_: Exception) {}
            flow.close(); flows.remove(flow.key)
        }
    }

    private fun handleUdp(packet: ByteArray, ihl: Int, srcIp: ByteArray, dstIp: ByteArray, outTun: OutputStream) {
        if (packet.size < ihl + 8) return
        val srcPort = u16(packet, ihl)
        val dstPort = u16(packet, ihl + 2)
        val len = u16(packet, ihl + 4)
        val pStart = ihl + 8
        val pLen = maxOf(0, len - 8)
        if (pStart + pLen > packet.size) return
        val payload = packet.copyOfRange(pStart, pStart + pLen)

        if (dstPort != 53) return  // cuma DNS

        pool.execute {
            var sock: Socket? = null
            try {
                sock = Socket()
                sock.connect(InetSocketAddress(proxyHost, proxyPort), 10000)
                sock.soTimeout = 10000
                val o = sock.getOutputStream()
                if (!doConnect(o, sock.getInputStream(), ipToStr(dstIp), 53)) {
                    sock.close(); return@execute
                }
                val dnsTcp = ByteArray(2 + payload.size)
                dnsTcp[0] = ((payload.size shr 8) and 0xFF).toByte()
                dnsTcp[1] = (payload.size and 0xFF).toByte()
                System.arraycopy(payload, 0, dnsTcp, 2, payload.size)
                o.write(dnsTcp); o.flush()
                val inp = sock.getInputStream()
                val hi = inp.read(); val lo = inp.read()
                if (hi < 0 || lo < 0) return@execute
                val respLen = (hi shl 8) or lo
                val resp = ByteArray(respLen)
                var read = 0
                while (read < respLen) {
                    val r = inp.read(resp, read, respLen - read)
                    if (r <= 0) break
                    read += r
                }
                outTun.write(buildUdp(dstIp, srcIp, 53, srcPort, resp))
            } catch (e: Exception) {
                Log.w("ProxyTunnel", "DNS fail: ${e.message}")
            } finally {
                try { sock?.close() } catch (_: Exception) {}
            }
        }
    }

    private fun doConnect(out: OutputStream, input: InputStream, host: String, port: Int): Boolean {
        val auth = Base64.encodeToString("$proxyUser:$proxyPass".toByteArray(), Base64.NO_WRAP)
        val req = "CONNECT $host:$port HTTP/1.1\r\nHost: $host:$port\r\nProxy-Authorization: Basic $auth\r\nProxy-Connection: keep-alive\r\n\r\n"
        out.write(req.toByteArray()); out.flush()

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
        val line = String(resp, 0, minOf(total, 80)).substringBefore("\r\n")
        if (!line.contains(" 200 ")) {
            Log.w("ProxyTunnel", "CONNECT rejected: $line")
            return false
        }
        return true
    }

    private fun buildTcp(srcIp: ByteArray, dstIp: ByteArray, srcPort: Int, dstPort: Int, seq: Int, ack: Int, flags: Int, payload: ByteArray): ByteArray {
        val totalLen = 40 + payload.size
        val a = ByteArray(totalLen)
        var p = 0
        a[p++] = 0x45; a[p++] = 0
        a[p++] = ((totalLen shr 8) and 0xFF).toByte(); a[p++] = (totalLen and 0xFF).toByte()
        a[p++] = 0; a[p++] = 0; a[p++] = 0x40; a[p++] = 0
        a[p++] = 64; a[p++] = 6; a[p++] = 0; a[p++] = 0
        System.arraycopy(srcIp, 0, a, p, 4); p += 4
        System.arraycopy(dstIp, 0, a, p, 4); p += 4
        a[p++] = ((srcPort shr 8) and 0xFF).toByte(); a[p++] = (srcPort and 0xFF).toByte()
        a[p++] = ((dstPort shr 8) and 0xFF).toByte(); a[p++] = (dstPort and 0xFF).toByte()
        a[p++] = ((seq ushr 24) and 0xFF).toByte(); a[p++] = ((seq ushr 16) and 0xFF).toByte()
        a[p++] = ((seq ushr 8) and 0xFF).toByte(); a[p++] = (seq and 0xFF).toByte()
        a[p++] = ((ack ushr 24) and 0xFF).toByte(); a[p++] = ((ack ushr 16) and 0xFF).toByte()
        a[p++] = ((ack ushr 8) and 0xFF).toByte(); a[p++] = (ack and 0xFF).toByte()
        a[p++] = (5 shl 4).toByte(); a[p++] = (flags and 0xFF).toByte()
        a[p++] = 0xFF.toByte(); a[p++] = 0xFF.toByte()
        a[p++] = 0; a[p++] = 0; a[p++] = 0; a[p++] = 0
        if (payload.isNotEmpty()) System.arraycopy(payload, 0, a, p, payload.size)
        val ipChk = checksum(a, 0, 20)
        a[10] = ((ipChk shr 8) and 0xFF).toByte(); a[11] = (ipChk and 0xFF).toByte()
        val tcpChk = tChk(srcIp, dstIp, 6, a, 20, a.size - 20)
        a[36] = ((tcpChk shr 8) and 0xFF).toByte(); a[37] = (tcpChk and 0xFF).toByte()
        return a
    }

    private fun buildUdp(srcIp: ByteArray, dstIp: ByteArray, srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
        val totalLen = 28 + payload.size
        val a = ByteArray(totalLen)
        var p = 0
        a[p++] = 0x45; a[p++] = 0
        a[p++] = ((totalLen shr 8) and 0xFF).toByte(); a[p++] = (totalLen and 0xFF).toByte()
        a[p++] = 0; a[p++] = 0; a[p++] = 0x40; a[p++] = 0
        a[p++] = 64; a[p++] = 17; a[p++] = 0; a[p++] = 0
        System.arraycopy(srcIp, 0, a, p, 4); p += 4
        System.arraycopy(dstIp, 0, a, p, 4); p += 4
        a[p++] = ((srcPort shr 8) and 0xFF).toByte(); a[p++] = (srcPort and 0xFF).toByte()
        a[p++] = ((dstPort shr 8) and 0xFF).toByte(); a[p++] = (dstPort and 0xFF).toByte()
        val udpLen = 8 + payload.size
        a[p++] = ((udpLen shr 8) and 0xFF).toByte(); a[p++] = (udpLen and 0xFF).toByte()
        a[p++] = 0; a[p++] = 0
        if (payload.isNotEmpty()) System.arraycopy(payload, 0, a, p, payload.size)
        val ipChk = checksum(a, 0, 20)
        a[10] = ((ipChk shr 8) and 0xFF).toByte(); a[11] = (ipChk and 0xFF).toByte()
        val uChk = tChk(srcIp, dstIp, 17, a, 20, a.size - 20)
        a[26] = ((uChk shr 8) and 0xFF).toByte(); a[27] = (uChk and 0xFF).toByte()
        return a
    }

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

    private fun tChk(src: ByteArray, dst: ByteArray, proto: Int, data: ByteArray, off: Int, len: Int): Int {
        var sum = 0
        for (i in 0 until 4) sum += ((src[i].toInt() and 0xFF) shl 8) or (dst[i].toInt() and 0xFF)
        sum += proto
        sum += len
        val end = off + len
        var i = off
        while (i < end) {
            val hi = data[i].toInt() and 0xFF
            val lo = if (i + 1 < end) data[i + 1].toInt() and 0xFF else 0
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
        fun close() { try { socket.close() } catch (_: Exception) {} }
    }
}
