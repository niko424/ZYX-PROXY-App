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
    private val flows = ConcurrentHashMap<String, Flow>()

    data class Flow(
        val key: String,
        val socket: Socket,
        val out: OutputStream,
        val inStream: InputStream
    )

    fun handlePacket(packet: ByteArray, outTun: OutputStream) {
        if (packet.size < 20) return
        val ipVer = (packet[0].toInt() and 0xF0) shr 4
        if (ipVer != 4) return

        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (packet.size < ihl) return
        val proto = packet[9].toInt() and 0xFF
        if (proto != 6) return

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        val srcPort = u16(packet, ihl)
        val dstPort = u16(packet, ihl + 2)
        val seq = u32(packet, ihl + 4)
        val ack = u32(packet, ihl + 8)
        val dataOff = ((packet[ihl + 12].toInt() and 0xF0) shr 4) * 4
        val flags = packet[ihl + 13].toInt() and 0x3F
        val payloadStart = ihl + dataOff
        val payload = if (payloadStart < packet.size) packet.copyOfRange(payloadStart, packet.size) else ByteArray(0)

        val dstIpStr = "${dstIp[0].toInt() and 0xFF}.${dstIp[1].toInt() and 0xFF}.${dstIp[2].toInt() and 0xFF}.${dstIp[3].toInt() and 0xFF}"
        val key = "$dstIpStr:$dstPort"

        val isSyn = (flags and 0x02) != 0
        val isFin = (flags and 0x01) != 0
        val isRst = (flags and 0x04) != 0
        val isAck = (flags and 0x10) != 0

        if (isSyn && !isAck) {
            pool.execute {
                try {
                    val sock = Socket()
                    sock.connect(InetSocketAddress(proxyHost, proxyPort), 8000)
                    val o = sock.getOutputStream()
                    val auth = Base64.encodeToString("$proxyUser:$proxyPass".toByteArray(), Base64.NO_WRAP)
                    val req = "CONNECT $dstIpStr:$dstPort HTTP/1.1\r\nHost: $dstIpStr:$dstPort\r\nProxy-Authorization: Basic $auth\r\n\r\n"
                    o.write(req.toByteArray())
                    o.flush()
                    val input = sock.getInputStream()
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
                    val firstLine = String(resp, 0, minOf(total, 64)).substringBefore("\r\n")
                    if (!firstLine.contains(" 200 ")) {
                        Log.w("ProxyTunnel", "CONNECT rejected: $firstLine for $key")
                        sock.close()
                        return@execute
                    }
                    flows[key] = Flow(key, sock, o, input)
                    outTun.write(buildTcpPacket(srcIp, dstIp, srcPort, dstPort, 0, seq + 1, 0x12, ByteArray(0)))
                    thread {
                        try {
                            val buf = ByteArray(16384)
                            while (true) {
                                val n = input.read(buf)
                                if (n <= 0) break
                                outTun.write(buildTcpPacket(dstIp, srcIp, dstPort, srcPort, ack, seq + 1, 0x18, buf.copyOf(n)))
                            }
                        } catch (_: Exception) {}
                        flows.remove(key)
                        try { sock.close() } catch (_: Exception) {}
                    }
                } catch (e: Exception) {
                    Log.w("ProxyTunnel", "SYN fail $key: ${e.message}")
                }
            }
            return
        }

        if (isFin || isRst) {
            flows.remove(key)?.let { f -> try { f.socket.close() } catch (_: Exception) {} }
            return
        }

        val flow = flows[key] ?: return
        if (payload.isNotEmpty()) {
            pool.execute {
                try {
                    flow.out.write(payload)
                    flow.out.flush()
                    outTun.write(buildTcpPacket(srcIp, dstIp, srcPort, dstPort, ack + payload.size, seq + 1 + payload.size, 0x10, ByteArray(0)))
                } catch (_: Exception) {}
            }
        }
    }

    fun closeAll() {
        flows.values.forEach { try { it.socket.close() } catch (_: Exception) {} }
        flows.clear()
        pool.shutdownNow()
    }

    private fun u16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    private fun u32(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 24) or
        ((b[off + 1].toInt() and 0xFF) shl 16) or
        ((b[off + 2].toInt() and 0xFF) shl 8) or
        (b[off + 3].toInt() and 0xFF)

    private fun buildTcpPacket(
        srcIp: ByteArray, dstIp: ByteArray,
        srcPort: Int, dstPort: Int,
        seq: Int, ack: Int, flags: Int,
        payload: ByteArray
    ): ByteArray {
        val totalLen = 20 + 20 + payload.size
        val arr = ByteArray(totalLen)
        var p = 0

        arr[p++] = 0x45
        arr[p++] = 0x00
        arr[p++] = ((totalLen shr 8) and 0xFF).toByte()
        arr[p++] = (totalLen and 0xFF).toByte()
        arr[p++] = 0
        arr[p++] = 0
        arr[p++] = 0x40
        arr[p++] = 0x00
        arr[p++] = 64
        arr[p++] = 6
        arr[p++] = 0
        arr[p++] = 0
        System.arraycopy(srcIp, 0, arr, p, 4); p += 4
        System.arraycopy(dstIp, 0, arr, p, 4); p += 4

        arr[p++] = ((srcPort shr 8) and 0xFF).toByte()
        arr[p++] = (srcPort and 0xFF).toByte()
        arr[p++] = ((dstPort shr 8) and 0xFF).toByte()
        arr[p++] = (dstPort and 0xFF).toByte()
        arr[p++] = ((seq shr 24) and 0xFF).toByte()
        arr[p++] = ((seq shr 16) and 0xFF).toByte()
        arr[p++] = ((seq shr 8) and 0xFF).toByte()
        arr[p++] = (seq and 0xFF).toByte()
        arr[p++] = ((ack shr 24) and 0xFF).toByte()
        arr[p++] = ((ack shr 16) and 0xFF).toByte()
        arr[p++] = ((ack shr 8) and 0xFF).toByte()
        arr[p++] = (ack and 0xFF).toByte()
        arr[p++] = (5 shl 4).toByte()
        arr[p++] = (flags and 0xFF).toByte()
        arr[p++] = 0xFF.toByte()
        arr[p++] = 0xFF.toByte()
        arr[p++] = 0
        arr[p++] = 0
        arr[p++] = 0
        arr[p++] = 0

        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, arr, p, payload.size)
        }

        val ipChk = checksum(arr, 0, 20)
        arr[10] = ((ipChk shr 8) and 0xFF).toByte()
        arr[11] = (ipChk and 0xFF).toByte()
        val tcpChk = tcpChecksum(srcIp, dstIp, arr, 20, arr.size - 20)
        arr[36] = ((tcpChk shr 8) and 0xFF).toByte()
        arr[37] = (tcpChk and 0xFF).toByte()
        return arr
    }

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

    private fun tcpChecksum(src: ByteArray, dst: ByteArray, tcp: ByteArray, off: Int, len: Int): Int {
        var sum = 0
        for (i in 0 until 4) sum += ((src[i].toInt() and 0xFF) shl 8) or (dst[i].toInt() and 0xFF)
        sum += 6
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
}
