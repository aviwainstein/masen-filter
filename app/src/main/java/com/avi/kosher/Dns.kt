package com.avi.kosher

/** Minimal DNS + IPv4/IPv6 UDP packet helpers for the local DNS filter. */
object Dns {
    /** Extract the queried domain from a DNS query payload, or null. */
    fun queryDomain(payload: ByteArray): String? {
        if (payload.size < 13) return null
        val qdCount = u16(payload, 4)
        if (qdCount < 1) return null
        var pos = 12
        val sb = StringBuilder()
        while (pos < payload.size) {
            val len = payload[pos].toInt() and 0xFF
            if (len == 0) break
            if (len and 0xC0 != 0) return null // compression not expected in question
            pos++
            if (pos + len > payload.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(payload, pos, len, Charsets.US_ASCII))
            pos += len
        }
        return if (sb.isEmpty()) null else sb.toString().lowercase()
    }

    /** Build an NXDOMAIN response for the given DNS query payload. */
    fun nxdomainResponse(query: ByteArray): ByteArray {
        val resp = query.copyOf()
        // flags: QR=1, opcode copied, AA=0, TC=0, RD copied; RA=1, RCODE=3 (NXDOMAIN)
        resp[2] = (0x80 or (query[2].toInt() and 0x01)).toByte()
        resp[3] = (0x80 or 3).toByte()
        // zero answer/authority/additional counts
        resp[6] = 0; resp[7] = 0; resp[8] = 0; resp[9] = 0; resp[10] = 0; resp[11] = 0
        return resp
    }

    /** QTYPE of the first question (1=A, 28=AAAA, 65=HTTPS), or -1. */
    fun queryType(payload: ByteArray): Int {
        val end = questionEnd(payload) ?: return -1
        if (end + 4 > payload.size) return -1
        return u16(payload, end)
    }

    /** Offset just after the QNAME of the first question. */
    fun questionEnd(payload: ByteArray): Int? {
        if (payload.size < 13) return null
        var pos = 12
        while (pos < payload.size) {
            val len = payload[pos].toInt() and 0xFF
            if (len == 0) return pos + 1
            if (len and 0xC0 != 0) return null
            pos += 1 + len
        }
        return null
    }

    /** NOERROR response with no answers (NODATA), e.g. for AAAA of a SafeSearch host. */
    fun emptyResponse(query: ByteArray): ByteArray {
        val resp = nxdomainResponse(query)
        resp[3] = 0x80.toByte() // RA=1, RCODE=0
        return resp
    }

    /** Response answering the query with A records [ips] (dotted IPv4 strings). */
    fun aResponse(query: ByteArray, ips: List<String>, ttl: Int = 300): ByteArray {
        val qEnd = questionEnd(query) ?: return nxdomainResponse(query)
        if (qEnd + 4 > query.size || ips.isEmpty()) return nxdomainResponse(query)
        val question = query.copyOfRange(0, qEnd + 4)
        val out = java.io.ByteArrayOutputStream()
        out.write(question)
        val header = out.toByteArray()
        header[2] = (0x80 or (query[2].toInt() and 0x01)).toByte()
        header[3] = 0x80.toByte()
        header[6] = 0; header[7] = ips.size.toByte()
        header[8] = 0; header[9] = 0; header[10] = 0; header[11] = 0
        out.reset(); out.write(header)
        for (ip in ips) {
            val parts = ip.split('.').map { it.toIntOrNull() ?: -1 }
            if (parts.size != 4 || parts.any { it !in 0..255 }) continue
            out.write(0xC0); out.write(0x0C) // name pointer to question
            out.write(0); out.write(1) // TYPE A
            out.write(0); out.write(1) // CLASS IN
            out.write(ttl ushr 24); out.write(ttl ushr 16); out.write(ttl ushr 8); out.write(ttl)
            out.write(0); out.write(4) // RDLENGTH
            parts.forEach { out.write(it) }
        }
        return out.toByteArray()
    }

    /** Build a plain A query for [domain]. */
    fun buildAQuery(domain: String, id: Int = 0x4D53): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        out.write(id ushr 8); out.write(id)
        out.write(0x01); out.write(0x00) // RD
        out.write(0); out.write(1) // QDCOUNT
        out.write(0); out.write(0); out.write(0); out.write(0); out.write(0); out.write(0)
        for (label in domain.trim('.').split('.')) {
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0)
        out.write(0); out.write(1); out.write(0); out.write(1)
        return out.toByteArray()
    }

    /** Extract A-record addresses from a DNS response. */
    fun parseARecords(resp: ByteArray): List<String> {
        if (resp.size < 12) return emptyList()
        val qd = u16(resp, 4); val an = u16(resp, 6)
        var pos = 12
        fun skipName(p: Int): Int? {
            var i = p
            while (i < resp.size) {
                val len = resp[i].toInt() and 0xFF
                if (len == 0) return i + 1
                if (len and 0xC0 == 0xC0) return i + 2
                i += 1 + len
            }
            return null
        }
        repeat(qd) {
            pos = skipName(pos) ?: return emptyList()
            pos += 4
        }
        val ips = mutableListOf<String>()
        repeat(an) {
            pos = skipName(pos) ?: return ips
            if (pos + 10 > resp.size) return ips
            val type = u16(resp, pos)
            val rdLen = u16(resp, pos + 8)
            val rdata = pos + 10
            if (type == 1 && rdLen == 4 && rdata + 4 <= resp.size) {
                ips.add((0..3).joinToString(".") { (resp[rdata + it].toInt() and 0xFF).toString() })
            }
            pos = rdata + rdLen
        }
        return ips
    }

    private fun u16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)
}

class IpUdpPacket(
    val version: Int,
    val srcAddr: ByteArray,
    val dstAddr: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val payload: ByteArray
) {
    companion object {
        fun parse(packet: ByteArray, length: Int): IpUdpPacket? {
            if (length < 1) return null
            return when (packet[0].toInt() ushr 4) {
                4 -> parseV4(packet, length)
                6 -> parseV6(packet, length)
                else -> null
            }
        }

        private fun parseV4(p: ByteArray, length: Int): IpUdpPacket? {
            if (length < 28) return null
            val ihl = (p[0].toInt() and 0x0F) * 4
            if (ihl < 20 || length < ihl + 8) return null
            if ((p[9].toInt() and 0xFF) != 17) return null // UDP only
            val totalLen = ((p[2].toInt() and 0xFF) shl 8) or (p[3].toInt() and 0xFF)
            val end = minOf(length, if (totalLen > 0) totalLen else length)
            val src = p.copyOfRange(12, 16)
            val dst = p.copyOfRange(16, 20)
            val srcPort = u16(p, ihl)
            val dstPort = u16(p, ihl + 2)
            val payload = p.copyOfRange(ihl + 8, end)
            return IpUdpPacket(4, src, dst, srcPort, dstPort, payload)
        }

        private fun parseV6(p: ByteArray, length: Int): IpUdpPacket? {
            if (length < 48) return null
            if ((p[6].toInt() and 0xFF) != 17) return null // next header UDP (no ext headers)
            val payloadLen = u16(p, 4)
            val end = minOf(length, 40 + payloadLen)
            if (end < 48) return null
            val src = p.copyOfRange(8, 24)
            val dst = p.copyOfRange(24, 40)
            val srcPort = u16(p, 40)
            val dstPort = u16(p, 42)
            val payload = p.copyOfRange(48, end)
            return IpUdpPacket(6, src, dst, srcPort, dstPort, payload)
        }

        private fun u16(b: ByteArray, off: Int): Int =
            ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)
    }

    /** Build the reply packet (swap src/dst) carrying [responsePayload]. */
    fun buildReply(responsePayload: ByteArray): ByteArray {
        return if (version == 4) buildV4(responsePayload) else buildV6(responsePayload)
    }

    private fun buildV4(payload: ByteArray): ByteArray {
        val total = 20 + 8 + payload.size
        val out = ByteArray(total)
        out[0] = 0x45
        out[2] = (total ushr 8).toByte(); out[3] = total.toByte()
        out[8] = 64 // TTL
        out[9] = 17 // UDP
        dstAddr.copyInto(out, 12)
        srcAddr.copyInto(out, 16)
        val csum = checksum(out, 0, 20)
        out[10] = (csum ushr 8).toByte(); out[11] = csum.toByte()
        writeUdp(out, 20, payload)
        return out
    }

    private fun buildV6(payload: ByteArray): ByteArray {
        val total = 40 + 8 + payload.size
        val out = ByteArray(total)
        out[0] = 0x60
        val plen = 8 + payload.size
        out[4] = (plen ushr 8).toByte(); out[5] = plen.toByte()
        out[6] = 17 // UDP
        out[7] = 64 // hop limit
        dstAddr.copyInto(out, 8)
        srcAddr.copyInto(out, 24)
        writeUdp(out, 40, payload)
        // IPv6 requires a valid UDP checksum
        val csum = udpChecksumV6(dstAddr, srcAddr, out, 40, plen)
        out[46] = (csum ushr 8).toByte(); out[47] = csum.toByte()
        return out
    }

    private fun writeUdp(out: ByteArray, off: Int, payload: ByteArray) {
        out[off] = (dstPort ushr 8).toByte(); out[off + 1] = dstPort.toByte()
        out[off + 2] = (srcPort ushr 8).toByte(); out[off + 3] = srcPort.toByte()
        val len = 8 + payload.size
        out[off + 4] = (len ushr 8).toByte(); out[off + 5] = len.toByte()
        // checksum 0 = not computed (valid for IPv4; overwritten for IPv6)
        payload.copyInto(out, off + 8)
    }

    private fun checksum(b: ByteArray, off: Int, len: Int): Int {
        var sum = 0L
        var i = off
        while (i < off + len - 1) {
            sum += ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (len % 2 == 1) sum += (b[off + len - 1].toInt() and 0xFF) shl 8
        while (sum ushr 16 != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun udpChecksumV6(src: ByteArray, dst: ByteArray, packet: ByteArray, udpOff: Int, udpLen: Int): Int {
        var sum = 0L
        fun addBytes(b: ByteArray, off: Int, len: Int) {
            var i = off
            while (i < off + len - 1) {
                sum += ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)
                i += 2
            }
            if (len % 2 == 1) sum += (b[off + len - 1].toInt() and 0xFF) shl 8
        }
        addBytes(src, 0, 16)
        addBytes(dst, 0, 16)
        sum += udpLen.toLong()
        sum += 17
        addBytes(packet, udpOff, udpLen)
        while (sum ushr 16 != 0L) sum = (sum and 0xFFFF) + (sum ushr 16)
        val result = (sum.inv() and 0xFFFF).toInt()
        return if (result == 0) 0xFFFF else result
    }
}
