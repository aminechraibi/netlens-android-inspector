package com.example.protocol

import com.example.model.DnsAnswer
import com.example.model.DnsQuestion
import com.example.model.DnsRecordInfo
import java.net.InetAddress

object DnsParser {

    fun parse(data: ByteArray): DnsRecordInfo? {
        if (data.size < 12) return null
        val txId = ((data[0].toInt() and 0xFF) shl 8) or (data[1].toInt() and 0xFF)
        val flags = ((data[2].toInt() and 0xFF) shl 8) or (data[3].toInt() and 0xFF)
        val isResponse = (flags and 0x8000) != 0
        val opcodeInt = (flags ushr 11) and 0x0F
        val rcodeInt = flags and 0x0F

        val qdCount = ((data[4].toInt() and 0xFF) shl 8) or (data[5].toInt() and 0xFF)
        val anCount = ((data[6].toInt() and 0xFF) shl 8) or (data[7].toInt() and 0xFF)
        if (qdCount > 32 || anCount > 64) return null

        var offset = 12
        val questions = mutableListOf<DnsQuestion>()
        repeat(qdCount) {
            val (name, nextOffset) = readName(data, offset) ?: return null
            offset = nextOffset
            if (offset + 4 > data.size) return null
            val qType = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
            val qClass = ((data[offset + 2].toInt() and 0xFF) shl 8) or (data[offset + 3].toInt() and 0xFF)
            offset += 4
            questions.add(DnsQuestion(name = name, type = typeToString(qType), qClass = qClass))
        }

        val answers = mutableListOf<DnsAnswer>()
        repeat(anCount) {
            if (offset >= data.size) return@repeat
            val (name, nextOffset) = readName(data, offset) ?: return@repeat
            offset = nextOffset
            if (offset + 10 > data.size) return@repeat
            val rType = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
            val ttl = (((data[offset + 4].toInt() and 0xFF).toLong() shl 24) or
                ((data[offset + 5].toInt() and 0xFF).toLong() shl 16) or
                ((data[offset + 6].toInt() and 0xFF).toLong() shl 8) or
                (data[offset + 7].toInt() and 0xFF).toLong())
            val rdLength = ((data[offset + 8].toInt() and 0xFF) shl 8) or (data[offset + 9].toInt() and 0xFF)
            offset += 10
            if (offset + rdLength > data.size) return@repeat

            val rDataText = when (rType) {
                1 -> if (rdLength == 4) {
                    InetAddress.getByAddress(data.copyOfRange(offset, offset + 4)).hostAddress ?: ""
                } else ""
                28 -> if (rdLength == 16) {
                    InetAddress.getByAddress(data.copyOfRange(offset, offset + 16)).hostAddress ?: ""
                } else ""
                5, 2, 12 -> readName(data, offset)?.first ?: ""
                16 -> if (rdLength > 0) {
                    val txtLen = data[offset].toInt() and 0xFF
                    if (1 + txtLen <= rdLength) {
                        String(data, offset + 1, txtLen, Charsets.UTF_8)
                    } else String(data, offset, rdLength, Charsets.UTF_8)
                } else ""
                else -> "$rdLength bytes"
            }
            offset += rdLength
            answers.add(
                DnsAnswer(
                    name = name,
                    type = typeToString(rType),
                    ttl = ttl,
                    data = rDataText
                )
            )
        }

        return DnsRecordInfo(
            transactionId = txId,
            isResponse = isResponse,
            opcode = opcodeToString(opcodeInt),
            rcode = rcodeToString(rcodeInt),
            questions = questions,
            answers = answers
        )
    }

    private fun readName(data: ByteArray, startOffset: Int): Pair<String, Int>? {
        val labels = mutableListOf<String>()
        var offset = startOffset
        var jumped = false
        var returnOffset = startOffset
        var hops = 0

        while (offset < data.size && hops < 32) {
            val len = data[offset].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) returnOffset = offset + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (offset + 1 >= data.size) return null
                val ptr = ((len and 0x3F) shl 8) or (data[offset + 1].toInt() and 0xFF)
                if (!jumped) returnOffset = offset + 2
                offset = ptr
                jumped = true
                hops++
            } else {
                offset++
                if (offset + len > data.size) return null
                labels.add(String(data, offset, len, Charsets.UTF_8))
                offset += len
                if (!jumped) returnOffset = offset
            }
        }
        return labels.joinToString(".") to returnOffset
    }

    private fun typeToString(t: Int): String = when (t) {
        1 -> "A"
        2 -> "NS"
        5 -> "CNAME"
        6 -> "SOA"
        12 -> "PTR"
        15 -> "MX"
        16 -> "TXT"
        28 -> "AAAA"
        33 -> "SRV"
        65 -> "HTTPS"
        else -> "TYPE$t"
    }

    private fun opcodeToString(op: Int): String = when (op) {
        0 -> "QUERY"
        1 -> "IQUERY"
        2 -> "STATUS"
        4 -> "NOTIFY"
        5 -> "UPDATE"
        else -> "OP$op"
    }

    private fun rcodeToString(r: Int): String = when (r) {
        0 -> "NOERROR"
        1 -> "FORMERR"
        2 -> "SERVFAIL"
        3 -> "NXDOMAIN"
        4 -> "NOTIMP"
        5 -> "REFUSED"
        else -> "RCODE$r"
    }
}
