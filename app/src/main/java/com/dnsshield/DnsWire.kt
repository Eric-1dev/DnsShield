package com.dnsshield

import java.nio.ByteBuffer
import java.nio.ByteOrder

/// Минимальный разбор DNS-запроса и сборка ответа для заблокированного домена.
/// Полноценный DNS-сервер не нужен: фильтр видит только запрос, а всё
/// незаблокированное уходит вышестоящему резолверу без изменений.
object DnsWire {

    const val HEADER_LENGTH = 12
    const val BLOCKED_TTL_SECONDS = 30

    data class Question(val name: String, val type: Int, val qclass: Int)

    /// Разбирает единственный question запроса.
    fun parseQuestion(message: ByteArray): Question? {
        if (message.size < HEADER_LENGTH) return null

        val buffer = ByteBuffer.wrap(message).order(ByteOrder.BIG_ENDIAN)
        val questionCount = buffer.getShort(4).toInt()
        if (questionCount != 1) return null

        val builder = StringBuilder(128)
        var offset = HEADER_LENGTH
        while (true) {
            if (offset >= message.size) return null
            val labelLength = message[offset].toInt() and 0xFF
            offset++
            if (labelLength == 0) break

            // В секции question сжатие указателями не применяется.
            if (labelLength and 0xC0 != 0 || labelLength > 63) return null
            if (offset + labelLength > message.size) return null

            if (builder.isNotEmpty()) builder.append('.')
            for (i in 0 until labelLength) {
                val value = message[offset + i].toInt() and 0xFF
                builder.append(if (value < 128) value.toChar() else '?')
            }
            offset += labelLength
        }

        if (builder.isEmpty() || offset + 4 > message.size) return null

        val questionBuffer = ByteBuffer.wrap(message, offset, 4).order(ByteOrder.BIG_ENDIAN)
        return Question(
            name = builder.toString(),
            type = questionBuffer.getShort(0).toInt() and 0xFFFF,
            qclass = questionBuffer.getShort(2).toInt() and 0xFFFF,
        )
    }

    /// Собирает ответ на заблокированный домен: A → 0.0.0.0, AAAA → ::,
    /// остальные типы — пустой NOERROR. Возвращает null, если запрос
    /// нестандартный и его лучше пропустить выше без изменений.
    fun buildBlockedResponse(query: ByteArray): ByteArray? {
        val question = parseQuestion(query) ?: return null
        if (question.qclass != 1) return null

        val type = question.type
        val withAddress = type == 1 || type == 28 // A или AAAA
        val questionEnd = questionEndOffset(query) ?: return null

        val answerLength = if (withAddress) 12 + (if (type == 1) 4 else 16) else 0
        val result = ByteArray(questionEnd + answerLength)
        System.arraycopy(query, 0, result, 0, questionEnd)

        // QR=1, opcode и RD берём из запроса; AA/TC сбрасываем, RCODE=NOERROR.
        result[2] = (0x80 or (query[2].toInt() and 0x79)).toByte()
        result[3] = 0x80.toByte() // RA

        val out = ByteBuffer.wrap(result).order(ByteOrder.BIG_ENDIAN)
        out.putShort(4, 1) // QDCOUNT
        out.putShort(6, if (withAddress) 1 else 0) // ANCOUNT
        out.putShort(8, 0) // NSCOUNT
        out.putShort(10, 0) // ARCOUNT

        if (withAddress) {
            var offset = questionEnd
            result[offset++] = 0xC0.toByte() // указатель на имя в question (offset 12)
            result[offset++] = 0x0C
            val answer = ByteBuffer.wrap(result, offset, answerLength).order(ByteOrder.BIG_ENDIAN)
            answer.putShort(0, type.toShort())
            answer.putShort(2, 1) // class IN
            answer.putInt(4, BLOCKED_TTL_SECONDS)
            answer.putShort(8, (if (type == 1) 4 else 16).toShort())
            // Хвост уже заполнен нулями: 0.0.0.0 или::.
        }

        return result
    }

    /// Смещение конца секции question: нужно, чтобы скопировать заголовок
    /// вместе с именем в ответ.
    private fun questionEndOffset(message: ByteArray): Int? {
        if (message.size < HEADER_LENGTH) return null
        var offset = HEADER_LENGTH
        while (true) {
            if (offset >= message.size) return null
            val labelLength = message[offset].toInt() and 0xFF
            offset++
            if (labelLength == 0) break
            if (labelLength and 0xC0 != 0 || labelLength > 63) return null
            if (offset + labelLength > message.size) return null
            offset += labelLength
        }
        return if (offset + 4 <= message.size) offset + 4 else null
    }
}