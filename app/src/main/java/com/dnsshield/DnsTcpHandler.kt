package com.dnsshield

import java.io.ByteArrayOutputStream
import java.io.FileOutputStream
import java.util.concurrent.ConcurrentHashMap
import kotlin.random.Random

/// TCP-DNS к виртуальному серверу 198.18.0.2.
///
/// Приложение и Android-нетд повторяют по TCP обрезанные UDP-ответы и
/// часть запросов шлёт сразу по TCP. Без этого обработчика соединения к
/// 198.18.0.2:53 уходили в обычный форвардер и зацикливались: SYN,
/// пришедший в TUN, порождал новый коннект к 198.18.0.2, чей SYN снова
/// приходил в TUN — DNS умирал вместе с интернетом.
///
/// Здесь сервис сам выступает DNS-сервером: принимает запросы, отвечает
/// заглушкой (заблокировано) или пересылкой наверх, ведёт счётчики
/// последовательностей и закрывает соединение по FIN.
class DnsTcpHandler(
    private val tunOutput: FileOutputStream,
    private val writeLock: Any,
    private val upstream: UpstreamDns,
    private val filterProvider: () -> DomainFilter,
) {

    private class Key(val srcIp: ByteArray, val srcPort: Int) {
        override fun equals(other: Any?): Boolean = other is Key &&
            srcIp.contentEquals(other.srcIp) && srcPort == other.srcPort

        override fun hashCode(): Int = 31 * srcIp.contentHashCode() + srcPort
    }

    private class Conn(
        val localSeq: Int = Random.nextInt(1 shl 24, 1 shl 30),
        @Volatile var appNextSeq: Int = 0,
        @Volatile var sentToApp: Int = 0,
        @Volatile var lastUsed: Long = System.currentTimeMillis(),
        val appMac: ByteArray,
        val tunMac: ByteArray,
        val srcIp: ByteArray, // приложение
        val dstIp: ByteArray, // виртуальный DNS
        val srcPort: Int,
        val dstPort: Int,
        val buffer: ByteArrayOutputStream = ByteArrayOutputStream(),
    )

    private val conns = ConcurrentHashMap<Key, Conn>()

    fun handle(packet: ByteArray, ipStart: Int, isEthernet: Boolean) {
        val ihl = (packet[ipStart].toInt() and 0x0F) * 4
        val tcp = ipStart + ihl
        if (packet.size < tcp + 20) return
        val srcIp = packet.copyOfRange(ipStart + 12, ipStart + 16)
        val dstIp = packet.copyOfRange(ipStart + 16, ipStart + 20)
        val srcPort = u16(packet, tcp)
        val dstPort = u16(packet, tcp + 2)
        val seq = u32(packet, tcp + 4)
        val flags = packet[tcp + 13].toInt() and 0xFF
        val dataOffset = ((packet[tcp + 12].toInt() and 0xF0) ushr 4) * 4
        val key = Key(srcIp, srcPort)

        // Периодическая уборка зависших соединений.
        val now = System.currentTimeMillis()
        conns.entries.removeIf { (_, c) -> now - c.lastUsed > 120_000 }

        val conn = conns[key]
        if (conn == null) {
            if (flags and 0x02 == 0) return // без SYN соединение не начинаем
            val c = Conn(
                appNextSeq = seq + 1,
                appMac = packet.copyOfRange(6, 12),
                tunMac = packet.copyOfRange(0, 6),
                srcIp = srcIp,
                dstIp = dstIp,
                srcPort = srcPort,
                dstPort = dstPort,
            )
            conns[key] = c
            // SYN-ACK: соединение установлено с точки зрения приложения.
            send(c, c.localSeq, seq + 1, 0x12, ByteArray(0), isEthernet)
            return
        }
        conn.lastUsed = now

        if (flags and 0x04 != 0) { // RST — убираем.
            conns.remove(key)
            return
        }
        if (flags and 0x01 != 0) { // FIN — закрываем и свою сторону.
            send(conn, conn.localSeq + 1 + conn.sentToApp, conn.appNextSeq, 0x11, ByteArray(0), isEthernet)
            conns.remove(key)
            return
        }
        if (flags and 0x02 != 0 && flags and 0x10 == 0) {
            // Повторный SYN: первый SYN-ACK мог потеряться. Без этого
            // ответного пакета приложение висит на ретрансляции SYN, а
            // 198.18.0.2 — единственный DNS-сервер у VPN, запаса нет.
            send(conn, conn.localSeq, seq + 1, 0x12, ByteArray(0), isEthernet)
            return
        }

        val payloadStart = tcp + dataOffset
        val payloadLen = packet.size - payloadStart
        if (payloadLen <= 0) return

        // Ретранслированный сегмент данных: номера уже обработаны, повторно
        // кладём в буфер нельзя — поток бы задвоился и DNS-ответы поехали.
        // Отвечаем чистым ACK, как настоящий сервер.
        if (seq < conn.appNextSeq) {
            send(conn, conn.localSeq + 1 + conn.sentToApp, seq + payloadLen, 0x10, ByteArray(0), isEthernet)
            return
        }
        conn.buffer.write(packet, payloadStart, payloadLen)
        conn.appNextSeq = seq + payloadLen

        // Разбираем полные сообщения [длина][DNS] и отвечаем на каждое.
        val data = conn.buffer.toByteArray()
        var offset = 0
        while (offset + 2 <= data.size) {
            val length = ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)
            if (offset + 2 + length > data.size) break // сообщение ещё не докапало
            val query = data.copyOfRange(offset + 2, offset + 2 + length)
            offset += 2 + length

            val response = buildResponse(query) ?: continue
            val framed = ByteArray(2 + response.size)
            framed[0] = (response.size ushr 8).toByte()
            framed[1] = (response.size and 0xFF).toByte()
            System.arraycopy(response, 0, framed, 2, response.size)
            send(conn, conn.localSeq + 1 + conn.sentToApp, conn.appNextSeq, 0x18, framed, isEthernet)
        }
        // Отдаём обработанное обратно в буфер (недокачанное хвостом).
        conn.buffer.reset()
        if (offset < data.size) conn.buffer.write(data, offset, data.size - offset)
    }

    /// Тот же принцип, что и для UDP: блокировка по фильтру или апстрим.
    private fun buildResponse(query: ByteArray): ByteArray? {
        val filter = filterProvider()
        val question = DnsWire.parseQuestion(query)
        if (!filter.isEmpty && question != null && filter.isBlocked(question.name)) {
            return DnsWire.buildBlockedResponse(query)
        }
        return upstream.resolve(query)
    }

    /// Собирает TCP-сегмент ответа и впрыскивает его в TUN. [seq] — номер
    /// последовательности сегмента (для SYN это localSeq, для данных
    /// localSeq + 1 + уже отправлено байт). [isEthernet] — часть прошивок
    /// (ГУ) отдаёт в TUN Ethernet-кадры: тогда и обратно впрыскиваем кадр
    /// с Ethernet-заголовком, иначе сырой IP пакет до приложения не дойдёт.
    private fun send(
        conn: Conn,
        seq: Int,
        ack: Int,
        flags: Int,
        payload: ByteArray,
        isEthernet: Boolean,
    ) {
        val seg = ByteArray(20 + payload.size)
        putU16(seg, 0, conn.dstPort) // порт 53 виртуального DNS — источник
        putU16(seg, 2, conn.srcPort) // порт приложения — получатель
        putU32(seg, 4, seq)
        putU32(seg, 8, ack)
        seg[12] = 0x50 // смещение заголовка: 5 слов
        seg[13] = flags.toByte()
        putU16(seg, 14, 65535) // окно
        putU16(seg, 16, 0) // контрольная сумма
        putU16(seg, 18, 0) // срочные
        System.arraycopy(payload, 0, seg, 20, payload.size)
        putU16(seg, 16, tcpChecksum(conn.dstIp, conn.srcIp, seg))
        conn.sentToApp += payload.size

        val ethLength = if (isEthernet) 14 else 0
        val total = 20 + seg.size
        val frame = ByteArray(ethLength + total)
        if (isEthernet) {
            // Кадр обратно приложению: получатель — MAC приложения,
            // источник — MAC туннеля (оба запомнены при первом кадре).
            System.arraycopy(conn.appMac, 0, frame, 0, 6)
            System.arraycopy(conn.tunMac, 0, frame, 6, 6)
            frame[12] = 0x08
            frame[13] = 0x00 // Ethernet type: IPv4
        }
        val ip = ethLength
        frame[ip] = 0x45
        frame[ip + 2] = (total ushr 8).toByte()
        frame[ip + 3] = (total and 0xFF).toByte()
        frame[ip + 4] = 0x10
        frame[ip + 5] = 0x01
        frame[ip + 6] = 0x40
        frame[ip + 8] = 64
        frame[ip + 9] = 6 // TCP
        System.arraycopy(conn.dstIp, 0, frame, ip + 12, 4) // источник — виртуальный DNS
        System.arraycopy(conn.srcIp, 0, frame, ip + 16, 4) // получатель — приложение
        putU16(frame, ip + 10, ipChecksum(frame, ip, 20))
        System.arraycopy(seg, 0, frame, ip + 20, seg.size)

        synchronized(writeLock) {
            tunOutput.write(frame)
            tunOutput.flush()
        }
    }

    // ------------------------------------------------------------ Хелперы ---

    private fun u16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

    private fun u32(data: ByteArray, offset: Int): Int =
        (u16(data, offset) shl 16) or u16(data, offset + 2)

    private fun putU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = (value ushr 8).toByte()
        data[offset + 1] = (value and 0xFF).toByte()
    }

    private fun putU32(data: ByteArray, offset: Int, value: Int) {
        putU16(data, offset, value ushr 16)
        putU16(data, offset + 2, value and 0xFFFF)
    }

    private fun checksum16(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) sum += (data[i].toInt() and 0xFF) shl 8
        while (sum shr 16 != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum and 0xFFFF
    }

    private fun ipChecksum(header: ByteArray, offset: Int, length: Int): Int =
        checksum16(header, offset, length).inv() and 0xFFFF

    private fun tcpChecksum(srcIp: ByteArray, dstIp: ByteArray, segment: ByteArray): Int {
        val pseudo = ByteArray(12 + segment.size)
        System.arraycopy(srcIp, 0, pseudo, 0, 4)
        System.arraycopy(dstIp, 0, pseudo, 4, 4)
        pseudo[8] = 0
        pseudo[9] = 6
        putU16(pseudo, 10, segment.size)
        System.arraycopy(segment, 0, pseudo, 12, segment.size)
        return checksum16(pseudo, 0, pseudo.size).inv() and 0xFFFF
    }
}