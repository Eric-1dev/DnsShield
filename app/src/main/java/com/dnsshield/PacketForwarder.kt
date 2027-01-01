package com.dnsshield

import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import kotlin.random.Random

/// Пересылка IP-трафика через физическую сеть устройства для всего, что не
/// попало под DNS-фильтрацию.
///
/// Зачем это нужно: часть прошивок (ГУ Haval и подобные) игнорирует узкий
/// маршрут 198.18.0.2/32 и гонит через TUN вообще весь трафик. Без этого
/// слоя на таких устройствах интернет полностью пропадает при включении
/// сервиса: кадры, не являющиеся DNS-запросом, просто отбрасывались.
///
/// UDP-потоки проксируются через обычные DatagramSocket, TCP — через
/// соединённые Socket с пересборкой заголовков и контрольных сумм.
class PacketForwarder(
    private val tunOutput: FileOutputStream,
    private val writeLock: Any,
) {

    // ----------------------------------------------------------------- UDP --

    private class UdpKey(
        val srcIp: ByteArray,
        val srcPort: Int,
        val dstIp: ByteArray,
        val dstPort: Int,
    ) {
        override fun equals(other: Any?): Boolean = other is UdpKey &&
            srcIp.contentEquals(other.srcIp) && srcPort == other.srcPort &&
            dstIp.contentEquals(other.dstIp) && dstPort == other.dstPort

        override fun hashCode(): Int {
            var result = srcIp.contentHashCode()
            result = 31 * result + srcPort
            result = 31 * result + dstIp.contentHashCode()
            result = 31 * result + dstPort
            return result
        }
    }

    private class UdpFlow(
        val key: UdpKey,
        val socket: DatagramSocket,
        val appMac: ByteArray,
        val tunMac: ByteArray,
        val ethernet: Boolean,
    ) {
        @Volatile
        var lastUsed: Long = System.currentTimeMillis()
    }

    private val udpFlows = ConcurrentHashMap<UdpKey, UdpFlow>()

    /// Датаграмма из TUN: отправляем вышестоящему серверу, ответ впрыскиваем
    /// обратно в TUN уже с адресом исходного сервера.
    fun handleUdp(packet: ByteArray, ipStart: Int, isEthernet: Boolean) {
        val ihl = (packet[ipStart].toInt() and 0x0F) * 4
        val udp = ipStart + ihl
        if (packet.size < udp + 8) return
        val srcIp = packet.copyOfRange(ipStart + 12, ipStart + 16)
        val dstIp = packet.copyOfRange(ipStart + 16, ipStart + 20)
        val srcPort = u16(packet, udp)
        val dstPort = u16(packet, udp + 2)
        val udpLength = u16(packet, udp + 4)
        val payloadStart = udp + 8
        val payloadEnd = minOf(udp + udpLength, packet.size)
        if (payloadEnd <= payloadStart) return

        val key = UdpKey(srcIp, srcPort, dstIp, dstPort)
        var flow = udpFlows[key]
        if (flow == null) {
            val socket = try {
                DatagramSocket()
            } catch (e: Exception) {
                return
            }
            flow = UdpFlow(
                key, socket,
                packet.copyOfRange(6, 12), packet.copyOfRange(0, 6),
                isEthernet,
            )
            udpFlows[key] = flow
            startUdpReader(flow)
        }
        flow.lastUsed = System.currentTimeMillis()

        val payload = packet.copyOfRange(payloadStart, payloadEnd)
        try {
            flow.socket.send(
                DatagramPacket(
                    payload, payload.size,
                    InetAddress.getByName(ipToString(dstIp)), dstPort,
                )
            )
        } catch (e: Exception) {
            dropUdp(key)
        }
    }

    /// Читает ответы вышестоящих серверов и впрыскивает их в TUN.
    private fun startUdpReader(flow: UdpFlow) {
        Thread {
            val key = flow.key
            val buffer = ByteArray(65535)
            try {
                while (udpFlows.containsKey(key)) {
                    flow.socket.soTimeout = 2_000
                    val received = DatagramPacket(buffer, buffer.size)
                    try {
                        flow.socket.receive(received)
                    } catch (e: Exception) {
                        // Таймаут: сбрасываем поток, если он давно не использовался.
                        if (System.currentTimeMillis() - flow.lastUsed > 60_000) break
                        continue
                    }
                    flow.lastUsed = System.currentTimeMillis()

                    val seg = ByteArray(8 + received.length)
                    putU16(seg, 0, key.dstPort) // порт сервера — источник ответа
                    putU16(seg, 2, key.srcPort) // порт приложения — получатель
                    putU16(seg, 4, 8 + received.length)
                    putU16(seg, 6, 0) // контрольная сумма UDP для IPv4 не обязательна
                    System.arraycopy(received.data, 0, seg, 8, received.length)
                    injectFrame(
                        key.dstIp, key.srcIp, 17, seg,
                        flow.ethernet, flow.appMac, flow.tunMac,
                    )
                }
            } catch (e: Exception) {
                // Поток закрыт — выходим.
            } finally {
                udpFlows.remove(key)
                try { flow.socket.close() } catch (e: Exception) {}
            }
        }.apply { isDaemon = true; start() }
    }

    private fun dropUdp(key: UdpKey) {
        val flow = udpFlows.remove(key) ?: return
        try { flow.socket.close() } catch (e: Exception) {}
    }

    // ----------------------------------------------------------------- TCP --

    private class TcpKey(
        val srcIp: ByteArray,
        val srcPort: Int,
        val dstIp: ByteArray,
        val dstPort: Int,
    ) {
        override fun equals(other: Any?): Boolean = other is TcpKey &&
            srcIp.contentEquals(other.srcIp) && srcPort == other.srcPort &&
            dstIp.contentEquals(other.dstIp) && dstPort == other.dstPort

        override fun hashCode(): Int {
            var result = srcIp.contentHashCode()
            result = 31 * result + srcPort
            result = 31 * result + dstIp.contentHashCode()
            result = 31 * result + dstPort
            return result
        }
    }

    private class TcpFlow(
        val key: TcpKey,
        val socket: Socket,
        val localSeq: Int,
        @Volatile var appNextSeq: Int,
        @Volatile var sentToApp: Int,
        val appMac: ByteArray,
        val tunMac: ByteArray,
        val ethernet: Boolean,
    ) {
        val outputStream = socket.getOutputStream()
    }

    private val tcpFlows = ConcurrentHashMap<TcpKey, TcpFlow>()

    /// TCP-сегмент из TUN: устанавливаем настоящее соединение с сервером и
    /// ретранслируем байты в обе стороны.
    fun handleTcp(packet: ByteArray, ipStart: Int, isEthernet: Boolean) {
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
        val key = TcpKey(srcIp, srcPort, dstIp, dstPort)

        val existing = tcpFlows[key]
        if (existing != null) {
            handleTcpExisting(existing, packet, tcp, srcIp, dstIp, flags)
            return
        }

        // Новое соединение: без флага SYN соединение не начинаем.
        if (flags and 0x02 == 0) return
        val flow = TcpFlow(
            key = key,
            socket = Socket(),
            localSeq = Random.nextInt(1 shl 24, 1 shl 30),
            appNextSeq = seq + 1,
            sentToApp = 0,
            appMac = packet.copyOfRange(6, 12),
            tunMac = packet.copyOfRange(0, 6),
            ethernet = isEthernet,
        )
        try {
            // Регистрируем поток до коннекта: ретрансляции SYN приложения
            // пока идёт соединение найдут существующий поток и не создадут
            // дубликат.
            tcpFlows[key] = flow
            flow.socket.connect(
                InetSocketAddress(InetAddress.getByName(ipToString(dstIp)), dstPort),
                5_000,
            )
        } catch (e: Exception) {
            tcpFlows.remove(key)
            // Сервер недоступен — отвечаем приложению RST.
            injectTcp(flow, dstIp, srcIp, flow.localSeq, seq + 1, 0x14, ByteArray(0))
            try { flow.socket.close() } catch (e: Exception) {}
            return
        }
        // SYN-ACK: приложение считает соединение установленным.
        injectTcp(flow, dstIp, srcIp, flow.localSeq, seq + 1, 0x12, ByteArray(0))
        Thread { tcpReader(flow) }.apply { isDaemon = true; start() }
    }

    private fun handleTcpExisting(
        flow: TcpFlow,
        packet: ByteArray,
        tcp: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        flags: Int,
    ) {
        if (flags and 0x04 != 0) { // RST от приложения.
            closeTcp(flow.key)
            return
        }
        if (flags and 0x01 != 0) { // FIN от приложения: закрываем и свою сторону.
            injectTcp(
                flow, dstIp, srcIp,
                flow.localSeq + 1 + flow.sentToApp, flow.appNextSeq,
                0x11, ByteArray(0),
            )
            try { flow.socket.shutdownOutput() } catch (e: Exception) {}
            return
        }

        val dataOffset = ((packet[tcp + 12].toInt() and 0xF0) ushr 4) * 4
        val payloadStart = tcp + dataOffset
        val payloadLen = packet.size - payloadStart
        if (payloadLen <= 0) return
        val payload = packet.copyOfRange(payloadStart, packet.size)
        try {
            synchronized(flow.outputStream) { flow.outputStream.write(payload) }
        } catch (e: Exception) {
            closeTcp(flow.key)
            return
        }
        flow.appNextSeq += payloadLen
    }

    /// Читает данные с настоящего сервера и впрыскивает их в TUN сегментами
    /// с собственным пространством последовательностей.
    private fun tcpReader(flow: TcpFlow) {
        val input = try {
            flow.socket.getInputStream()
        } catch (e: Exception) {
            return
        }
        // Не больше MTU туннеля, иначе кадр не влезет.
        val buffer = ByteArray(1400)
        try {
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                val offset = flow.sentToApp
                injectTcp(
                    flow, flow.key.dstIp, flow.key.srcIp,
                    flow.localSeq + 1 + offset, flow.appNextSeq,
                    0x18, buffer.copyOfRange(0, read),
                )
                flow.sentToApp += read
            }
            // Удалённый сервер закрыл соединение — FIN приложению.
            injectTcp(
                flow, flow.key.dstIp, flow.key.srcIp,
                flow.localSeq + 1 + flow.sentToApp, flow.appNextSeq,
                0x11, ByteArray(0),
            )
        } catch (e: Exception) {
            // Ошибка соединения — RST приложению.
            try {
                injectTcp(
                    flow, flow.key.dstIp, flow.key.srcIp,
                    flow.localSeq + 1 + flow.sentToApp, flow.appNextSeq,
                    0x14, ByteArray(0),
                )
            } catch (e: Exception) {}
        } finally {
            tcpFlows.remove(flow.key)
            try { flow.socket.close() } catch (e: Exception) {}
        }
    }

    private fun closeTcp(key: TcpKey) {
        val flow = tcpFlows.remove(key) ?: return
        try { flow.socket.close() } catch (e: Exception) {}
    }

    // ------------------------------------------------------------- Кадры ---

    /// Собирает TCP-сегмент с контрольной суммой и впрыскивает в TUN.
    private fun injectTcp(
        flow: TcpFlow,
        srcIp: ByteArray,
        dstIp: ByteArray,
        seq: Int,
        ack: Int,
        flags: Int,
        payload: ByteArray,
    ) {
        val seg = ByteArray(20 + payload.size)
        putU16(seg, 0, flow.key.dstPort) // сервер
        putU16(seg, 2, flow.key.srcPort) // приложение
        putU32(seg, 4, seq)
        putU32(seg, 8, ack)
        seg[12] = 0x50 // смещение заголовка: 5 слов
        seg[13] = flags.toByte()
        putU16(seg, 14, 65535) // окно
        putU16(seg, 16, 0) // контрольная сумма
        putU16(seg, 18, 0) // срочные
        System.arraycopy(payload, 0, seg, 20, payload.size)
        putU16(seg, 16, tcpChecksum(srcIp, dstIp, seg))
        injectFrame(srcIp, dstIp, 6, seg, flow.ethernet, flow.appMac, flow.tunMac)
    }

    /// Собирает пакет для впрыска в TUN: на стандартном Android TUN принимает
    /// сырой IP, но часть прошивок (ГУ) работает с Ethernet-кадрами — тогда
    /// добавляем Ethernet-заголовок с MAC-адресами приложения и туннеля.
    private fun injectFrame(
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        transport: ByteArray,
        ethernet: Boolean,
        appMac: ByteArray,
        tunMac: ByteArray,
    ) {
        val ethLength = if (ethernet) 14 else 0
        val total = 20 + transport.size
        val frame = ByteArray(ethLength + total)

        if (ethernet) {
            // Кадр идёт приложению: получатель — его MAC, источник — TUN.
            System.arraycopy(appMac, 0, frame, 0, 6)
            System.arraycopy(tunMac, 0, frame, 6, 6)
            frame[12] = 0x08
            frame[13] = 0x00 // Ethernet type: IPv4
        }

        val ip = ethLength
        frame[ip] = 0x45 // версия 4, заголовок 20 байт
        frame[ip + 2] = (total ushr 8).toByte()
        frame[ip + 3] = (total and 0xFF).toByte()
        frame[ip + 4] = 0x10
        frame[ip + 5] = 0x01
        frame[ip + 6] = 0x40 // не фрагментировать
        frame[ip + 8] = 64 // TTL
        frame[ip + 9] = protocol.toByte()
        System.arraycopy(srcIp, 0, frame, ip + 12, 4)
        System.arraycopy(dstIp, 0, frame, ip + 16, 4)
        putU16(frame, ip + 10, ipChecksum(frame, ip, 20))

        System.arraycopy(transport, 0, frame, ip + 20, transport.size)
        synchronized(writeLock) {
            tunOutput.write(frame)
            tunOutput.flush()
        }
    }

    // ------------------------------------------------------------ Хелперы ---

    private fun ipToString(ip: ByteArray): String =
        "${ip[0].toInt() and 0xFF}.${ip[1].toInt() and 0xFF}." +
            "${ip[2].toInt() and 0xFF}.${ip[3].toInt() and 0xFF}"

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

    /// Контрольная сумма по чётным словам (с учётом нечётного хвоста).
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

    /// Контрольная сумма TCP: псевдозаголовок + сегмент.
    private fun tcpChecksum(srcIp: ByteArray, dstIp: ByteArray, segment: ByteArray): Int {
        val pseudo = ByteArray(12 + segment.size)
        System.arraycopy(srcIp, 0, pseudo, 0, 4)
        System.arraycopy(dstIp, 0, pseudo, 4, 4)
        pseudo[8] = 0
        pseudo[9] = 6 // TCP
        putU16(pseudo, 10, segment.size)
        System.arraycopy(segment, 0, pseudo, 12, segment.size)
        return checksum16(pseudo, 0, pseudo.size).inv() and 0xFFFF
    }

    /// Закрывает все живые потоки (при остановке сервиса).
    fun close() {
        udpFlows.keys.toList().forEach { dropUdp(it) }
        tcpFlows.keys.toList().forEach { closeTcp(it) }
    }
}