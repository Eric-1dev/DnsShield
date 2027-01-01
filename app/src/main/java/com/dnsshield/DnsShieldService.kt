package com.dnsshield

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/// VPN-сервис, который заводит в туннель только виртуальный DNS: весь остальной
/// трафик приложений идёт напрямую, как обычно. Локальный DNS-фильтр
/// блокирует рекламные домены, незаблокированное пересылается вышестоящему
/// серверу (серверы сети или публичные резервы).
class DnsShieldService : VpnService() {

    companion object {
        const val ACTION_START = "com.dnsshield.START"
        const val ACTION_STOP = "com.dnsshield.STOP"

        private const val CHANNEL_ID = "dnsshield"
        private const val NOTIFICATION_ID = 1
        private const val TUN_ADDRESS = "198.18.0.1"
        private const val TUN_PREFIX = 30
        private const val TUN_DNS = "198.18.0.2"
        private const val MTU = 1500

        /// Статистика для главного экрана.
        val totalQueries = AtomicLong(0)
        val blockedQueries = AtomicLong(0)

        @Volatile
        var isRunning = false
            private set
    }

    private var tun: ParcelFileDescriptor? = null
    private var readerThread: Thread? = null
    private var updateThread: Thread? = null
    private var forwarder: PacketForwarder? = null
    private var dnsTcp: DnsTcpHandler? = null

    /// Общая блокировка на запись в TUN: её держат и reader, и forwarder.
    private val tunWriteLock = Any()

    @Volatile private var running = false

    private var workers: java.util.concurrent.ExecutorService = newWorkers()
    private val upstream = lazy { UpstreamDns(this) }
    private val activeFilter = AtomicReference(DomainFilter.EMPTY)

    /// Воркеры обработки кадров. Потков больше, чем раньше: DNS-запросы
    /// приходят всплесками (открытие страницы — сразу десяток), а каждый
    /// может ждать апстрим секунды; на пуле из четырёх очередь наглухо
    /// забивалась и DNS «глох».
    private fun newWorkers() = Executors.newFixedThreadPool(16)

    override fun onCreate() {
        super.onCreate()
        isRunning = true
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                Prefs(this).enabled = false
                stopEverything()
                return START_NOT_STICKY
            }
        }

        // Постоянное уведомление на всё время работы: без foreground-статуса
        // система гасит службу в фоне, и блокировка «пропадает».
        startForegroundCompat("Блокировка рекламы включена")

        if (!running) {
            running = true
            totalQueries.set(0)
            blockedQueries.set(0)
            workers = newWorkers()
            startTun()
            startFilterUpdate()
        }
        return START_STICKY
    }

    override fun onRevoke() {
        Prefs(this).enabled = false
        stopEverything()
        super.onRevoke()
    }

    override fun onDestroy() {
        running = false
        isRunning = false
        stopEverything()
        super.onDestroy()
    }

    // ---------------------------------------------------------------- TUN ---

    private fun startTun() {
        val prefs = Prefs(this)

        // Фильтр читаем из файла; если его нет — стартуем с пустым и
        // докачаем в фоне.
        activeFilter.set(FilterStore.load(this))

        val builder = Builder()
            .setSession("DnsShield")
            .setMtu(MTU)
            .addAddress(TUN_ADDRESS, TUN_PREFIX)
            .addDnsServer(TUN_DNS)
            // В туннель заводим только виртуальный DNS.
            .addRoute(TUN_DNS, 32)

        try {
            builder.addDisallowedApplication(packageName)
        } catch (e: Exception) {
            // На части прошивок disallow-list игнорируется; сокет вышестоящего
            // DNS дополнительно защищён через protect().
        }

        val descriptor = try {
            builder.establish()
        } catch (e: Exception) {
            android.util.Log.e("DnsShield", "Не удалось поднять TUN: ${e.message}")
            null
        }

        if (descriptor == null) {
            // Возможно, уже активен другой VPN.
            prefs.enabled = false
            stopEverything()
            return
        }

        tun = descriptor

        val output = FileOutputStream(descriptor.fileDescriptor)
        forwarder?.close()
        forwarder = PacketForwarder(output, tunWriteLock)
        dnsTcp = DnsTcpHandler(output, tunWriteLock, upstream.value) { activeFilter.get() }

        readerThread = Thread({ runReader(descriptor, output) }, "dns-reader").apply {
            start()
        }
        android.util.Log.i("DnsShield", "TUN поднят: ${descriptor.fileDescriptor}")
    }

    /**
     /// Читает из TUN сырые Ethernet-кадры, достаёт DNS-запросы на порт 53 и
     /// отвечает либо заглушкой (заблокировано), либо пересылкой наверх.
     */
    private fun runReader(descriptor: ParcelFileDescriptor, output: FileOutputStream) {
        val input = FileInputStream(descriptor.fileDescriptor)
        val frame = ByteArray(MTU + 64)
        var frames = 0

        while (running) {
            val read = try {
                input.read(frame)
            } catch (e: Exception) {
                if (running) android.util.Log.w("DnsShield", "Ошибка чтения TUN: ${e.message}")
                break
            }
            if (read <= 0) continue

            // Диагностика: первые кадры и каждый пятисотый — в лог.
            frames++
            if (frames <= 20 || frames % 500 == 0) {
                android.util.Log.i("DnsShield", "Кадр #$frames: $read байт")
            }
            val packet = frame.copyOf(read)
            workers.execute { handleFrame(packet, output) }
        }

        try { input.close() } catch (e: Exception) {}
        try { output.close() } catch (e: Exception) {}
    }

    /// Разбор кадра: Android-ский TUN отдаёт сырые IP-пакеты (начинаются
    /// сразу с IP-заголовка), но часть прошивок кладёт в fd Ethernet-кадры —
    /// определяем формат по сигнатуре. Дальше: IPv4 → DNS (фильтрация) или
    /// пересылка остального трафика через физическую сеть.
    private fun handleFrame(packet: ByteArray, output: FileOutputStream) {
        try {
            if (packet.size < 20) return
            val isEthernet = packet.size >= 34 &&
                (((packet[12].toInt() and 0xFF) shl 8) or (packet[13].toInt() and 0xFF)) == 0x0800 &&
                (packet[14].toInt() and 0xF0) == 0x40
            val ipStart = if (isEthernet) 14 else 0

            val ipVersion = packet[ipStart].toInt() ushr 4
            if (ipVersion != 4) return
            val ipHeaderLength = (packet[ipStart].toInt() and 0x0F) * 4
            if (packet.size < ipStart + ipHeaderLength) return
            val protocol = packet[ipStart + 9].toInt() and 0xFF

            when (protocol) {
                17 -> { // UDP
                    val udp = ipStart + ipHeaderLength
                    if (packet.size < udp + 8) return
                    val destPort = ((packet[udp + 2].toInt() and 0xFF) shl 8) or
                        (packet[udp + 3].toInt() and 0xFF)
                    if (destPort == 53) {
                        handleDnsQuery(packet, ipStart, udp, output, isEthernet)
                    } else {
                        // Не-DNS: проксим через физическую сеть, иначе на
                        // прошивках с тотальным маршрутом интернет умрёт.
                        forwarder?.handleUdp(packet, ipStart, isEthernet)
                    }
                }
                6 -> { // TCP
                    val destIp = packet.copyOfRange(ipStart + 16, ipStart + 20)
                    if (destIp.contentEquals(byteArrayOf(198.toByte(), 18, 0, 2))) {
                        // TCP-DNS к виртуальному серверу: обслуживаем сами,
                        // иначе соединения зацикливаются в форвардере.
                        dnsTcp?.handle(packet, ipStart, isEthernet)
                    } else {
                        forwarder?.handleTcp(packet, ipStart, isEthernet)
                    }
                }
                // ICMP и прочее пропускаем молча.
            }
        } catch (e: Exception) {
            android.util.Log.w("DnsShield", "Ошибка обработки кадра: ${e.message}")
        }
    }

    /// DNS-запрос на порт 53: блокировка по фильтру или пересылка наверх.
    private fun handleDnsQuery(
        packet: ByteArray,
        ipStart: Int,
        udp: Int,
        output: FileOutputStream,
        isEthernet: Boolean,
    ) {
        val sourceIp = packet.copyOfRange(ipStart + 12, ipStart + 16)
        val destIp = packet.copyOfRange(ipStart + 16, ipStart + 20)

        // Читаем заголовок UDP вручную: абсолютные индексы ByteBuffer на
        // части прошивок игнорируют офсет обёртки и читают с начала массива.
        val sourcePort = u16(packet, udp)
        val destPort = u16(packet, udp + 2)
        val dnsLength = u16(packet, udp + 4)
        if (destPort != 53) return

        // dnsLength — длина UDP-датаграммы вместе с 8-байтовым заголовком.
        val dnsStart = udp + 8
        val dnsPayloadLength = dnsLength - 8
        if (dnsPayloadLength < DnsWire.HEADER_LENGTH || packet.size < udp + dnsLength) {
            android.util.Log.w("DnsShield", "Кадр отброшен: size=${packet.size} dnsLen=$dnsLength")
            return
        }
        val query = packet.copyOfRange(dnsStart, udp + dnsLength)

        totalQueries.incrementAndGet()

        // Блокировка по фильтру.
        val filter = activeFilter.get()
        val question = DnsWire.parseQuestion(query)
        val blockedResponse = if (!filter.isEmpty && question != null && filter.isBlocked(question.name)) {
            blockedQueries.incrementAndGet()
            // В лог имя домена: без него невозможно диагностировать ложные
            // срабатывания фильтра (logcat, тег DnsShield).
            android.util.Log.i("DnsShield", "Заблокировано: ${question.name}")
            DnsWire.buildBlockedResponse(query)
        } else {
            null
        }

        val response = blockedResponse ?: upstream.value.resolve(query)
        if (response == null) {
            android.util.Log.w(
                "DnsShield",
                "Апстрим (${upstream.value.servers.joinToString()}) не ответил"
            )
            return // нет ответа — не отвечаем, приложение само повторит
        }

        val reply = buildReply(packet, isEthernet, sourceIp, destIp, sourcePort.toInt(), destPort.toInt(), response)
        synchronized(tunWriteLock) {
            output.write(reply)
            output.flush()
        }
    }

    /// Собирает ответный пакет: меняем адреса и порты, пересчитываем
    /// контрольные суммы. [isEthernet] — был ли на входе Ethernet-заголовок
    /// (на стандартном Android TUN отдаёт сырой IP, его и возвращаем).
    private fun buildReply(
        request: ByteArray,
        isEthernet: Boolean,
        sourceIp: ByteArray,
        destIp: ByteArray,
        sourcePort: Int,
        destPort: Int,
        payload: ByteArray,
    ): ByteArray {
        val ipHeaderLength = (request[if (isEthernet) 14 else 0].toInt() and 0x0F) * 4

        val udpLength = 8 + payload.size
        val totalLength = ipHeaderLength + udpLength
        val ethLength = if (isEthernet) 14 else 0
        val reply = ByteArray(ethLength + totalLength)

        if (isEthernet) {
            // Ethernet: меняем MAC-адресами местами.
            System.arraycopy(request, 6, reply, 0, 6)
            System.arraycopy(request, 0, reply, 6, 6)
            reply[12] = request[12]
            reply[13] = request[13]
        }

        // IPv4.
        val ip = ethLength
        reply[ip] = request[ip] // version/ihl
        reply[ip + 1] = 0 // TOS
        reply[ip + 2] = (totalLength ushr 8).toByte()
        reply[ip + 3] = (totalLength and 0xFF).toByte()
        // ID: копируем и инкрементируем, чтобы не пересекаться с запросами.
        reply[ip + 4] = request[ip + 4]
        reply[ip + 5] = ((request[ip + 5].toInt() + 1) and 0xFF).toByte()
        reply[ip + 6] = 0x40 // Don't fragment
        reply[ip + 7] = 0
        reply[ip + 8] = 64 // TTL
        reply[ip + 9] = 17 // UDP
        reply[ip + 10] = 0
        reply[ip + 11] = 0
        System.arraycopy(destIp, 0, reply, ip + 12, 4)
        System.arraycopy(sourceIp, 0, reply, ip + 16, 4)

        // Контрольная сумма IPv4.
        var sum = 0
        var i = ip
        val end = ip + ipHeaderLength
        while (i < end) {
            sum += ((reply[i].toInt() and 0xFF) shl 8) or (reply[i + 1].toInt() and 0xFF)
            i += 2
        }
        while (sum shr 16 != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        val checksum = sum.inv() and 0xFFFF
        reply[ip + 10] = (checksum ushr 8).toByte()
        reply[ip + 11] = (checksum and 0xFF).toByte()

        // UDP.
        val udp = ip + ipHeaderLength
        reply[udp] = (destPort ushr 8).toByte()
        reply[udp + 1] = (destPort and 0xFF).toByte()
        // Порт источника запроса становится портом назначения ответа.
        reply[udp + 2] = (sourcePort ushr 8).toByte()
        reply[udp + 3] = (sourcePort and 0xFF).toByte()
        reply[udp + 4] = (udpLength ushr 8).toByte()
        reply[udp + 5] = (udpLength and 0xFF).toByte()
        reply[udp + 6] = 0
        reply[udp + 7] = 0
        System.arraycopy(payload, 0, reply, udp + 8, payload.size)

        return reply
    }

    /// Двухбайтовое число из бигра (network order).
    private fun u16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

    // ------------------------------------------------------------- Фильтр ---

    /// При старте и раз в 24 часа пробуем обновить список рекламы.
    private fun startFilterUpdate() {
        updateThread = Thread({
            while (running) {
                val prefs = Prefs(this@DnsShieldService)
                val needsUpdate = prefs.filterBuiltAt == 0L ||
                    System.currentTimeMillis() * 1000 - prefs.filterBuiltAt > 24 * 3600 * 1_000_000_000L

                if (needsUpdate && !FilterStore.isUpdating) {
                    val result = FilterStore.update(this@DnsShieldService)
                    if (result != null) {
                        prefs.filterBuiltAt = System.currentTimeMillis() * 1000
                        prefs.filterRules = result.rules
                        activeFilter.set(FilterStore.load(this@DnsShieldService))
                        android.util.Log.i(
                            "DnsShield",
                            "Список обновлён: ${result.rules} правил (принято ${result.accepted})."
                        )
                    }
                }

                try {
                    Thread.sleep(3600_000) // час: автообновление раз в сутки
                } catch (e: InterruptedException) {
                    break
                }
            }
        }, "filter-update").apply { start() }
    }

    // ------------------------------------------------------- Остановка/UI ---

    private fun stopEverything() {
        running = false

        try { tun?.close() } catch (e: Exception) {}
        tun = null

        readerThread?.let {
            try { it.interrupt() } catch (e: Exception) {}
        }
        readerThread = null

        updateThread?.interrupt()
        updateThread = null

        forwarder?.close()
        forwarder = null

        workers.shutdownNow()

        isRunning = false
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun startForegroundCompat(text: String) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "DnsShield",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                setShowBadge(false)
            }
            manager.createNotificationChannel(channel)
        }

        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = PendingIntent.getService(
            this, 1,
            Intent(this, DnsShieldService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )

        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("DnsShield")
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, "Выключить", stopIntent)
            .setCategory(Notification.CATEGORY_SERVICE)
            .build()

        startForeground(NOTIFICATION_ID, notification)
    }
}