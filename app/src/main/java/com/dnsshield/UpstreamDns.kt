package com.dnsshield

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

/// Вышестоящий DNS для незаблокированных запросов.
///
/// Список серверов кэшируется на пару десятков секунд (ConnectivityManager
/// дёргать на каждый DNS-запрос дорого), сокеты переиспользуются: при
/// переключении Wi-Fi/LTE список подхватывается сам, при сбое сервера его
/// сокет выбрасывается и создаётся новый.
class UpstreamDns(private val context: Context) {

    companion object {
        private const val PER_SERVER_TIMEOUT_MS = 1_500
        private const val TOTAL_TIMEOUT_MS = 4_000
        private const val SERVERS_CACHE_MS = 30_000L
        private val PUBLIC_FALLBACK = listOf("1.1.1.1", "9.9.9.9", "8.8.8.8")
    }

    /// Кэш подключённых UDP-сокетов по адресу сервера.
    private val sockets = ConcurrentHashMap<String, DatagramSocket>()

    /// Кэш списка серверов: момент проверки и сам список.
    @Volatile
    private var cachedServers: Pair<Long, List<String>>? = null

    /// Серверы, которые сейчас используются (кэш 30 секунд).
    val servers: List<String>
        get() {
            val now = System.currentTimeMillis()
            cachedServers?.let { (at, list) ->
                if (now - at < SERVERS_CACHE_MS) return list
            }
            val result = computeServers()
            cachedServers = now to result
            return result
        }

    private fun computeServers(): List<String> {
        val manual = Prefs(context).upstream
        if (manual.isNotBlank()) return listOf(manual)

        val networkDns = networkDnsServers().filter { it != "198.18.0.2" }
        return if (networkDns.isNotEmpty()) networkDns else PUBLIC_FALLBACK
    }

    private fun networkDnsServers(): List<String> {
        return try {
            val manager = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            // Берём физическую сеть, а не сам VPN: у VPN-сети DNS-сервер —
            // наш собственный виртуальный 198.18.0.2, спрашивать себя
            // бессмысленно.
            val networks = manager.allNetworks.orEmpty()
            for (network in networks) {
                val capabilities = manager.getNetworkCapabilities(network) ?: continue
                if (!capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                    !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) &&
                    !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
                ) {
                    continue
                }
                val servers = manager.getLinkProperties(network)?.dnsServers
                    ?.mapNotNull { it.hostAddress }
                    ?.filter { it.isNotBlank() && it != "198.18.0.2" }
                    .orEmpty()
                if (servers.isNotEmpty()) return servers
            }
            emptyList()
        } catch (e: Exception) {
            emptyList()
        }
    }

    /// Пробует серверы по очереди. protect() не нужен: в TUN заведён только
    /// маршрут виртуального DNS (198.18.0.2/32), поэтому обычные UDP-сокеты
    /// до вышестоящих серверов в туннель не попадают и петли не возникает.
    fun resolve(query: ByteArray): ByteArray? {
        val deadline = System.currentTimeMillis() + TOTAL_TIMEOUT_MS
        val candidates = servers + PUBLIC_FALLBACK.filter { it !in servers }

        // Сокеты ставших неактуальными серверов (сменился ручной DNS/сеть)
        // закрываем, чтобы не копить дескрипторы.
        val active = candidates.toSet()
        sockets.keys.filterNot { it in active }.forEach { closeSocket(it) }

        for (server in candidates) {
            val remaining = deadline - System.currentTimeMillis()
            if (remaining <= 0) break
            val response = queryServer(server, query, remaining.toInt())
            if (response != null) return response
        }
        return null
    }

    private fun closeSocket(server: String) {
        val socket = sockets.remove(server) ?: return
        try { socket.close() } catch (e: Exception) {}
    }

    private fun queryServer(
        server: String,
        query: ByteArray,
        timeoutMs: Int,
    ): ByteArray? {
        // Сверяем идентификатор: сервер мог ответить на другой запрос.
        val idHigh = query[0]
        val idLow = query[1]

        val address = try {
            InetAddress.getByName(server)
        } catch (e: Exception) {
            return null
        }

        // Соединённый сокет переиспользуем: connect() фиксирует адрес,
        // отправка/приём дешёвые. При ошибке сокет выбрасываем — в
        // следующий раз создадим новый. protect() выводит сокет из VPN:
        // иначе на прошивках с тотальным маршрутом запрос к апстриму
        // возвращался бы в собственный TUN-обработчик.
        val socket = sockets.getOrPut(server) {
            DatagramSocket().apply {
                try {
                    (context as? android.net.VpnService)?.protect(this)
                } catch (e: Exception) {}
                connect(InetSocketAddress(address, 53))
            }
        }

        return try {
            synchronized(socket) {
                socket.soTimeout = minOf(timeoutMs, PER_SERVER_TIMEOUT_MS)
                socket.send(DatagramPacket(query, query.size))

                val buffer = ByteArray(4096)
                val packet = DatagramPacket(buffer, buffer.size)
                socket.receive(packet)

                val received = packet.length
                if (received >= DnsWire.HEADER_LENGTH &&
                    buffer[0] == idHigh && buffer[1] == idLow
                ) {
                    buffer.copyOf(received)
                } else {
                    null
                }
            }
        } catch (e: Exception) {
            closeSocket(server)
            null
        }
    }
}