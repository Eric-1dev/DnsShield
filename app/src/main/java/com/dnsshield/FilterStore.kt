package com.dnsshield

import android.content.Context
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean

/// Хранит скомпилированный фильтр доменов: скачивает список рекламы,
/// склеивает с пользовательскими доменами и кладёт бинарный файл в
/// filesDir. Сервер при старте просто читает этот файл.
object FilterStore {

    private const val FILTER_URL =
        "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"
    private const val FILTER_FILE = "filter.bin"
    private const val CUSTOM_FILE = "custom-domains.txt"

    /// Защита от параллельных сборок (кнопка + автообновление).
    private val updating = AtomicBoolean(false)

    val isUpdating: Boolean get() = updating.get()

    fun filterFile(context: Context): File = File(context.filesDir, FILTER_FILE)

    fun customFile(context: Context): File = File(context.filesDir, CUSTOM_FILE)

    /// Читает готовый фильтр; если файла нет — пустой.
    fun load(context: Context): DomainFilter {
        val file = filterFile(context)
        return try {
            if (file.exists()) DomainFilter.load(file) else DomainFilter.EMPTY
        } catch (e: Exception) {
            DomainFilter.EMPTY
        }
    }

    data class UpdateResult(val rules: Int, val accepted: Long, val skipped: Long)

    /// Скачивает список, пересобирает фильтр. Блокирующий: вызывать из
    /// фонового потока. Возвращает null, если сборка уже идёт или упала.
    fun update(context: Context): UpdateResult? {
        if (!updating.compareAndSet(false, true)) return null
        try {
            val builder = DomainFilterBuilder()

            // Пользовательские домены — первыми, чтобы их badfilter-правила
            // отменяли списочные.
            val custom = customFile(context)
            if (custom.exists()) {
                custom.bufferedReader().use { builder.addAllLines(it) }
            }

            val connection = (URL(FILTER_URL).openConnection() as HttpURLConnection).apply {
                connectTimeout = 15_000
                readTimeout = 60_000
                setRequestProperty("User-Agent", "DnsShield/1.0")
            }

            try {
                connection.inputStream.bufferedReader().use { builder.addAllLines(it) }
            } finally {
                connection.disconnect()
            }

            val filter = builder.build()

            // Атомарная замена: пишем во временный файл и переименовываем.
            val target = filterFile(context)
            val temporary = File(context.filesDir, FILTER_FILE + ".tmp")
            DomainFilter.save(temporary, filter)
            if (!temporary.renameTo(target)) {
                temporary.copyTo(target, overwrite = true)
                temporary.delete()
            }

            return UpdateResult(filter.ruleCount, builder.accepted, builder.skipped)
        } catch (e: Exception) {
            android.util.Log.w("DnsShield", "Не удалось обновить список: ${e.message}")
            return null
        } finally {
            updating.set(false)
        }
    }
}