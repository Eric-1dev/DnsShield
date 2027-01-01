package com.dnsshield

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.File

/// Неизменяемый набор доменов для DNS-фильтра. Правило блокирует сам домен
/// и все его поддомены (семантика AdGuard `||example.com^`).
///
/// В памяти хранятся только 64-битные хэши: список AdGuard DNS — это ~100 тыс.
/// доменов, строковый HashSet занял бы десятки мегабайт, а отсортированный
/// массив хэшей — меньше мегабайта. Хэш считается по перевёрнутому имени,
/// поэтому суффиксы проверяются одним проходом справа налево.
class DomainFilter internal constructor(
    private val blocked: LongArray,
    private val exceptions: LongArray,
    val builtAt: Long, // UTC-микросекунды
) {

    val ruleCount: Int get() = blocked.size
    val isEmpty: Boolean get() = blocked.isEmpty()

    fun isBlocked(domain: String): Boolean {
        if (domain.isEmpty()) return false

        var end = domain.length
        while (end > 0 && domain[end - 1] == '.') end--
        if (end == 0) return false

        if (!hasRule(blocked, domain, end)) return false

        // Исключения проверяем только когда домен уже попал под блокировку.
        return !hasRule(exceptions, domain, end)
    }

    companion object {
        private const val FORMAT_MAGIC = 0x44534846 // "DSHF"
        private const val FORMAT_VERSION = 1
        private const val FNV_PRIME = 0x100000001b3L
        private val FNV_OFFSET: Long = 0xcbf29ce484222325UL.toLong()

        val EMPTY = DomainFilter(LongArray(0), LongArray(0), 0)

        fun computeHash(domain: String): Long {
            var end = domain.length
            while (end > 0 && domain[end - 1] == '.') end--

            var hash = FNV_OFFSET
            var i = end - 1
            while (i >= 0) {
                var c = domain[i].code
                if (c in 'A'.code..'Z'.code) c += 32
                hash = hash xor c.toLong()
                hash *= FNV_PRIME
                i--
            }
            return hash
        }

        private fun hasRule(rules: LongArray, domain: String, end: Int): Boolean {
            if (rules.isEmpty()) return false

            var hash = FNV_OFFSET
            var i = end - 1
            while (i >= 0) {
                var c = domain[i].code
                if (c in 'A'.code..'Z'.code) c += 32
                hash = hash xor c.toLong()
                hash *= FNV_PRIME

                // Конец метки: проверяем суффикс, начинающийся с этой метки.
                if (i == 0 || domain[i - 1] == '.') {
                    if (java.util.Arrays.binarySearch(rules, hash) >= 0) return true
                }
                i--
            }
            return false
        }

        fun save(file: File, filter: DomainFilter) {
            DataOutputStream(FileOutputStream(file)).use { out ->
                out.writeInt(FORMAT_MAGIC)
                out.writeByte(FORMAT_VERSION)
                out.writeLong(filter.builtAt)
                out.writeInt(filter.blocked.size)
                out.writeInt(filter.exceptions.size)
                for (hash in filter.blocked) out.writeLong(hash)
                for (hash in filter.exceptions) out.writeLong(hash)
            }
        }

        fun load(file: File): DomainFilter {
            DataInputStream(FileInputStream(file)).use { input ->
                if (input.readInt() != FORMAT_MAGIC) {
                    throw IllegalStateException("Неверная сигнатура файла фильтра.")
                }
                if (input.readByte() != FORMAT_VERSION.toByte()) {
                    throw IllegalStateException("Неподдерживаемая версия файла фильтра.")
                }
                val builtAt = input.readLong()
                val blockedCount = input.readInt()
                val exceptionCount = input.readInt()
                if (blockedCount < 0 || blockedCount > 5_000_000 ||
                    exceptionCount < 0 || exceptionCount > 5_000_000
                ) {
                    throw IllegalStateException("Некорректное количество правил.")
                }

                val blocked = LongArray(blockedCount)
                for (i in blocked.indices) {
                    blocked[i] = input.readLong()
                    if (i > 0 && blocked[i] <= blocked[i - 1]) {
                        throw IllegalStateException("Файл фильтра повреждён: хэши не упорядочены.")
                    }
                }
                val exceptions = LongArray(exceptionCount)
                for (i in exceptions.indices) {
                    exceptions[i] = input.readLong()
                }
                return DomainFilter(blocked, exceptions, builtAt)
            }
        }
    }
}

/// Собирает [DomainFilter] из списков в форматах hosts и Adblock — тот набор
/// правил, который имеет смысл на уровне DNS.
class DomainFilterBuilder {

    private val blocked = HashSet<Long>()
    private val exceptions = HashSet<Long>()
    private val disabled = HashSet<Long>()

    var lines = 0L; private set
    var accepted = 0L; private set
    var skipped = 0L; private set

    fun addLine(raw: String) {
        lines++
        if (raw.isBlank()) {
            skipped++
            return
        }

        var line = raw.trim()
        if (line.isEmpty() || line[0] in charArrayOf('!', '#', '[', ';', '/') ||
            line.startsWith("//")
        ) {
            skipped++
            return
        }

        var exception = false
        if (line.startsWith("@@")) {
            exception = true
            line = line.substring(2).trimStart()
        }

        // Options ($important, $badfilter, $third-party, ...) отделяем до
        // разбора шаблона: badfilter отменяет уже встреченное правило.
        var options: String? = null
        val dollar = line.indexOf('$')
        if (dollar >= 0) {
            options = line.substring(dollar + 1)
            line = line.substring(0, dollar)
        }
        val badFilter = options != null && options.contains("badfilter", ignoreCase = true)
        if (!applyOptions(options)) {
            skipped++
            return
        }

        // Формат hosts: "0.0.0.0 example.com" или "127.0.0.1 a b".
        val tokens = line.split(Regex("\\s+")).filter { it.isNotEmpty() }
        if (tokens.size >= 2 && isIpAddress(tokens[0])) {
            for (i in 1 until tokens.size) {
                val token = tokens[i]
                if (token.startsWith('#')) break
                addOrDisable(token, exception, badFilter)
            }
            return
        }

        if (line.startsWith("||")) {
            line = line.substring(2)
        } else if (line.startsWith("|")) {
            skipped++
            return
        } else if (line.contains(' ')) {
            skipped++
            return
        }

        val end = line.indexOfAny(charArrayOf('^', '|'))
        if (end >= 0) line = line.substring(0, end)

        addOrDisable(line, exception, badFilter)
    }

    fun addAllLines(reader: java.io.BufferedReader) {
        while (true) {
            val line = reader.readLine() ?: break
            addLine(line)
        }
    }

    fun build(builtAt: Long = System.currentTimeMillis() * 1000): DomainFilter {
        blocked.removeAll(disabled)
        exceptions.removeAll(disabled)

        val blockedArray = blocked.toLongArray().also { it.sort() }
        val exceptionsArray = exceptions.toLongArray().also { it.sort() }
        return DomainFilter(blockedArray, exceptionsArray, builtAt)
    }

    private fun addOrDisable(candidate: String, exception: Boolean, badFilter: Boolean) {
        val domain = normalize(candidate) ?: run {
            skipped++
            return
        }
        val hash = DomainFilter.computeHash(domain)
        if (badFilter) {
            disabled.add(hash)
            return
        }
        if (exception) exceptions.add(hash) else blocked.add(hash)
        accepted++
    }

    private fun applyOptions(options: String?): Boolean {
        if (options.isNullOrBlank()) return true
        for (option in options.split(',')) {
            val name = option.trim()
            if (name.startsWith("badfilter", ignoreCase = true)) continue
            if (name.equals("important", ignoreCase = true) ||
                name.equals("all", ignoreCase = true) ||
                name.startsWith("dnsrewrite", ignoreCase = true)
            ) continue
            // $third-party, $dnstype и подобные на уровне DNS не проверяются.
            return false
        }
        return true
    }

    private fun normalize(candidate: String): String? {
        var domain = candidate.trim().trim('.', '^', '|').trim()
        if (domain.isEmpty() || domain.length > 253) return null
        if (domain.startsWith("://") || domain.any { it in charArrayOf('*', '?', '/', ':', ' ') }) return null
        domain = domain.lowercase()
        if (!domain.contains('.')) return null
        if (isIpAddress(domain)) return null
        for (label in domain.split('.')) {
            if (label.isEmpty() || label.length > 63) return null
            if (label.any { it !in 'a'..'z' && it !in '0'..'9' && it != '-' && it != '_' }) return null
        }
        return domain
    }

    private fun isIpAddress(value: String): Boolean {
        val parts = value.split('.')
        if (parts.size != 4) return false
        return parts.all { it.isNotEmpty() && it.length <= 3 && it.all { c -> c in '0'..'9' } &&
            (it.toIntOrNull() ?: -1) in 0..255 }
    }
}