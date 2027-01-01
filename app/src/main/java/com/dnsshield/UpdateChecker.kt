package com.dnsshield

import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/// Проверка новой версии и скачивание APK через GitHub Releases.
///
/// Тег релиза имеет вид `v1.2.3`; сравниваем с версией приложения
/// (BuildConfig.VERSION_NAME). APK берётся из вложений релиза
/// (browser_download_url) и скачивается прямо в кэш приложения —
/// дальше запускается системный установщик.
object UpdateChecker {

    private const val LATEST_RELEASE_API =
        "https://api.github.com/repos/Eric-1dev/DnsShield/releases/latest"

    data class LatestRelease(
        val version: String,
        val htmlUrl: String,
        /// Прямая ссылка на APK в релизе; null, если вложения нет.
        val apkUrl: String?,
    )

    /// Блокирующий запрос; возвращает null, если сети/GitHub нет или
    /// релизов ещё не было.
    fun fetchLatest(): LatestRelease? {
        return try {
            val connection = (URL(LATEST_RELEASE_API).openConnection() as HttpURLConnection).apply {
                connectTimeout = 10_000
                readTimeout = 10_000
                setRequestProperty("User-Agent", "DnsShield/${BuildConfig.VERSION_NAME}")
                setRequestProperty("Accept", "application/vnd.github+json")
            }
            try {
                val text = connection.inputStream.bufferedReader().use { it.readText() }
                val json = JSONObject(text)
                val tag = json.optString("tag_name")
                if (tag.isBlank()) return null

                // Ищем APK среди вложений релиза.
                var apkUrl: String? = null
                val assets = json.optJSONArray("assets")
                if (assets != null) {
                    for (i in 0 until assets.length()) {
                        val asset = assets.optJSONObject(i) ?: continue
                        val name = asset.optString("name")
                        if (name.endsWith(".apk", ignoreCase = true)) {
                            apkUrl = asset.optString("browser_download_url").ifBlank { null }
                            break
                        }
                    }
                }

                LatestRelease(
                    version = tag.removePrefix("v"),
                    htmlUrl = json.optString("html_url", "https://github.com/Eric-1dev/DnsShield/releases"),
                    apkUrl = apkUrl,
                )
            } finally {
                connection.disconnect()
            }
        } catch (e: Exception) {
            android.util.Log.w("DnsShield", "Не удалось проверить обновления: ${e.message}")
            null
        }
    }

    /// Сравнение версий вида «major.minor.patch»: возвращает true, если
    /// [latest] новее [current]. Нечётные хвосты (например, «1.0»)
    /// дополняются нулями.
    fun isNewer(latest: String, current: String): Boolean {
        val latestParts = latest.split('.').map { it.toIntOrNull() ?: 0 }
        val currentParts = current.split('.').map { it.toIntOrNull() ?: 0 }
        val size = maxOf(latestParts.size, currentParts.size)
        for (i in 0 until size) {
            val l = latestParts.getOrElse(i) { 0 }
            val c = currentParts.getOrElse(i) { 0 }
            if (l != c) return l > c
        }
        return false
    }

    /// Скачивает APK в [dest]; [onProgress] получает процент 0..100.
    /// Блокирующий: вызывать из фонового потока.
    fun downloadApk(release: LatestRelease, dest: File, onProgress: (Int) -> Unit): Boolean {
        val url = release.apkUrl ?: return false
        return try {
            dest.parentFile?.mkdirs()
            val connection = (URL(url).openConnection() as HttpURLConnection).apply {
                connectTimeout = 15_000
                readTimeout = 30_000
                setRequestProperty("User-Agent", "DnsShield/${BuildConfig.VERSION_NAME}")
                instanceFollowRedirects = true
            }
            try {
                val total = connection.contentLengthLong
                connection.inputStream.use { input ->
                    dest.outputStream().use { output ->
                        val buffer = ByteArray(64 * 1024)
                        var downloaded = 0L
                        var lastPercent = -1
                        while (true) {
                            val read = input.read(buffer)
                            if (read <= 0) break
                            output.write(buffer, 0, read)
                            downloaded += read
                            if (total > 0) {
                                val percent = (downloaded * 100 / total).toInt()
                                if (percent != lastPercent) {
                                    lastPercent = percent
                                    onProgress(percent)
                                }
                            }
                        }
                    }
                }
                true
            } finally {
                connection.disconnect()
            }
        } catch (e: Exception) {
            android.util.Log.w("DnsShield", "Не удалось скачать обновление: ${e.message}")
            dest.delete()
            false
        }
    }
}