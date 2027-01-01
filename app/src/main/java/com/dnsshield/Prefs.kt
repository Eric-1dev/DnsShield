package com.dnsshield

import android.content.Context
import android.content.SharedPreferences

/// Тонкая обёртка над SharedPreferences: всё, что нужно приложению.
class Prefs(context: Context) {

    private val sp: SharedPreferences =
        context.getSharedPreferences("dnsshield", Context.MODE_PRIVATE)

    /// Главный выключатель защиты.
    var enabled: Boolean
        get() = sp.getBoolean(KEY_ENABLED, false)
        set(value) = sp.edit().putBoolean(KEY_ENABLED, value).apply()

    /// Вышестоящий DNS: пустая строка — «автоматически» (серверы сети,
    /// затем публичные резервы).
    var upstream: String
        get() = sp.getString(KEY_UPSTREAM, "") ?: ""
        set(value) = sp.edit().putString(KEY_UPSTREAM, value).apply()

    /// Время последней успешной сборки списка (UTC-микросекунды), 0 — никогда.
    var filterBuiltAt: Long
        get() = sp.getLong(KEY_FILTER_BUILT, 0)
        set(value) = sp.edit().putLong(KEY_FILTER_BUILT, value).apply()

    /// Количество правил в собранном фильтре.
    var filterRules: Int
        get() = sp.getInt(KEY_FILTER_RULES, 0)
        set(value) = sp.edit().putInt(KEY_FILTER_RULES, value).apply()

    /// Время последней автоматической проверки (для галки «Автообновление»).
    var autoUpdate: Boolean
        get() = sp.getBoolean(KEY_AUTO_UPDATE, true)
        set(value) = sp.edit().putBoolean(KEY_AUTO_UPDATE, value).apply()

    companion object {
        private const val KEY_ENABLED = "enabled"
        private const val KEY_UPSTREAM = "upstream"
        private const val KEY_FILTER_BUILT = "filter_built_at"
        private const val KEY_FILTER_RULES = "filter_rules"
        private const val KEY_AUTO_UPDATE = "auto_update"
    }
}