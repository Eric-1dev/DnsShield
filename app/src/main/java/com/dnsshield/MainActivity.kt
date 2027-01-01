package com.dnsshield

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : ComponentActivity() {

    private val vpnPrepare = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startShield()
        } else {
            // Диалог отменён: не оставляем настройку «включено» враньём.
            Prefs(this).enabled = false
        }
    }

    private val requestNotification = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        // Откажут — сервис всё равно работает, просто без уведомления.
        startShield()
    }

    private fun startShield() {
        val intent = Intent(this, DnsShieldService::class.java)
            .setAction(DnsShieldService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    /**
     /// Запускает системный диалог подтверждения VPN. На кастомных ГУ
     /// (Haval и прочие) экран подтверждения часто отсутствует или сломан —
     /// тогда пробуем открыть его напрямую и, если и это не вышло, стартуем
     /// сервис без диалога: на части прошивок право выдаётся молча.
     */
    private fun launchVpnConfirm(prepareIntent: Intent) {
        try {
            vpnPrepare.launch(prepareIntent)
            return
        } catch (e: Exception) {
            android.util.Log.w("DnsShield", "Диалог VPN не открылся: ${e.message}")
        }

        // Fallback 1: явный запуск VpnConfirm из настроек (AOSP-компонент).
        val direct = Intent(prepareIntent).apply {
            if (component == null) {
                setClassName("com.android.settings", "com.android.settings.VpnConfirm")
            }
            putExtra("uid", applicationInfo.uid)
            putExtra("packageName", packageName)
        }
        try {
            startActivity(direct)
            return
        } catch (e: Exception) {
            android.util.Log.w("DnsShield", "Прямой VpnConfirm не открылся: ${e.message}")
        }

        // Fallback 2: запуск сервиса без диалога. На прошивках без
        // VpnConfirm TUN часто поднимается сразу.
        maybeAskNotificationThen { startShield() }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            // Цвета следуют системной теме; на Android 12+ — динамические
            // цвета (Material You).
            val darkTheme = isSystemInDarkTheme()
            val colorScheme = when {
                Build.VERSION.SDK_INT >= 31 && darkTheme -> dynamicDarkColorScheme(this)
                Build.VERSION.SDK_INT >= 31 -> dynamicLightColorScheme(this)
                darkTheme -> darkColorScheme()
                else -> lightColorScheme()
            }
            MaterialTheme(colorScheme = colorScheme) {
                DnsShieldScreen(
                    onToggle = { enabled ->
                        if (enabled) {
                            val prepareIntent = VpnService.prepare(this)
                            if (prepareIntent != null) {
                                launchVpnConfirm(prepareIntent)
                            } else {
                                // Права уже выданы (или прошивка не требует
                                // диалог) — запускаем сервис напрямую.
                                maybeAskNotificationThen { startShield() }
                            }
                        } else {
                            startService(
                                Intent(this, DnsShieldService::class.java)
                                    .setAction(DnsShieldService.ACTION_STOP)
                            )
                        }
                    },
                )
            }
        }
    }

    private fun maybeAskNotificationThen(block: () -> Unit) {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            requestNotification.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            block()
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@androidx.compose.runtime.Composable
fun DnsShieldScreen(onToggle: (Boolean) -> Unit) {
    val context = LocalContext.current
    val prefs = remember { Prefs(context) }

    var enabled by remember { mutableStateOf(prefs.enabled) }
    var total by remember { mutableIntStateOf(0) }
    var blocked by remember { mutableIntStateOf(0) }
    var rules by remember { mutableIntStateOf(prefs.filterRules) }
    var builtAt by remember { mutableStateOf(prefs.filterBuiltAt) }
    var upstreamText by remember { mutableStateOf(prefs.upstream) }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }

    // Опрос статистики, пока экран открыт. Заодно сверяем состояние
    // переключателя с сервисом: после автозапуска или сбоя TUN галка
    // может расходиться с реальностью. pendingStart не даёт сбросить
    // переключатель, пока сервис ещё поднимается (диалог VPN и т.п.).
    var pendingStart by remember { mutableStateOf(false) }
    DisposableEffect(Unit) {
        val timer = android.os.Handler(android.os.Looper.getMainLooper())
        val tick = object : Runnable {
            override fun run() {
                val running = DnsShieldService.isRunning
                if (running) {
                    pendingStart = false
                } else if (pendingStart && !Prefs(context).enabled) {
                    // Сервис не стартовал (ошибка TUN, отозвали право) —
                    // он сам сбросил настройку.
                    pendingStart = false
                }
                enabled = running || pendingStart
                total = DnsShieldService.totalQueries.get().toInt()
                blocked = DnsShieldService.blockedQueries.get().toInt()
                rules = prefs.filterRules
                builtAt = prefs.filterBuiltAt
                timer.postDelayed(this, 1000)
            }
        }
        timer.post(tick)
        onDispose { timer.removeCallbacks(tick) }
    }

    Scaffold(
        topBar = { TopAppBar(title = { Text("DnsShield") }) },
    ) { padding ->
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            if (maxWidth >= 900.dp) {
                // Альбомная ориентация (ГУ, большой планшет): карточки
                // раскладываются по трём колонкам и всё умещается
                // без полосы прокрутки.
                Row(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(16.dp),
                    horizontalArrangement = Arrangement.spacedBy(16.dp),
                ) {
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                        ToggleCard(enabled) {
                            enabled = it
                            prefs.enabled = it
                            pendingStart = it
                            onToggle(it)
                        }
                        StatsCard(total, blocked, rules, builtAt)
                    }
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                        DnsCard(prefs, upstreamText, { upstreamText = it }) {
                            message = "Сохранено"
                        }
                    }
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                        FilterCard(
                            context = context,
                            busy = busy,
                            onBusyChange = { busy = it },
                            onUpdated = {
                                prefs.filterBuiltAt = System.currentTimeMillis() * 1000
                                prefs.filterRules = it
                                builtAt = prefs.filterBuiltAt
                                rules = it
                                message = "Загружено правил: $it"
                            },
                            onFailed = { message = "Не удалось обновить список" },
                            message = message,
                        )
                        UpdateCard(prefs)
                    }
                }
            } else {
                // Портрет и узкие экраны: одна колонка с прокруткой.
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .widthIn(max = 640.dp)
                        .padding(16.dp)
                        .verticalScroll(rememberScrollState())
                        .align(Alignment.TopCenter),
                    verticalArrangement = Arrangement.spacedBy(16.dp),
                ) {
                    ToggleCard(enabled) {
                        enabled = it
                        prefs.enabled = it
                        pendingStart = it
                        onToggle(it)
                    }
                    StatsCard(total, blocked, rules, builtAt)
                    DnsCard(prefs, upstreamText, { upstreamText = it }) {
                        message = "Сохранено"
                    }
                    FilterCard(
                        context = context,
                        busy = busy,
                        onBusyChange = { busy = it },
                        onUpdated = {
                            prefs.filterBuiltAt = System.currentTimeMillis() * 1000
                            prefs.filterRules = it
                            builtAt = prefs.filterBuiltAt
                            rules = it
                            message = "Загружено правил: $it"
                        },
                        onFailed = { message = "Не удалось обновить список" },
                        message = message,
                    )
                    UpdateCard(prefs)
                }
            }
        }
    }
}

/// Главный переключатель блокировки.
@androidx.compose.runtime.Composable
private fun ToggleCard(enabled: Boolean, onToggle: (Boolean) -> Unit) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(20.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column {
                Text(
                    "Блокировка рекламы",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    if (enabled) "Включена" else "Выключена",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Switch(
                checked = enabled,
                onCheckedChange = onToggle,
            )
        }
    }
}

/// Статистика: запросы / блокировки / правила.
@androidx.compose.runtime.Composable
private fun StatsCard(total: Int, blocked: Int, rules: Int, builtAt: Long) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(20.dp)) {
            Text("Статистика", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(24.dp)) {
                StatValue("Запросов", total.toString())
                StatValue("Заблокировано", blocked.toString())
                StatValue("Правил", rules.toString())
            }
            Spacer(Modifier.height(8.dp))
            Text(
                if (builtAt == 0L) "Список ещё не загружен"
                else "Список от " + SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.getDefault())
                    .format(Date(builtAt / 1000)),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

/// Ручной вышестоящий DNS-сервер.
@androidx.compose.runtime.Composable
private fun DnsCard(
    prefs: Prefs,
    value: String,
    onValueChange: (String) -> Unit,
    onSaved: () -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(20.dp)) {
            Text("DNS-сервер", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(8.dp))
            Text(
                "Адрес для незаблокированных запросов. Пусто — автоматически: " +
                    "серверы текущей сети, при сбое 1.1.1.1 / 9.9.9.9 / 8.8.8.8.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                value = value,
                onValueChange = onValueChange,
                label = { Text("Например, 1.1.1.1") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(8.dp))
            Button(onClick = {
                prefs.upstream = value.trim()
                onSaved()
            }) {
                Text("Сохранить DNS")
            }
        }
    }
}

/// Список рекламы: описание источника и кнопка ручного обновления.
@androidx.compose.runtime.Composable
private fun FilterCard(
    context: android.content.Context,
    busy: Boolean,
    onBusyChange: (Boolean) -> Unit,
    onUpdated: (Int) -> Unit,
    onFailed: () -> Unit,
    message: String?,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(20.dp)) {
            Text("Список рекламы", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(8.dp))
            Text(
                "AdGuard DNS Filter + ваши домены из custom-domains.txt " +
                    "(в /data/data/com.dnsshield/files). Обновляется раз в сутки.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            Button(
                enabled = !busy,
                onClick = {
                    onBusyChange(true)
                    Thread {
                        val result = FilterStore.update(context)
                        android.os.Handler(android.os.Looper.getMainLooper()).post {
                            onBusyChange(false)
                            if (result != null) {
                                onUpdated(result.rules)
                            } else {
                                onFailed()
                            }
                        }
                    }.start()
                },
            ) {
                Text(if (busy) "Обновление…" else "Обновить сейчас")
            }
            if (message != null) {
                Spacer(Modifier.height(8.dp))
                Text(message, style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

/// Карточка «Обновления»: проверка последнего релиза GitHub раз в 5 часов
/// (пока экран открыт, если включена автопроверка) или по кнопке.
@androidx.compose.runtime.Composable
private fun UpdateCard(prefs: Prefs) {
    val context = LocalContext.current
    val checkScope = androidx.compose.runtime.rememberCoroutineScope()
    var checking by remember { mutableStateOf(false) }
    var update by remember { mutableStateOf<UpdateChecker.LatestRelease?>(null) }
    var failed by remember { mutableStateOf(false) }
    var autoUpdate by remember { mutableStateOf(prefs.autoUpdate) }
    var downloading by remember { mutableStateOf(false) }
    var progress by remember { mutableIntStateOf(0) }
    var downloadFailed by remember { mutableStateOf(false) }

    suspend fun checkNow() {
        checking = true
        val latest = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            UpdateChecker.fetchLatest()
        }
        checking = false
        failed = latest == null
        if (latest != null && UpdateChecker.isNewer(latest.version, BuildConfig.VERSION_NAME)) {
            update = latest
        }
    }

    androidx.compose.runtime.LaunchedEffect(autoUpdate) {
        if (!autoUpdate) return@LaunchedEffect
        // Первая проверка сразу, дальше — раз в 5 часов, пока экран открыт.
        while (true) {
            checkNow()
            kotlinx.coroutines.delay(5 * 3600_000L)
        }
    }

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(20.dp)) {
            Text("Обновления", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(8.dp))
            Text(
                "Текущая версия: ${BuildConfig.VERSION_NAME}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            when {
                checking -> Text("Проверка…", style = MaterialTheme.typography.bodySmall)
                update != null -> {
                    Text(
                        "Вышла версия ${update!!.version}",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Spacer(Modifier.height(8.dp))
                    if (downloading) {
                        Text(
                            "Скачивание… $progress%",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    } else {
                        Button(onClick = {
                            val release = update!!
                            downloadFailed = false
                            if (release.apkUrl == null) {
                                // В релизе нет APK — открываем страницу в браузере.
                                context.startActivity(
                                    android.content.Intent(
                                        android.content.Intent.ACTION_VIEW,
                                        android.net.Uri.parse(release.htmlUrl),
                                    )
                                )
                            } else {
                                downloading = true
                                progress = 0
                                checkScope.launch {
                                    val file = java.io.File(
                                        context.cacheDir,
                                        "updates/DnsShield-${release.version}.apk",
                                    )
                                    val ok = kotlinx.coroutines.withContext(
                                        kotlinx.coroutines.Dispatchers.IO
                                    ) {
                                        UpdateChecker.downloadApk(release, file) { percent ->
                                            progress = percent
                                        }
                                    }
                                    downloading = false
                                    if (ok) {
                                        launchInstaller(context, file)
                                    } else {
                                        downloadFailed = true
                                    }
                                }
                            }
                        }) {
                            Text("Скачать и установить ${update!!.version}")
                        }
                    }
                    if (downloadFailed) {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            "Не удалось скачать обновление — попробуй ещё раз",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                failed -> Text(
                    "Не удалось проверить обновления",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                else -> Text(
                    "Установлена последняя версия",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.height(8.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = autoUpdate,
                    onCheckedChange = {
                        autoUpdate = it
                        prefs.autoUpdate = it
                    },
                )
                Text(
                    "Проверять обновления автоматически (раз в 5 часов)",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Button(
                enabled = !checking,
                onClick = { checkScope.launch { checkNow() } },
            ) {
                Text(if (checking) "Проверка…" else "Проверить сейчас")
            }
        }
    }
}

/// Запускает системный установщик скачанного APK.
private fun launchInstaller(context: android.content.Context, apk: java.io.File) {
    val uri = androidx.core.content.FileProvider.getUriForFile(
        context, "${context.packageName}.fileprovider", apk
    )
    val intent = android.content.Intent(android.content.Intent.ACTION_VIEW).apply {
        setDataAndType(uri, "application/vnd.android.package-archive")
        addFlags(
            android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION or
                android.content.Intent.FLAG_ACTIVITY_NEW_TASK
        )
    }
    context.startActivity(intent)
}

@androidx.compose.runtime.Composable
private fun StatValue(label: String, value: String) {
    Column {
        Text(value, fontSize = 22.sp, fontWeight = FontWeight.Bold)
        Text(label, style = MaterialTheme.typography.bodySmall)
    }
}