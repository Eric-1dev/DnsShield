package com.dnsshield

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/// Поднимает блокировку после перезагрузки, если пользователь не выключал её.
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        if (!Prefs(context).enabled) return

        // VpnService.prepare() после перезагрузки может потребовать
        // подтверждение; если разрешение уже выдано — запускаем напрямую.
        val prepare = android.net.VpnService.prepare(context)
        if (prepare == null) {
            val service = Intent(context, DnsShieldService::class.java)
                .setAction(DnsShieldService.ACTION_START)
            context.startForegroundService(service)
        }
    }
}