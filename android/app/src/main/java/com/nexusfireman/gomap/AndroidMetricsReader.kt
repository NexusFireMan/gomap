package com.nexusfireman.gomap

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.Debug
import android.os.PowerManager
import android.os.Process
import java.io.File

internal class AndroidMetricsReader(context: Context, batteryState: (() -> Intent?)? = null) : MetricsReader {
    private val context = context.applicationContext
    private val battery = optionalMetric { this.context.getSystemService(BatteryManager::class.java) }
    private val power = optionalMetric { this.context.getSystemService(PowerManager::class.java) }
    private val batteryState = batteryState ?: { this.context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED)) }

    override fun read(): DeviceReadings {
        val cpu = optionalMetric { Process.getElapsedCpuTime().takeIf { it >= 0 } }
        val pss = optionalMetric { Debug.getPss().takeIf { it > 0 } }
        val rss = optionalMetric { if (Build.VERSION.SDK_INT >= 35) Debug.getRss().takeIf { it > 0 } else null }
        val fds = optionalMetric { File("/proc/self/fd").list()?.size }
        val intent = optionalMetric { batteryState() }
        val level = intent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = intent?.getIntExtra(BatteryManager.EXTRA_SCALE, -1) ?: -1
        val percent = if (scale > 0 && level in 0..scale) level.toDouble() * 100 / scale else null
        val temperature = if (intent?.hasExtra(BatteryManager.EXTRA_TEMPERATURE) == true)
            intent.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0).takeIf { it in -500..1500 }?.div(10.0) else null
        val plugged = if (intent?.hasExtra(BatteryManager.EXTRA_PLUGGED) == true)
            intent.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1).takeIf { it >= 0 }?.let { it != 0 } else null
        return DeviceReadings(cpu, pss, rss, fds, percent,
            optionalMetric { battery?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER)?.takeIf { it >= 0 } },
            temperature, plugged,
            optionalMetric { power?.currentThermalStatus?.takeIf { it in 0..6 } },
            optionalMetric { power?.isInteractive }, optionalMetric { power?.isDeviceIdleMode })
    }
}

internal fun diagnosticDevice() = DiagnosticDevice(Build.MANUFACTURER.take(128), Build.MODEL.take(128), Build.VERSION.RELEASE.take(64), Build.VERSION.SDK_INT)

private fun <T> optionalMetric(read: () -> T?): T? = try { read() }
catch (_: Exception) { null }
catch (_: LinkageError) { null }
