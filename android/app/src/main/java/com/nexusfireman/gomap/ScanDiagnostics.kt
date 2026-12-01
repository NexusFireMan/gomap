package com.nexusfireman.gomap

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

@Serializable
data class DiagnosticDevice(val manufacturer: String, val model: String, val android: String, val sdk: Int)

@Serializable
data class DeviceReadings(
    @SerialName("process_cpu_ms") val processCpuMs: Long? = null,
    @SerialName("pss_kib") val pssKiB: Long? = null,
    @SerialName("rss_kib") val rssKiB: Long? = null,
    @SerialName("open_fds") val openFds: Int? = null,
    @SerialName("battery_percent") val batteryPercent: Double? = null,
    @SerialName("charge_counter_uah") val chargeCounterUah: Int? = null,
    @SerialName("battery_temperature_c") val batteryTemperatureC: Double? = null,
    val plugged: Boolean? = null,
    @SerialName("thermal_status") val thermalStatus: Int? = null,
    @SerialName("screen_interactive") val screenInteractive: Boolean? = null,
    @SerialName("device_idle") val deviceIdle: Boolean? = null,
)

@Serializable
data class DiagnosticSample(
    @SerialName("elapsed_ms") val elapsedMs: Long,
    @SerialName("sampling_cost_ms") val samplingCostMs: Long,
    val readings: DeviceReadings,
)

@Serializable
data class DiagnosticsReport(
    @SerialName("schema_version") val schemaVersion: Int = 1,
    val device: DiagnosticDevice,
    @SerialName("sample_interval_ms") val sampleIntervalMs: Long = 5000,
    @SerialName("collection_status") val collectionStatus: String,
    @SerialName("failed_reads") val failedReads: Int,
    @SerialName("sample_limit_reached") val sampleLimitReached: Boolean,
    @SerialName("window_ms") val windowMs: Long,
    @SerialName("process_cpu_delta_ms") val processCpuDeltaMs: Long?,
    @SerialName("sampled_peak_pss_kib") val peakPssKiB: Long?,
    @SerialName("sampled_peak_rss_kib") val peakRssKiB: Long?,
    @SerialName("sampled_peak_open_fds") val peakOpenFds: Int?,
    @SerialName("battery_change_percentage_points") val batteryChangePoints: Double?,
    @SerialName("charge_counter_change_uah") val chargeChangeUah: Long?,
    val samples: List<DiagnosticSample>,
)

fun interface RunDiagnostics { fun finish(): DiagnosticsReport }
internal fun interface MetricsReader { fun read(): DeviceReadings }

internal class DiagnosticsCollector(
    private val reader: MetricsReader,
    private val device: DiagnosticDevice,
    private val clock: () -> Long,
    schedule: (() -> Unit) -> AutoCloseable = ::scheduleDiagnostics,
) : RunDiagnostics {
    companion object { const val MAX_SAMPLES = 1500 }
    private val lock = Any()
    private val started = clock()
    private val samples = ArrayList<DiagnosticSample>()
    private var failures = 0
    private var truncated = false
    private var result: DiagnosticsReport? = null
    private var task: AutoCloseable? = null

    init {
        synchronized(lock) {
            capture()
            task = schedule {
                synchronized(lock) {
                    if (result == null && samples.size < MAX_SAMPLES - 1) capture()
                    else if (result == null) {
                        truncated = true
                        task?.close()
                        task = null
                    }
                }
            }
        }
    }

    private fun capture() {
        val before = clock()
        val readings = try { reader.read() }
        catch (_: Exception) { failures++; DeviceReadings() }
        catch (_: LinkageError) { failures++; DeviceReadings() }
        val after = clock()
        samples += DiagnosticSample((after - started).coerceAtLeast(0), (after - before).coerceAtLeast(0), readings)
    }

    override fun finish(): DiagnosticsReport = synchronized(lock) {
        result?.let { return@synchronized it }
        task?.close()
        task = null
        capture()
        val first = samples.first().readings
        val last = samples.last().readings
        val available = samples.any { it.readings != DeviceReadings() }
        val cpu = if (first.processCpuMs != null && last.processCpuMs != null)
            (last.processCpuMs - first.processCpuMs).takeIf { it >= 0 } else null
        val battery = if (first.batteryPercent != null && last.batteryPercent != null)
            last.batteryPercent - first.batteryPercent else null
        val charge = if (first.chargeCounterUah != null && last.chargeCounterUah != null)
            last.chargeCounterUah.toLong() - first.chargeCounterUah.toLong() else null
        DiagnosticsReport(device = device, collectionStatus = if (!available) "unavailable" else if (failures > 0 || truncated) "partial" else "collected",
            failedReads = failures, sampleLimitReached = truncated,
            windowMs = (samples.last().elapsedMs - samples.first().elapsedMs).coerceAtLeast(0),
            processCpuDeltaMs = cpu, peakPssKiB = samples.mapNotNull { it.readings.pssKiB }.maxOrNull(),
            peakRssKiB = samples.mapNotNull { it.readings.rssKiB }.maxOrNull(),
            peakOpenFds = samples.mapNotNull { it.readings.openFds }.maxOrNull(),
            batteryChangePoints = battery, chargeChangeUah = charge, samples = samples.toList()).also { result = it }
    }
}

private fun scheduleDiagnostics(tick: () -> Unit): AutoCloseable {
    val executor = Executors.newSingleThreadScheduledExecutor { runnable -> Thread(runnable, "gomap-diagnostics").apply { isDaemon = true } }
    try {
        val task = executor.scheduleWithFixedDelay(tick, 5000, 5000, TimeUnit.MILLISECONDS)
        return AutoCloseable { task.cancel(false); executor.shutdown() }
    } catch (e: RuntimeException) {
        executor.shutdown()
        throw e
    }
}
