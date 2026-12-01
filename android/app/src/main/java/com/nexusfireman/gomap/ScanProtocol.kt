package com.nexusfireman.gomap

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.encodeToStream
import kotlinx.serialization.ExperimentalSerializationApi
import java.io.OutputStream

internal val wireJson = Json { ignoreUnknownKeys = true; encodeDefaults = true }

@Serializable
data class Observation(
    val port: Int,
    val state: String,
    val open: Boolean,
    val service: String = "",
    val version: String = "",
    val hostname: String = "",
    val confidence: String = "",
    val evidence: String = "",
    @SerialName("latency_ms") val latencyMs: Long = 0,
    val host: String = "",
)

@Serializable
data class HostObservation(val address: String, val state: String, val evidence: String)

@Serializable
data class ScanProgress(val stage: String, val requested: Int)

@Serializable
data class AppliedSettings(
    val profile: String, val workers: Int, val rate: Int,
    @SerialName("timeout_ms") val timeoutMs: Int,
    @SerialName("discovery_timeout_ms") val discoveryTimeoutMs: Int,
    @SerialName("discovery_workers") val discoveryWorkers: Int,
    @SerialName("service_budget_ms") val serviceBudgetMs: Int,
)

@Serializable
data class DiscoverySummary(
    val requested: Int, val completed: Int, val responding: Int,
    @SerialName("no_response") val noResponse: Int,
    val unknown: Int, val unreported: Int,
)

@Serializable
data class CoverageSummary(
    val requested: Int,
    val completed: Int,
    val open: Int,
    val closed: Int,
    val filtered: Int,
    val unknown: Int,
    val unreported: Int,
    val cancelled: Boolean,
    @SerialName("duration_ms") val durationMs: Long,
)

@Serializable
private data class WireEvent(
    @SerialName("schema_version") val schemaVersion: Int,
    val type: String,
    val host: String,
    val result: Observation? = null,
    val summary: CoverageSummary? = null,
    val error: String = "",
    @SerialName("host_result") val hostResult: HostObservation? = null,
    val discovery: DiscoverySummary? = null,
    val progress: ScanProgress? = null,
    val settings: AppliedSettings? = null,
)

internal fun parseSettings(text: String, profile: PerformanceProfile, timeoutMs: Int): AppliedSettings? {
    val event = wireJson.decodeFromString<WireEvent>(text)
    val settings = event.settings ?: return null
    require(event.schemaVersion == 2 && event.type == "summary" && settings.profile == profile.wireName &&
        settings.timeoutMs == timeoutMs && timeoutMs in 250..5000 && timeoutMs % 250 == 0 &&
        settings.workers in 16..64 && settings.rate in 50..200 && settings.discoveryWorkers in 1..16 &&
        settings.discoveryTimeoutMs in 400..800 && settings.serviceBudgetMs == 4000) { "Invalid applied scan settings" }
    return settings
}

internal fun parseProgress(text: String): ScanProgress {
    val event = wireJson.decodeFromString<WireEvent>(text)
    val progress = requireNotNull(event.progress)
    require(event.schemaVersion == 2 && event.type == "progress" && event.host.isNotBlank() &&
        when (progress.stage) {
            "discovery" -> progress.requested in 1..256
            "ports" -> progress.requested in 0..65535
            else -> false
        }) { "Invalid native progress" }
    return progress
}

internal fun nativeEventType(text: String): String {
    val event = wireJson.decodeFromString<WireEvent>(text)
    require(event.schemaVersion in 1..2) { "Unsupported native schema" }
    return event.type
}

internal fun parseHost(text: String): HostObservation {
    val event = wireJson.decodeFromString<WireEvent>(text)
    val host = requireNotNull(event.hostResult)
    require(event.schemaVersion == 2 && event.type == "host" && host.address.isNotBlank() && host.address == event.host &&
        host.state in setOf("responding", "no_response", "unknown")) { "Invalid host observation" }
    return host
}

internal fun parseDiscovery(text: String, delivered: Collection<HostObservation>): DiscoverySummary? {
    val event = wireJson.decodeFromString<WireEvent>(text)
    val s = event.discovery ?: run { require(delivered.isEmpty()) { "Missing host coverage" }; return null }
    require(event.schemaVersion == 2 && event.type == "summary" &&
        listOf(s.requested, s.completed, s.responding, s.noResponse, s.unknown, s.unreported).all { it in 0..256 } &&
        s.completed == delivered.size && s.requested == s.completed + s.unreported &&
        s.responding == delivered.count { it.state == "responding" } &&
        s.noResponse == delivered.count { it.state == "no_response" } &&
        s.unknown == delivered.count { it.state == "unknown" } &&
        s.completed == s.responding + s.noResponse + s.unknown) { "Host coverage does not reconcile" }
    return s
}

internal fun parseObservation(text: String): Observation {
    val event = wireJson.decodeFromString<WireEvent>(text)
    require(event.schemaVersion in 1..2 && event.type == "result" && event.host.isNotBlank()) { "Unsupported native event" }
    val row = requireNotNull(event.result) { "Missing native observation" }
    require(row.port in 1..65535 && row.state in setOf("open", "closed", "filtered", "unknown") && row.open == (row.state == "open")) { "Invalid native observation" }
    require(event.schemaVersion == 1 || row.host.isEmpty() || row.host == event.host) { "Conflicting host identity" }
    return if (event.schemaVersion == 2) row.copy(host = event.host) else row
}

internal fun parseSummary(text: String, delivered: Collection<Observation>): Pair<CoverageSummary, String> {
    val event = wireJson.decodeFromString<WireEvent>(text)
    require(event.schemaVersion in 1..2 && event.type == "summary") { "Missing native summary" }
    val s = requireNotNull(event.summary)
    require(listOf(s.requested, s.unreported).all { it in 0..(256 * 65535) } &&
        listOf(s.completed, s.open, s.closed, s.filtered, s.unknown).all { it in 0..65535 } &&
        s.completed == delivered.size && s.requested == s.completed + s.unreported &&
        s.completed == s.open + s.closed + s.filtered + s.unknown && s.durationMs >= 0) { "Native coverage does not reconcile" }
    require(s.open == delivered.count { it.state == "open" } && s.closed == delivered.count { it.state == "closed" } &&
        s.filtered == delivered.count { it.state == "filtered" } && s.unknown == delivered.count { it.state == "unknown" }) { "Native states disagree with coverage" }
    return s to event.error
}

@Serializable
private data class ExportReport(
    @SerialName("schema_version") val schemaVersion: Int = 2,
    @SerialName("app_version") val appVersion: String,
    val target: String,
    val ports: String,
    @SerialName("port_profile") val portProfile: String,
    @SerialName("performance_profile") val performanceProfile: String,
    @SerialName("connect_timeout_ms") val connectTimeoutMs: Int,
    val settings: AppliedSettings?,
    @SerialName("diagnostics_enabled") val diagnosticsEnabled: Boolean,
    val diagnostics: DiagnosticsReport?,
    @SerialName("diagnostics_error") val diagnosticsError: String?,
    val status: String,
    val error: String?,
    val results: List<Observation>,
    val coverage: CoverageSummary?,
    val hosts: List<HostObservation>,
    val discovery: DiscoverySummary?,
    val services: Boolean,
    @SerialName("discovery_only") val discoveryOnly: Boolean,
)

private fun ScanState.report(): ExportReport = ExportReport(
    appVersion = BuildConfig.VERSION_NAME, target = requireNotNull(scannedHost), ports = requireNotNull(scannedPorts),
    status = phase.name.lowercase(), results = observations, coverage = summary,
    error = error,
    hosts = hosts, discovery = discovery, services = scannedServices ?: false,
    discoveryOnly = scannedDiscoveryOnly ?: false,
    portProfile = if (scannedDiscoveryOnly == true) "none" else scannedPortPreset?.name?.lowercase() ?: "custom",
    performanceProfile = (scannedPerformance ?: PerformanceProfile.BALANCED).wireName,
    connectTimeoutMs = scannedTimeoutMs ?: 750, settings = appliedSettings,
    diagnosticsEnabled = scannedDiagnosticsEnabled ?: false, diagnostics = diagnostics, diagnosticsError = diagnosticsError,
)

fun ScanState.reportJson(): String = wireJson.encodeToString(report())

@OptIn(ExperimentalSerializationApi::class)
fun ScanState.writeReport(stream: OutputStream) = wireJson.encodeToStream(report(), stream)
