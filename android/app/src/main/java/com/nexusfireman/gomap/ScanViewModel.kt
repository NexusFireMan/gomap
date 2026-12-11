package com.nexusfireman.gomap

import androidx.lifecycle.ViewModel
import com.nexusfireman.gomap.mobile.Mobile
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean

enum class ScanPhase { IDLE, RUNNING, STOPPING, COMPLETED, CANCELLED, FAILED }

data class ScanState(
    val host: String = "",
    val ports: String = "22,80,443",
    val portPreset: PortPreset = PortPreset.CUSTOM,
    val scannedPortPreset: PortPreset? = null,
    val performance: PerformanceProfile = PerformanceProfile.BALANCED,
    val timeoutMs: Int = 750,
    val scannedPerformance: PerformanceProfile? = null,
    val scannedTimeoutMs: Int? = null,
    val appliedSettings: AppliedSettings? = null,
    val diagnosticsEnabled: Boolean = BuildConfig.DEBUG,
    val scannedDiagnosticsEnabled: Boolean? = null,
    val diagnostics: DiagnosticsReport? = null,
    val diagnosticsError: String? = null,
    val authorized: Boolean = false,
    val services: Boolean = true,
    val discoveryOnly: Boolean = false,
    val scannedServices: Boolean? = null,
    val scannedDiscoveryOnly: Boolean? = null,
    val scannedHost: String? = null,
    val scannedPorts: String? = null,
    val phase: ScanPhase = ScanPhase.IDLE,
    val observations: List<Observation> = emptyList(),
    val hosts: List<HostObservation> = emptyList(),
    val discovery: DiscoverySummary? = null,
    val summary: CoverageSummary? = null,
    val error: String? = null,
    val progress: ScanProgress? = null,
    val startedAtNanos: Long = 0,
) {
    val running: Boolean get() = phase == ScanPhase.RUNNING || phase == ScanPhase.STOPPING
    val effectivePorts: String get() = portPreset.specification(ports)
}

interface ScanSession {
    fun nextEvent(): String
    fun cancel()
    fun awaitSummary(): String
}

fun interface ScanBackend {
    fun start(host: String, ports: String): ScanSession
    fun survey(host: String, ports: String, services: Boolean, discoveryOnly: Boolean): ScanSession = start(host, ports)
    fun configuredSurvey(host: String, ports: String, services: Boolean, discoveryOnly: Boolean, profile: PerformanceProfile, timeoutMs: Int): ScanSession = survey(host, ports, services, discoveryOnly)
}

class GoScanBackend(private val ready: Boolean = true) : ScanBackend {
    override fun configuredSurvey(host: String, ports: String, services: Boolean, discoveryOnly: Boolean, profile: PerformanceProfile, timeoutMs: Int): ScanSession {
        check(ready) { "Native library unavailable" }
        val session = Mobile.startSurveyWithProfile(host, ports, services, discoveryOnly, profile.wireName, timeoutMs.toLong())
        return object : ScanSession {
            override fun nextEvent(): String = session.nextEvent()
            override fun cancel() = session.cancel()
            override fun awaitSummary(): String = session.awaitSummary()
        }
    }
    override fun start(host: String, ports: String): ScanSession {
        check(ready) { "Native library unavailable" }
        val session = Mobile.startConnect(host, ports)
        return object : ScanSession {
            override fun nextEvent(): String = session.nextEvent()
            override fun cancel() = session.cancel()
            override fun awaitSummary(): String = session.awaitSummary()
        }
    }
    override fun survey(host: String, ports: String, services: Boolean, discoveryOnly: Boolean): ScanSession {
        check(ready) { "Native library unavailable" }
        val session = Mobile.startSurvey(host, ports, services, discoveryOnly)
        return object : ScanSession {
            override fun nextEvent(): String = session.nextEvent()
            override fun cancel() = session.cancel()
            override fun awaitSummary(): String = session.awaitSummary()
        }
    }
}

private class RunControl {
    val cancelled = AtomicBoolean()
    @Volatile var failure: String? = null
    @Volatile var session: ScanSession? = null
    fun cancel() { cancelled.set(true); session?.cancel() }
    fun attach(value: ScanSession) { session = value; if (cancelled.get()) value.cancel() }
}

class ScanViewModel(
    private val backend: ScanBackend = GoScanBackend(),
    private val executor: ExecutorService = Executors.newSingleThreadExecutor(),
    private val diagnosticsFactory: (() -> RunDiagnostics)? = null,
) : ViewModel() {
    private val gate = Any()
    private var active: RunControl? = null
    private var disposed = false
    private var initialAddressHandled = false
    private var hostEdited = false
    private var pendingExport: ScanState? = null
    private val mutableState = MutableStateFlow(ScanState(diagnosticsEnabled = BuildConfig.DEBUG && diagnosticsFactory != null))
    val state: StateFlow<ScanState> = mutableState.asStateFlow()

    fun setHost(value: String) = edit { hostEdited = true; it.copy(host = value, authorized = it.authorized && value == it.host) }
    fun initializeHost(value: String?) = synchronized(gate) {
        if (initialAddressHandled || disposed) return@synchronized
        initialAddressHandled = true
        if (!hostEdited && active == null && mutableState.value.host.isEmpty() && value != null) {
            mutableState.update { it.copy(host = value, authorized = false) }
        }
    }
    fun setPorts(value: String) = edit { it.copy(ports = value, authorized = it.authorized && value == it.ports) }
    fun setPortPreset(value: PortPreset) = edit { it.copy(portPreset = value, authorized = it.authorized && value == it.portPreset) }
    fun setPerformance(value: PerformanceProfile) = edit { it.copy(performance = value, timeoutMs = value.defaultTimeoutMs,
        authorized = it.authorized && value == it.performance && it.timeoutMs == value.defaultTimeoutMs) }
    fun setTimeoutMs(value: Int) = edit {
        require(value in 250..5000 && value % 250 == 0) { "Invalid connection timeout" }
        it.copy(timeoutMs = value, authorized = it.authorized && value == it.timeoutMs)
    }
    fun setAuthorized(value: Boolean) = edit { it.copy(authorized = value) }
    fun setDiagnosticsEnabled(value: Boolean) = edit {
        val enabled = BuildConfig.DEBUG && value && diagnosticsFactory != null
        it.copy(diagnosticsEnabled = enabled, authorized = it.authorized && enabled == it.diagnosticsEnabled)
    }
    fun setServices(value: Boolean) = edit { it.copy(services = value, authorized = it.authorized && value == it.services) }
    fun setDiscoveryOnly(value: Boolean) = edit { it.copy(discoveryOnly = value, authorized = it.authorized && value == it.discoveryOnly) }
    private fun edit(transform: (ScanState) -> ScanState) = synchronized(gate) {
        if (active == null && !disposed) mutableState.update(transform)
    }

    fun clear() = edit { pendingExport = null; it.copy(phase = ScanPhase.IDLE, scannedHost = null, scannedPorts = null, scannedPortPreset = null, scannedPerformance = null, scannedTimeoutMs = null, appliedSettings = null, scannedDiagnosticsEnabled = null, diagnostics = null, diagnosticsError = null, scannedServices = null, scannedDiscoveryOnly = null, observations = emptyList(), hosts = emptyList(), discovery = null, summary = null, error = null, progress = null, startedAtNanos = 0) }

    fun prepareExport(): Boolean = synchronized(gate) {
        val snapshot = mutableState.value
        if (disposed || active != null || (snapshot.summary == null && snapshot.observations.isEmpty() && snapshot.hosts.isEmpty() && snapshot.diagnostics == null && snapshot.diagnosticsError == null)) return@synchronized false
        pendingExport = snapshot
        true
    }
    fun takeExport(): ScanState? = synchronized(gate) { pendingExport.also { pendingExport = null } }

    fun start() = synchronized(gate) {
        val input = mutableState.value
        if (disposed || active != null || !input.authorized || input.host.isBlank() || (!input.discoveryOnly && input.effectivePorts.isBlank())) return@synchronized
        val run = RunControl()
        active = run
        mutableState.value = input.copy(phase = ScanPhase.RUNNING, scannedHost = input.host.trim(), scannedPorts = if (input.discoveryOnly) "" else input.effectivePorts, scannedPortPreset = input.portPreset, scannedPerformance = input.performance, scannedTimeoutMs = input.timeoutMs, appliedSettings = null, scannedDiagnosticsEnabled = input.diagnosticsEnabled, diagnostics = null, diagnosticsError = null, scannedServices = input.services && !input.discoveryOnly, scannedDiscoveryOnly = input.discoveryOnly, observations = emptyList(), hosts = emptyList(), discovery = null, summary = null, error = null, progress = null, startedAtNanos = System.nanoTime())
        try { executor.execute { execute(run, input.host.trim(), input.effectivePorts, input.services, input.discoveryOnly, input.performance, input.timeoutMs, input.diagnosticsEnabled) } }
        catch (_: RejectedExecutionException) {
            run.cancel()
            active = null
            mutableState.update { it.copy(phase = ScanPhase.FAILED, error = "Scan worker unavailable") }
        }
    }

    fun stop() = synchronized(gate) {
        active?.let { run ->
            mutableState.update { it.copy(phase = ScanPhase.STOPPING) }
            run.cancel()
        }
    }

    internal fun failBackground(message: String) = synchronized(gate) {
        if (disposed) return@synchronized
        active?.let { run ->
            run.failure = message
            mutableState.update { it.copy(phase = ScanPhase.STOPPING) }
            run.cancel()
        } ?: mutableState.update { it.copy(phase = ScanPhase.FAILED, error = message) }
    }

    private fun execute(run: RunControl, host: String, ports: String, services: Boolean, discoveryOnly: Boolean, profile: PerformanceProfile, timeoutMs: Int, diagnosticsEnabled: Boolean) {
        val rows = sortedMapOf<EndpointKey, Observation>()
        val canonicalHosts = mutableMapOf<String, String>()
        val hosts = linkedMapOf<String, HostObservation>()
        var summary: CoverageSummary? = null
        var discovery: DiscoverySummary? = null
        var error: String? = null
        var lastPublish = 0L
        var pending = 0
        var progress: ScanProgress? = null
        var settings: AppliedSettings? = null
        var collector: RunDiagnostics? = null
        var diagnosticReport: DiagnosticsReport? = null
        var diagnosticError: String? = null
        try {
            if (diagnosticsEnabled) {
                try { collector = diagnosticsFactory?.invoke(); if (collector == null) diagnosticError = "not_configured" }
                catch (_: Exception) { diagnosticError = "collector_start_failed" }
                catch (_: LinkageError) { diagnosticError = "collector_start_failed" }
            }
            if (!run.cancelled.get()) {
                val session = backend.configuredSurvey(host, ports, services, discoveryOnly, profile, timeoutMs)
                run.attach(session)
                while (true) {
                    val text = session.nextEvent()
                    if (text.isEmpty()) break
                    when (nativeEventType(text)) {
                        "progress" -> {
                            val next = parseProgress(text)
                            val previous = progress
                            require(rows.isEmpty() && (previous == null || previous.stage == "discovery" && next.stage == "ports")) { "Invalid native phase order" }
                            require(next.stage != "discovery" || hosts.isEmpty()) { "Late discovery phase" }
                            progress = next
                            lastPublish = 0L
                        }
                        "result" -> {
                            progress?.let { require(it.stage == "ports" && rows.size < it.requested) { "Result exceeds native port phase" } }
                            val row = parseObservation(text)
                            val hostIdentity = canonicalHosts.getOrPut(row.host) { row.host }
                            val key = EndpointKey(hostIdentity, row.port)
                            require(rows.size < 65535 && !rows.containsKey(key)) { "Duplicate or oversized native result set" }
                            rows[key] = row.copy(host = hostIdentity)
                        }
                        "host" -> {
                            progress?.let { require(it.stage == "discovery" && hosts.size < it.requested) { "Host exceeds native discovery phase" } }
                            val observed = parseHost(text)
                            require(hosts.size < 256 && !hosts.containsKey(observed.address)) { "Duplicate or oversized host set" }
                            hosts[observed.address] = observed
                        }
                        else -> throw IllegalArgumentException("Unsupported native event")
                    }
                    pending++
                    val now = System.nanoTime()
                    if (pending >= maxOf(32, rows.size / 20) || now - lastPublish >= 250_000_000L) {
                        val snapshot = rows.values.toList()
                        val hostSnapshot = hosts.values.sortedBy { it.address }
                        mutableState.update { it.copy(observations = snapshot, hosts = hostSnapshot, progress = progress) }
                        pending = 0
                        lastPublish = now
                    }
                }
                val text = session.awaitSummary()
                val (nativeSummary, nativeError) = parseSummary(text, rows.values)
                discovery = parseDiscovery(text, hosts.values)
                settings = parseSettings(text, profile, timeoutMs)
                summary = nativeSummary
                if (nativeError == "cancelled") run.cancelled.set(true)
                if (nativeError.isNotEmpty() && nativeError != "cancelled") error = when (nativeError) {
                    "result_limit" -> "Open-result safety limit reached; scan incomplete"
                    "scope_limit" -> "Responding hosts exceed 65535 host-port pairs; choose fewer ports or a smaller CIDR. No port scan started."
                    else -> "Native scan failed"
                }
            }
        } catch (e: Exception) {
            error = safeError(e.message)
        } catch (_: LinkageError) {
            error = "Native library unavailable"
        } finally {
            run.session?.let { session ->
                try { session.cancel(); session.awaitSummary() }
                catch (_: Exception) { if (error == null) error = "Native cleanup failed" }
                catch (_: LinkageError) { if (error == null) error = "Native cleanup failed" }
            }
            try { diagnosticReport = collector?.finish() }
            catch (_: Exception) { diagnosticError = "collector_finish_failed" }
            catch (_: LinkageError) { diagnosticError = "collector_finish_failed" }
            synchronized(gate) {
                if (active === run) {
                    error = error ?: run.failure
                    val phase = when {
                        error != null -> ScanPhase.FAILED
                        run.cancelled.get() || summary?.cancelled == true -> ScanPhase.CANCELLED
                        summary != null -> ScanPhase.COMPLETED
                        else -> ScanPhase.FAILED
                    }
                    mutableState.update { it.copy(phase = phase, observations = rows.values.toList(), hosts = hosts.values.sortedBy { it.address }, discovery = discovery, summary = summary, error = error, progress = progress, appliedSettings = settings, diagnostics = diagnosticReport, diagnosticsError = diagnosticError) }
                    active = null
                }
            }
        }
    }

    internal fun dispose() {
        synchronized(gate) { disposed = true; pendingExport = null; active?.cancel() }
        executor.shutdown()
    }
    override fun onCleared() = dispose()
}

private data class EndpointKey(val host: String, val port: Int) : Comparable<EndpointKey> {
    override fun compareTo(other: EndpointKey): Int = host.compareTo(other.host).takeIf { it != 0 } ?: port.compareTo(other.port)
}

private fun safeError(text: String?): String = text.orEmpty().filter {
    !it.isISOControl() && Character.getType(it) != Character.FORMAT.toInt()
}.take(240).ifEmpty { "Scan failed" }
