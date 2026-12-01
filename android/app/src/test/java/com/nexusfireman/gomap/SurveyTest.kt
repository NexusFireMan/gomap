package com.nexusfireman.gomap

import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

internal fun surveyResult(host: String, row: Observation): String = buildJsonObject {
    put("schema_version", 2); put("type", "result"); put("host", host)
    put("result", wireJson.encodeToJsonElement(Observation.serializer(), row))
}.toString()

internal fun hostEvent(host: HostObservation): String = buildJsonObject {
    put("schema_version", 2); put("type", "host"); put("host", host.address)
    put("host_result", wireJson.encodeToJsonElement(HostObservation.serializer(), host))
}.toString()

internal fun surveySummary(summary: CoverageSummary, discovery: DiscoverySummary? = null): String = buildJsonObject {
    put("schema_version", 2); put("type", "summary"); put("host", "10.0.11.0/30")
    put("summary", wireJson.encodeToJsonElement(CoverageSummary.serializer(), summary))
    discovery?.let { put("discovery", wireJson.encodeToJsonElement(DiscoverySummary.serializer(), it)) }
}.toString()

internal fun progressEvent(stage: String, requested: Int): String = buildJsonObject {
    put("schema_version", 2); put("type", "progress"); put("host", "10.0.11.0/30")
    put("progress", buildJsonObject { put("stage", stage); put("requested", requested) })
}.toString()

internal fun hostFixture(): FixtureSession = FixtureSession(
    listOf(hostEvent(HostObservation("10.0.11.1", "responding", "tcp/443: TCP connection refused")),
        hostEvent(HostObservation("10.0.11.2", "no_response", "No TCP response; not confirmed down"))),
    surveySummary(CoverageSummary(0, 0, 0, 0, 0, 0, 0, false, 1), DiscoverySummary(2, 2, 1, 1, 0, 0)),
)

class SurveyTest {
    @Test fun livePhaseTotalsChangeOnlyAfterDiscoveryAndKeepRealCounts() {
        val discoveryGate = CountDownLatch(1)
        val portsGate = CountDownLatch(1)
        val events = listOf(progressEvent("discovery", 2),
            hostEvent(HostObservation("10.0.11.1", "responding", "TCP response")),
            hostEvent(HostObservation("10.0.11.2", "no_response", "silence")),
            progressEvent("ports", 1), surveyResult("10.0.11.1", Observation(22, "open", true)))
        val model = ScanViewModel(ScanBackend { _, _ -> object : ScanSession {
            var index = 0
            override fun nextEvent(): String {
                if (index == 1) check(discoveryGate.await(15, TimeUnit.SECONDS))
                if (index == 4) check(portsGate.await(15, TimeUnit.SECONDS))
                return if (index < events.size) events[index++] else ""
            }
            override fun cancel() { discoveryGate.countDown(); portsGate.countDown() }
            override fun awaitSummary() = surveySummary(CoverageSummary(2, 1, 1, 0, 0, 0, 1, false, 1), DiscoverySummary(2, 2, 1, 1, 0, 0))
        } })
        try {
            model.setHost("10.0.11.0/30"); model.setAuthorized(true); model.start()
            val discovering = runBlocking { withTimeout(5000) { model.state.first { it.progress?.stage == "discovery" } } }
            assertEquals(2, discovering.progress?.requested)
            assertTrue(discovering.hosts.isEmpty())
            discoveryGate.countDown()
            val scanning = runBlocking { withTimeout(5000) { model.state.first { it.progress?.stage == "ports" } } }
            assertEquals(1, scanning.progress?.requested)
            assertEquals(2, scanning.hosts.size)
            assertTrue(scanning.observations.isEmpty())
            portsGate.countDown()
            val done = finished(model)
            assertEquals(ScanPhase.COMPLETED, done.phase)
            assertEquals(1, done.summary?.unreported)
            assertEquals(1, done.observations.size)
        } finally { discoveryGate.countDown(); portsGate.countDown(); model.dispose() }
    }

    @Test fun repeatedOrLatePhasesFailAndJoinWithoutLosingDeliveredRows() {
        val cases = listOf(
            listOf(progressEvent("discovery", 2), progressEvent("discovery", 2)),
            listOf(progressEvent("ports", 1), surveyResult("10.0.11.1", Observation(22, "open", true)), progressEvent("ports", 1)),
            listOf(progressEvent("ports", 0), surveyResult("10.0.11.1", Observation(22, "open", true))),
        )
        for (events in cases) {
            val session = FixtureSession(events, "unused")
            val model = ScanViewModel(ScanBackend { _, _ -> session })
            try {
                model.setHost("10.0.11.1"); model.setAuthorized(true); model.start()
                assertEquals(ScanPhase.FAILED, finished(model).phase)
                assertTrue(session.cancels.get() > 0 && session.joins.get() > 0)
            } finally { model.dispose() }
        }
    }

    @Test fun progressBoundsAndGroupedHostIdentityRemainConservative() {
        assertEquals(ScanProgress("ports", 5000), parseProgress(progressEvent("ports", 5000)))
        for ((stage, total) in listOf("other" to 1, "discovery" to 0, "discovery" to 257, "ports" to -1, "ports" to 65536)) {
            assertThrows(Exception::class.java) { parseProgress(progressEvent(stage, total)) }
        }
        val rows = listOf(
            Observation(22, "open", true, host = "10.0.11.1", hostname = "LAB"),
            Observation(23, "closed", false, host = "10.0.11.1"),
            Observation(22, "filtered", false, host = "10.0.11.2"),
            Observation(80, "open", true, host = "10.0.11.2", hostname = "A"),
            Observation(443, "open", true, host = "10.0.11.2", hostname = "B"),
        )
        val groups = groupedPortResults(rows, false, "")
        assertEquals(listOf("10.0.11.1", "10.0.11.2"), groups.map { it.host })
        assertEquals(listOf(1, 2), groups.map { it.openCount })
        assertEquals("LAB", groups.first().hostname)
        assertNull(groups.last().hostname)
        assertEquals(listOf(22), groups.first().rows.map { it.port })
        assertEquals(2, groupedPortResults(rows, true, "").last().rows.size)
        assertEquals("127.0.0.1", groupedPortResults(listOf(Observation(22, "open", true)), false, "127.0.0.1").single().host)
    }

    @Test fun portListHidesClosedWithoutDroppingCoverageOrExportEvidence() {
        val rows = listOf(
            Observation(21, "closed", false),
            Observation(22, "open", true),
            Observation(23, "filtered", false),
            Observation(24, "unknown", false),
        )
        assertEquals(listOf(22, 23), visiblePortResults(rows, false).map { it.port })
        assertEquals(listOf(22), visiblePortResults(rows, true).map { it.port })
        assertTrue(visiblePortResults(emptyList(), false).isEmpty())
        val coverage = CoverageSummary(4, 4, 1, 1, 1, 1, 0, false, 1)
        assertEquals(coverage, parseSummary(surveySummary(coverage), rows).first)
        val report = Json.parseToJsonElement(ScanState(scannedHost = "127.0.0.1", scannedPorts = "21-24", observations = rows, summary = coverage).reportJson()).jsonObject
        assertEquals(4, report.getValue("results").jsonArray.size)
    }

    @Test fun undiscoveredScopeCanExceedDeliveryBudgetWithoutInventingStates() {
        val coverage = CoverageSummary(254000, 1, 0, 1, 0, 0, 253999, false, 1)
        val rows = listOf(Observation(443, "closed", false))
        assertEquals(coverage, parseSummary(surveySummary(coverage), rows).first)
        assertThrows(Exception::class.java) {
            parseSummary(surveySummary(coverage.copy(requested = 256 * 65535 + 1, unreported = 256 * 65535)), rows)
        }
    }

    private fun finished(vm: ScanViewModel): ScanState = runBlocking { withTimeout(5000) { vm.state.first { !it.running && it.phase != ScanPhase.IDLE } } }

    @Test fun versionTwoRetainsHostIdentityAndRejectsContradictions() {
        val row = Observation(80, "open", true, service = "http", version = "nginx 1.26.0", confidence = "high", evidence = "Server: nginx/1.26.0")
        assertEquals("10.0.11.1", parseObservation(surveyResult("10.0.11.1", row)).host)
        assertThrows(Exception::class.java) { parseObservation(surveyResult("10.0.11.1", row.copy(host = "10.0.11.2"))) }
        assertThrows(Exception::class.java) { parseHost(hostEvent(HostObservation("10.0.11.1", "offline", "silence"))) }
    }

    @Test fun hostCoverageRequiresDeliveredStatesAndCounts() {
        val host = HostObservation("10.0.11.1", "no_response", "silence")
        val coverage = CoverageSummary(0, 0, 0, 0, 0, 0, 0, false, 1)
        val discovery = DiscoverySummary(2, 1, 0, 1, 0, 1)
        assertEquals(discovery, parseDiscovery(surveySummary(coverage, discovery), listOf(host)))
        assertThrows(Exception::class.java) { parseDiscovery(surveySummary(coverage, discovery.copy(responding = 1, noResponse = 0)), listOf(host)) }
        assertThrows(Exception::class.java) { parseDiscovery(surveySummary(coverage), listOf(host)) }
    }

    @Test fun samePortAcrossTwoHostsIsNotDeduplicatedAndExportsKeepOptions() {
        val observed = listOf("10.0.11.1", "10.0.11.2").map { HostObservation(it, "responding", "TCP connection established") }
        val session = FixtureSession(observed.map(::hostEvent) + observed.map {
            surveyResult(it.address, Observation(80, "open", true, service = "http", version = "nginx 1.26.0", confidence = "high"))
        }, surveySummary(CoverageSummary(2, 2, 2, 0, 0, 0, 0, false, 1), DiscoverySummary(2, 2, 2, 0, 0, 0)))
        var flags: Pair<Boolean, Boolean>? = null
        val vm = ScanViewModel(object : ScanBackend {
            override fun start(host: String, ports: String): ScanSession = error("legacy entry point used")
            override fun survey(host: String, ports: String, services: Boolean, discoveryOnly: Boolean): ScanSession { flags = services to discoveryOnly; return session }
        })
        try {
            vm.setHost("10.0.11.0/30"); vm.setPorts("80"); vm.setAuthorized(true); vm.start()
            val state = finished(vm)
            assertEquals(ScanPhase.COMPLETED, state.phase)
            assertEquals(2, state.observations.size)
            assertEquals(observed.map { it.address }, state.observations.map { it.host })
            assertEquals(true to false, flags)
            vm.setServices(false); vm.setDiscoveryOnly(true)
            assertFalse(vm.state.value.authorized)
            val report = Json.parseToJsonElement(vm.state.value.reportJson()).jsonObject
            assertTrue(report.getValue("services").jsonPrimitive.boolean)
            assertFalse(report.getValue("discovery_only").jsonPrimitive.boolean)
            assertEquals(2, report.getValue("hosts").jsonArray.size)
        } finally { vm.dispose() }
    }

    @Test fun discoveryOnlyAcceptsBlankPortInputAndExportsHosts() {
        val vm = ScanViewModel(ScanBackend { _, _ -> hostFixture() })
        try {
            vm.setHost("10.0.11.0/30"); vm.setPorts(""); vm.setDiscoveryOnly(true); vm.setAuthorized(true); vm.start()
            val state = finished(vm)
            assertEquals(ScanPhase.COMPLETED, state.phase)
            assertEquals(2, state.hosts.size)
            assertTrue(state.observations.isEmpty())
            assertEquals(1, state.discovery?.noResponse)
            assertEquals(false, state.scannedServices)
            assertTrue(Json.parseToJsonElement(state.reportJson()).jsonObject.getValue("discovery_only").jsonPrimitive.boolean)
        } finally { vm.dispose() }
    }

    @Test fun duplicateHostObservationsFailAndJoin() {
        val host = hostEvent(HostObservation("10.0.11.1", "responding", "TCP refused"))
        val session = FixtureSession(listOf(host, host), "unused")
        val vm = ScanViewModel(ScanBackend { _, _ -> session })
        try {
            vm.setHost("10.0.11.0/30"); vm.setAuthorized(true); vm.start()
            assertEquals(ScanPhase.FAILED, finished(vm).phase)
            assertTrue(session.cancels.get() > 0 && session.joins.get() > 0)
        } finally { vm.dispose() }
    }
}
