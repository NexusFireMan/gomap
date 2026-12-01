package com.nexusfireman.gomap

import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class PerformanceProfileTest {
    @Test fun defaultsBoundsAndChangesRequireFreshConsent() {
        val model = ScanViewModel(ScanBackend { _, _ -> error("must not scan") })
        try {
            assertEquals(PerformanceProfile.BALANCED, model.state.value.performance)
            assertEquals(750, model.state.value.timeoutMs)
            model.setAuthorized(true); model.setPerformance(PerformanceProfile.CONSERVATIVE)
            assertFalse(model.state.value.authorized)
            assertEquals(1500, model.state.value.timeoutMs)
            model.setAuthorized(true); model.setTimeoutMs(2500)
            assertFalse(model.state.value.authorized)
            model.setPerformance(PerformanceProfile.FAST)
            assertEquals(750, model.state.value.timeoutMs)
            for (value in listOf(0, 249, 251, 5001)) assertThrows(Exception::class.java) { model.setTimeoutMs(value) }
        } finally { model.dispose() }
    }

    @Test fun actualSettingsAndFrozenExportSurviveLaterFormEdits() {
        val applied = AppliedSettings("conservative", 16, 50, 2500, 800, 8, 4000)
        val text = Json.parseToJsonElement(surveySummary(CoverageSummary(0, 0, 0, 0, 0, 0, 0, false, 1))).jsonObject
        val summary = JsonObject(text + ("settings" to wireJson.encodeToJsonElement(AppliedSettings.serializer(), applied))).toString()
        var chosen: Pair<PerformanceProfile, Int>? = null
        val model = ScanViewModel(object : ScanBackend {
            override fun start(host: String, ports: String): ScanSession = error("legacy start used")
            override fun configuredSurvey(host: String, ports: String, services: Boolean, discoveryOnly: Boolean, profile: PerformanceProfile, timeoutMs: Int): ScanSession {
                chosen = profile to timeoutMs
                return FixtureSession(emptyList(), summary)
            }
        })
        try {
            model.setHost("127.0.0.1"); model.setPerformance(PerformanceProfile.CONSERVATIVE); model.setTimeoutMs(2500)
            model.setAuthorized(true); model.start()
            val done = runBlocking { withTimeout(5000) { model.state.first { !it.running && it.phase != ScanPhase.IDLE } } }
            assertEquals(ScanPhase.COMPLETED, done.phase)
            assertEquals(PerformanceProfile.CONSERVATIVE to 2500, chosen)
            assertEquals(applied, done.appliedSettings)
            model.setPerformance(PerformanceProfile.FAST)
            val report = Json.parseToJsonElement(model.state.value.reportJson()).jsonObject
            assertEquals("conservative", report.getValue("performance_profile").jsonPrimitive.content)
            assertEquals(2500, report.getValue("connect_timeout_ms").jsonPrimitive.int)
            assertEquals(50, report.getValue("settings").jsonObject.getValue("rate").jsonPrimitive.int)
            assertThrows(Exception::class.java) { parseSettings(summary, PerformanceProfile.FAST, 2500) }
            assertThrows(Exception::class.java) { parseSettings(summary, PerformanceProfile.CONSERVATIVE, 750) }
            model.clear()
            assertNull(model.state.value.appliedSettings)
        } finally { model.dispose() }
    }
}
