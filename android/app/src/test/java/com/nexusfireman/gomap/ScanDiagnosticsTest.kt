package com.nexusfireman.gomap

import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

private val diagnosticFixtureDevice = DiagnosticDevice("Fixture", "Lab phone", "test", 31)

internal fun diagnosticFixture(): DiagnosticsReport = DiagnosticsReport(device = DiagnosticDevice("Fixture", "Lab phone", "test", 31),
    collectionStatus = "collected", failedReads = 0, sampleLimitReached = false, windowMs = 5000,
    processCpuDeltaMs = 100, peakPssKiB = 2048, peakRssKiB = null, peakOpenFds = 12,
    batteryChangePoints = -1.0, chargeChangeUah = null,
    samples = listOf(DiagnosticSample(0, 0, DeviceReadings(processCpuMs = 0, pssKiB = 1024, batteryPercent = 80.0)),
        DiagnosticSample(5000, 0, DeviceReadings(processCpuMs = 100, pssKiB = 2048, batteryPercent = 79.0))))

class ScanDiagnosticsTest {
    @Test fun samplesUseActualTimeAndSignedDeviceBatteryChanges() {
        var now = 0L
        var value = DeviceReadings(processCpuMs = 100, pssKiB = 1000, openFds = 8, batteryPercent = 80.0, chargeCounterUah = 1000, plugged = false)
        lateinit var tick: () -> Unit
        var closed = 0
        val collector = DiagnosticsCollector(MetricsReader { value }, diagnosticFixtureDevice, { now }) { callback ->
            tick = callback; AutoCloseable { closed++ }
        }
        now = 6500
        value = value.copy(processCpuMs = 350, pssKiB = 1800, openFds = 15, batteryPercent = 79.0)
        tick()
        now = 12000
        value = value.copy(processCpuMs = 600, pssKiB = 1200, openFds = 9, batteryPercent = 81.0, chargeCounterUah = 1200, plugged = true)
        val report = collector.finish()
        assertEquals(12000L, report.windowMs)
        assertEquals(500L, report.processCpuDeltaMs)
        assertEquals(1800L, report.peakPssKiB)
        assertEquals(15, report.peakOpenFds)
        assertEquals(1.0, report.batteryChangePoints!!, 0.0)
        assertEquals(200L, report.chargeChangeUah)
        assertEquals(listOf(0L, 6500L, 12000L), report.samples.map { it.elapsedMs })
        assertNull(report.peakRssKiB)
        assertEquals(true, report.samples.last().readings.plugged)
        tick()
        assertSame(report, collector.finish())
        assertEquals(1, closed)
        assertEquals(3, report.samples.size)
    }

    @Test fun missingReadingsAndExceptionsAreNotInventedZeros() {
        for (error in listOf(SecurityException("fixture"), java.io.IOException("fixture"))) {
            var now = 0L
            val collector = DiagnosticsCollector(MetricsReader { throw error }, diagnosticFixtureDevice, { now }) { AutoCloseable {} }
            now = 10
            val report = collector.finish()
            assertEquals("unavailable", report.collectionStatus)
            assertEquals(2, report.failedReads)
            assertNull(report.processCpuDeltaMs)
            assertNull(report.peakPssKiB)
            assertNull(report.batteryChangePoints)
            assertTrue(report.samples.all { it.readings == DeviceReadings() })
        }
    }

    @Test fun sampleCapReservesFinalObservationAndStopsScheduling() {
        var now = 0L
        lateinit var tick: () -> Unit
        var closed = 0
        val collector = DiagnosticsCollector(MetricsReader { DeviceReadings(pssKiB = now + 1) }, diagnosticFixtureDevice, { now }) { callback ->
            tick = callback; AutoCloseable { closed++ }
        }
        repeat(DiagnosticsCollector.MAX_SAMPLES + 5) { now++; tick() }
        now = 10000
        val report = collector.finish()
        assertEquals(DiagnosticsCollector.MAX_SAMPLES, report.samples.size)
        assertEquals(10000L, report.samples.last().elapsedMs)
        assertTrue(report.sampleLimitReached)
        assertEquals("partial", report.collectionStatus)
        assertEquals(1, closed)
    }

    @Test fun controllerCollectsOnlyWhenEnabledAndFreezesExport() {
        val starts = AtomicInteger()
        val finishes = AtomicInteger()
        val model = ScanViewModel(ScanBackend { _, _ -> finishedFixture() }, diagnosticsFactory = {
            starts.incrementAndGet()
            RunDiagnostics { finishes.incrementAndGet(); diagnosticFixture() }
        })
        try {
            assertTrue(model.state.value.diagnosticsEnabled)
            model.setHost("127.0.0.1"); model.setAuthorized(true); model.start()
            val done = runBlocking { withTimeout(5000) { model.state.first { !it.running && it.phase != ScanPhase.IDLE } } }
            assertEquals(ScanPhase.COMPLETED, done.phase)
            assertEquals(1, starts.get()); assertEquals(1, finishes.get())
            model.setDiagnosticsEnabled(false)
            val report = Json.parseToJsonElement(model.state.value.reportJson()).jsonObject
            assertTrue(report.getValue("diagnostics_enabled").jsonPrimitive.boolean)
            assertEquals(100, report.getValue("diagnostics").jsonObject.getValue("process_cpu_delta_ms").jsonPrimitive.int)
            model.clear()
            assertNull(model.state.value.diagnostics)
            model.setAuthorized(true); model.start()
            runBlocking { withTimeout(5000) { model.state.first { !it.running && it.phase != ScanPhase.IDLE } } }
            assertEquals(1, starts.get()); assertEquals(1, finishes.get())
            assertNull(model.state.value.diagnostics)
            assertEquals(false, model.state.value.scannedDiagnosticsEnabled)
        } finally { model.dispose() }
    }

    @Test fun diagnosticFailureDoesNotFailSuccessfulScan() {
        for (startFailure in listOf(true, false)) {
            val model = ScanViewModel(ScanBackend { _, _ -> finishedFixture() }, diagnosticsFactory = {
                if (startFailure) error("fixture start failure")
                RunDiagnostics { error("fixture finish failure") }
            })
            try {
                model.setHost("127.0.0.1"); model.setAuthorized(true); model.start()
                val done = runBlocking { withTimeout(5000) { model.state.first { !it.running && it.phase != ScanPhase.IDLE } } }
                assertEquals(ScanPhase.COMPLETED, done.phase)
                assertEquals(2, done.observations.size)
                assertNull(done.error)
                assertEquals(if (startFailure) "collector_start_failed" else "collector_finish_failed", done.diagnosticsError)
            } finally { model.dispose() }
        }
    }

    @Test fun cancellationStillFinalizesTheCollector() {
        val reading = CountDownLatch(1)
        val release = CountDownLatch(1)
        val finishes = AtomicInteger()
        val model = ScanViewModel(ScanBackend { _, _ -> object : ScanSession {
            override fun nextEvent(): String { reading.countDown(); check(release.await(10, TimeUnit.SECONDS)); return "" }
            override fun cancel() { release.countDown() }
            override fun awaitSummary() = summaryEvent(CoverageSummary(1, 0, 0, 0, 0, 0, 1, true, 1), "cancelled")
        } }, diagnosticsFactory = { RunDiagnostics { finishes.incrementAndGet(); diagnosticFixture() } })
        try {
            model.setHost("127.0.0.1"); model.setAuthorized(true); model.start()
            assertTrue(reading.await(5, TimeUnit.SECONDS))
            model.stop()
            val done = runBlocking { withTimeout(5000) { model.state.first { !it.running && it.phase != ScanPhase.IDLE } } }
            assertEquals(ScanPhase.CANCELLED, done.phase)
            assertEquals(1, finishes.get())
            assertNotNull(done.diagnostics)
            assertEquals(1, done.summary?.unreported)
        } finally { release.countDown(); model.dispose() }
    }
}
