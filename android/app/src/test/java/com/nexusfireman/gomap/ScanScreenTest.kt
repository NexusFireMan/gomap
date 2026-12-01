package com.nexusfireman.gomap

import android.app.Application
import android.graphics.Bitmap
import android.graphics.Canvas
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.unit.Density
import androidx.compose.ui.semantics.SemanticsActions
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [31], application = Application::class, qualifiers = "en-rUS-w360dp-h800dp")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ScanScreenTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()
    private val calls = AtomicInteger()
    private val vm = ScanViewModel(ScanBackend { _, _ -> calls.incrementAndGet(); finishedFixture() })
    @After fun cleanup() { vm.dispose() }

    @Test fun devDiagnosticsCanBeDisabledAndSummaryRemainsExportable() {
        val model = ScanViewModel(ScanBackend { _, _ -> finishedFixture() }, diagnosticsFactory = { RunDiagnostics { diagnosticFixture() } })
        try {
            compose.setContent { GoMapTheme { ScanScreen(model) } }
            compose.onNodeWithTag("scan-settings").performScrollTo().performClick()
            compose.onNodeWithTag("diagnostics-toggle").performScrollTo().assertIsOn().performClick().assertIsOff()
            compose.onNodeWithTag("diagnostics-toggle").performClick().assertIsOn()
            compose.onNodeWithText("Target IP / CIDR").performScrollTo().performTextInput("127.0.0.1")
            compose.onNodeWithTag("authorization").performScrollTo().performClick()
            compose.onNodeWithText("Start").performScrollTo().performClick()
            compose.waitUntil(5000) { model.state.value.phase == ScanPhase.COMPLETED }
            compose.onNodeWithTag("scan-content").performScrollToNode(hasTestTag("diagnostics-summary"))
            compose.onNodeWithTag("diagnostics-summary").assertIsDisplayed()
            screenshot("phone-diagnostics.png")
            compose.onNodeWithContentDescription("Export JSON").assertIsEnabled()
        } finally { model.dispose() }
    }

    @Test fun performanceSettingsAreExplicitAndNeverStartScanning() {
        compose.setContent { GoMapTheme { ScanScreen(vm) } }
        compose.onNodeWithTag("scan-settings").performScrollTo().performClick()
        compose.onNodeWithTag("performance-preset").performScrollTo().performClick()
        compose.onNodeWithText("Conservative").performClick()
        assertEquals(PerformanceProfile.CONSERVATIVE, vm.state.value.performance)
        assertEquals(1500, vm.state.value.timeoutMs)
        compose.onNodeWithTag("connect-timeout").performScrollTo().performSemanticsAction(SemanticsActions.SetProgress) { it(2500f) }
        assertEquals(2500, vm.state.value.timeoutMs)
        assertEquals(0, calls.get())
        assertEquals(false, vm.state.value.authorized)
        screenshot("phone-performance-settings.png")
    }

    @Test fun phaseProgressAndHostGroupsCanBeCollapsedIndependently() {
        val hosts = listOf("10.0.11.1", "10.0.11.2")
        val session = FixtureSession(listOf(progressEvent("discovery", 2)) + hosts.map {
            hostEvent(HostObservation(it, "responding", "TCP response"))
        } + listOf(progressEvent("ports", 2),
            surveyResult(hosts[0], Observation(22222, "open", true, hostname = "LAB-WINDOWS")),
            surveyResult(hosts[1], Observation(33333, "open", true))),
            surveySummary(CoverageSummary(2, 2, 2, 0, 0, 0, 0, false, 1), DiscoverySummary(2, 2, 2, 0, 0, 0)))
        val model = ScanViewModel(ScanBackend { _, _ -> session })
        try {
            compose.setContent { GoMapTheme { ScanScreen(model) } }
            compose.onNodeWithText("Target IP / CIDR").performTextInput("10.0.11.0/30")
            compose.onNodeWithTag("authorization").performClick()
            compose.onNodeWithText("Start").performClick()
            compose.waitUntil(5000) { model.state.value.phase == ScanPhase.COMPLETED }
            compose.onNodeWithTag("phase-progress").performScrollTo().assertTextEquals("Scanning host-ports: 2/2")
            compose.onNodeWithTag("scan-content").performScrollToNode(hasTestTag("host-toggle/${hosts[0]}"))
            compose.onNodeWithTag("host-toggle/${hosts[0]}").performClick()
            compose.onNodeWithText("22222").assertDoesNotExist()
            compose.onNodeWithTag("scan-content").performScrollToNode(hasText("33333"))
            compose.onNodeWithText("33333").assertIsDisplayed()
            compose.onNodeWithTag("scan-content").performScrollToNode(hasTestTag("host-toggle/${hosts[0]}"))
            compose.onNodeWithTag("host-toggle/${hosts[0]}").performClick()
            compose.onNodeWithTag("scan-content").performScrollToNode(hasText("22222"))
            compose.onNodeWithText("22222").assertIsDisplayed()
            screenshot("phone-grouped-hosts.png")
        } finally { model.dispose() }
    }

    @Test fun defaultPortViewIncludesFilteredAndExcludesClosedRows() {
        val rows = listOf(Observation(22221, "closed", false), Observation(22222, "open", true), Observation(22223, "filtered", false))
        val model = ScanViewModel(ScanBackend { _, _ -> FixtureSession(
            rows.map { surveyResult("127.0.0.1", it) },
            surveySummary(CoverageSummary(3, 3, 1, 1, 1, 0, 0, false, 1)),
        ) })
        try {
            compose.setContent { GoMapTheme { ScanScreen(model) } }
            compose.onNodeWithText("Target IP / CIDR").performTextInput("127.0.0.1")
            compose.onNodeWithTag("authorization").performClick()
            compose.onNodeWithText("Start").performClick()
            compose.waitUntil(5000) { model.state.value.phase == ScanPhase.COMPLETED }
            compose.onNodeWithTag("scan-content").performScrollToNode(hasText("Open + filtered"))
            compose.onNodeWithText("Open + filtered").assertIsSelected()
            compose.onNodeWithTag("scan-content").performScrollToNode(hasText("22223"))
            compose.onNodeWithText("22223").assertIsDisplayed()
            compose.onNodeWithText("22221").assertDoesNotExist()
            screenshot("phone-open-filtered.png")
        } finally { model.dispose() }
    }

    @Test fun authorizationGatesStartAndResultsAreUsableAtPhoneWidth() {
        compose.setContent { GoMapTheme { ScanScreen(vm) } }
        compose.onNodeWithText("Start").assertIsNotEnabled()
        compose.onNodeWithText("Target IP / CIDR").performTextInput("127.0.0.1")
        compose.onNodeWithText("Ports").performTextClearance()
        compose.onNodeWithText("Ports").performTextInput("22,443")
        assertEquals(0, calls.get())
        compose.onNodeWithTag("authorization").performClick()
        compose.onNodeWithText("Start").assertIsEnabled()
        screenshot("phone-ready.png")
        compose.onNodeWithText("Start").performClick()
        compose.waitUntil(5000) { vm.state.value.phase == ScanPhase.COMPLETED }
        compose.onNodeWithText("Completed").assertIsDisplayed()
        compose.onNodeWithTag("scan-content").performScrollToNode(hasText("Results"))
        compose.onNode(hasText("Open") and hasClickAction()).performScrollTo().assertIsDisplayed().performClick().assertIsSelected()
        compose.onNodeWithTag("scan-content").performScrollToNode(hasText("443"))
        compose.onNodeWithText("443").assertIsDisplayed()
        compose.onNodeWithText("22").assertDoesNotExist()
        screenshot("phone-results.png")
        assertEquals(1, calls.get())
    }

    @Test fun largeFontControlsRemainReachable() {
        compose.setContent {
            val density = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(density.density, 2f)) { GoMapTheme { ScanScreen(vm) } }
        }
        compose.onNodeWithText("Target IP / CIDR").performTextInput("127.0.0.1")
        compose.onNodeWithTag("authorization").performScrollTo().performClick()
        compose.onNodeWithText("Start").performScrollTo().assertIsDisplayed().assertIsEnabled()
        compose.onNodeWithContentDescription("About GoMap").assertIsDisplayed()
        compose.onNodeWithContentDescription("Clear results").assertIsDisplayed()
        val portMode = compose.onNodeWithTag("scan-mode-0").fetchSemanticsNode().boundsInRoot
        val hostMode = compose.onNodeWithTag("scan-mode-1").fetchSemanticsNode().boundsInRoot
        assertEquals(portMode.height, hostMode.height, 1f)
        screenshot("phone-large-font.png")
    }

    @Test fun hostDiscoveryKeepsSilentHostsSeparateAndVisibleOnRequest() {
        val hostModel = ScanViewModel(ScanBackend { _, _ -> hostFixture() })
        try {
            compose.setContent { GoMapTheme { ScanScreen(hostModel) } }
            compose.onNodeWithText("Host discovery").performClick()
            compose.onNodeWithText("Target IP / CIDR").performTextInput("10.0.11.0/30")
            compose.onNodeWithTag("authorization").performClick()
            compose.onNodeWithText("Start").performClick()
            compose.waitUntil(5000) { hostModel.state.value.phase == ScanPhase.COMPLETED }
            compose.onNodeWithText("All hosts").performScrollTo().performClick()
            compose.onNodeWithTag("scan-content").performScrollToNode(hasText("10.0.11.2"))
            compose.onNodeWithText("10.0.11.2").assertIsDisplayed()
            compose.onNodeWithTag("scan-content").performScrollToNode(hasText("No TCP response · not confirmed down"))
            compose.onNodeWithText("No TCP response · not confirmed down").assertIsDisplayed()
            screenshot("phone-network-hosts.png")
        } finally { hostModel.dispose() }
    }

    @Test fun nativeServiceVersionAndEvidenceRemainReadable() {
        val bannerModel = ScanViewModel(ScanBackend { _, _ -> FixtureSession(
            listOf(surveyResult("127.0.0.1", Observation(22222, "open", true, service = "ssh", version = "OpenSSH 9.9", confidence = "high", evidence = "SSH-2.0-OpenSSH_9.9"))),
            surveySummary(CoverageSummary(1, 1, 1, 0, 0, 0, 0, false, 1)),
        ) })
        try {
            compose.setContent { GoMapTheme { ScanScreen(bannerModel) } }
            compose.onNodeWithText("Target IP / CIDR").performTextInput("127.0.0.1")
            compose.onNodeWithText("Ports").performTextClearance()
            compose.onNodeWithText("Ports").performTextInput("22222")
            compose.onNodeWithTag("authorization").performClick()
            compose.onNodeWithText("Start").performClick()
            compose.waitUntil(5000) { bannerModel.state.value.phase == ScanPhase.COMPLETED }
            compose.onNodeWithTag("scan-content").performScrollToNode(hasText("OpenSSH 9.9"))
            compose.onNodeWithText("OpenSSH 9.9").assertIsDisplayed()
            compose.onNodeWithTag("scan-content").performScrollToNode(hasText("SSH-2.0-OpenSSH_9.9"))
            compose.onNodeWithText("SSH-2.0-OpenSSH_9.9").assertIsDisplayed()
            screenshot("phone-services.png")
        } finally { bannerModel.dispose() }
    }

    @Test fun portDropdownPreservesManualPortsAndOffersBothProfiles() {
        vm.initializeHost("10.0.11.5")
        compose.setContent { GoMapTheme { ScanScreen(vm) } }
        compose.onNodeWithText("Ports").performTextClearance()
        compose.onNodeWithText("Ports").performTextInput("2222,8080")
        compose.onNodeWithTag("port-preset").performClick()
        compose.onNodeWithText("All (65535)").performClick()
        assertEquals(PortPreset.ALL, vm.state.value.portPreset)
        compose.onNodeWithText("Ports").assertDoesNotExist()
        compose.onNodeWithTag("port-preset").performClick()
        compose.onNodeWithText("Common (1000)").performClick()
        assertEquals("@common1000", vm.state.value.effectivePorts)
        screenshot("phone-port-profiles.png")
        compose.onNodeWithTag("port-preset").performClick()
        compose.onNodeWithText("Custom").performClick()
        compose.onNodeWithText("Ports").assertTextContains("2222,8080")
        assertEquals(0, calls.get())
    }

    @Test fun toolbarStopRemainsReachableWhileBrowsingStreamedPorts() {
        val stopped = CountDownLatch(1)
        val streamModel = ScanViewModel(ScanBackend { _, _ -> object : ScanSession {
            var delivered = 0
            override fun nextEvent(): String {
                if (delivered < 40) return resultEvent(Observation(++delivered, "open", true))
                check(stopped.await(30, TimeUnit.SECONDS)); return ""
            }
            override fun cancel() { stopped.countDown() }
            override fun awaitSummary(): String = summaryEvent(CoverageSummary(100, delivered, delivered, 0, 0, 0, 100 - delivered, true, 1), "cancelled")
        } })
        try {
            compose.setContent { GoMapTheme { ScanScreen(streamModel) } }
            compose.onNodeWithText("Target IP / CIDR").performTextInput("127.0.0.1")
            compose.onNodeWithText("Ports").performTextClearance()
            compose.onNodeWithText("Ports").performTextInput("1-100")
            compose.onNodeWithTag("authorization").performClick()
            compose.onNodeWithText("Start").performClick()
            compose.waitUntil(5000) { streamModel.state.value.observations.size >= 32 }
            compose.onNodeWithTag("scan-content").performScrollToNode(hasText("32"))
            compose.onNodeWithContentDescription("Stop").assertIsDisplayed().performClick()
            compose.waitUntil(5000) { streamModel.state.value.phase == ScanPhase.CANCELLED }
            assertEquals(60, streamModel.state.value.summary?.unreported)
        } finally { stopped.countDown(); streamModel.dispose() }
    }

    private fun screenshot(name: String) {
        compose.waitForIdle()
        // Draw the Robolectric view explicitly; there is no real display Surface
        // for PixelCopy/captureToImage on this host-only test runtime.
        lateinit var image: Bitmap
        compose.runOnIdle {
            val view = compose.activity.window.decorView
            image = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
            view.draw(Canvas(image))
        }
        val file = File("build/reports/ui/$name")
        requireNotNull(file.parentFile).mkdirs()
        file.outputStream().use { image.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
}
