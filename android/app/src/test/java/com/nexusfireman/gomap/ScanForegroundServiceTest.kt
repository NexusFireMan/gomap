package com.nexusfireman.gomap

import android.app.Notification
import android.app.Service
import android.content.Intent
import android.os.Looper
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ServiceController
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowPowerManager
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class BackgroundTestApplication : GoMapApplication() {
    companion object { lateinit var model: ScanViewModel }
    override val scan get() = model
    override fun onCreate() { /* Fake backend: no JNI initialization in host tests. */ }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [31], application = BackgroundTestApplication::class)
class ScanForegroundServiceTest {
    private lateinit var model: ScanViewModel
    private lateinit var controller: ServiceController<ScanForegroundService>
    private val entered = CountDownLatch(1)
    private val released = CountDownLatch(1)
    private val calls = AtomicInteger()

    @Before fun setup() {
        model = ScanViewModel(ScanBackend { _, _ ->
            calls.incrementAndGet()
            object : ScanSession {
                override fun nextEvent(): String {
                    entered.countDown()
                    check(released.await(60, TimeUnit.SECONDS))
                    return ""
                }
                override fun cancel() { released.countDown() }
                override fun awaitSummary() = summaryEvent(CoverageSummary(1, 0, 0, 0, 0, 0, 1, true, 1), "cancelled")
            }
        })
        BackgroundTestApplication.model = model
        model.setHost("127.0.0.1"); model.setPorts("443"); model.setAuthorized(true)
        controller = Robolectric.buildService(ScanForegroundService::class.java).create()
    }

    @After fun cleanup() {
        controller.destroy()
        released.countDown()
        model.dispose()
        shadowOf(Looper.getMainLooper()).idle()
    }

    private fun start() {
        assertEquals(Service.START_NOT_STICKY, controller.get().onStartCommand(Intent().setAction(ScanForegroundService.START), 0, 1))
        assertTrue(entered.await(5, TimeUnit.SECONDS))
    }

    private fun awaitTerminal() {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (System.nanoTime() < deadline) {
            shadowOf(Looper.getMainLooper()).idle()
            if (!model.state.value.running && shadowOf(controller.get()).isForegroundStopped) return
            Thread.sleep(5)
        }
        fail("Service did not finish and release foreground ownership")
    }

    @Test fun activityStopAndRecreationDoNotCancelAndNotificationCanStop() {
        start()
        val lock = ShadowPowerManager.getLatestWakeLock()
        assertTrue(lock.isHeld)
        val notification = shadowOf(controller.get()).lastForegroundNotification
        assertEquals(Notification.VISIBILITY_PRIVATE, notification.visibility)
        assertFalse(notification.extras.toString().contains("127.0.0.1"))
        assertNotNull(notification.publicVersion)
        assertEquals(1, notification.actions.size)
        // Exercise lifecycle without rendering Compose outside its test clock.
        val activity = Robolectric.buildActivity(MainActivity::class.java).create().start().resume()
        activity.pause().stop().destroy()
        assertTrue(model.state.value.running)
        val reopened = Robolectric.buildActivity(MainActivity::class.java).create().start().resume()
        assertTrue(model.state.value.running)
        reopened.pause().stop().destroy()
        controller.get().onStartCommand(Intent().setAction(ScanForegroundService.START), 0, 2)
        assertEquals(1, calls.get())
        notification.actions.single().actionIntent.send()
        val action = shadowOf(controller.get().application).nextStartedService
        assertEquals(ScanForegroundService.STOP, action.action)
        controller.get().onStartCommand(action, 0, 3)
        awaitTerminal()
        assertFalse(lock.isHeld)
        assertEquals(ScanPhase.CANCELLED, model.state.value.phase)
        assertEquals(1, model.state.value.summary?.unreported)
    }

    @Test fun destructionCancelsWorkerAndReleasesWakeLock() {
        start()
        val lock = ShadowPowerManager.getLatestWakeLock()
        controller.get().onDestroy()
        awaitTerminal()
        assertFalse(lock.isHeld)
        assertEquals(ScanPhase.CANCELLED, model.state.value.phase)
    }

    @Test fun foregroundFailureDoesNotStartNativeWork() {
        shadowOf(controller.get()).setThrowInStartForeground(SecurityException("denied fixture"))
        controller.get().onStartCommand(Intent().setAction(ScanForegroundService.START), 0, 1)
        assertEquals(0, calls.get())
        assertEquals(ScanPhase.FAILED, model.state.value.phase)
        assertNotNull(model.state.value.error)
    }

    @Test fun completionReleasesResourcesAndRetainsResults() {
        model.dispose()
        model = ScanViewModel(ScanBackend { _, _ -> finishedFixture() })
        BackgroundTestApplication.model = model
        model.setHost("127.0.0.1"); model.setAuthorized(true)
        controller.get().onStartCommand(Intent().setAction(ScanForegroundService.START), 0, 1)
        awaitTerminal()
        assertEquals(ScanPhase.COMPLETED, model.state.value.phase)
        assertEquals(2, model.state.value.observations.size)
        assertFalse(ShadowPowerManager.getLatestWakeLock().isHeld)
    }

    @Test fun backendFailureAlsoReleasesResources() {
        model.dispose()
        model = ScanViewModel(ScanBackend { _, _ -> error("fake backend failure") })
        BackgroundTestApplication.model = model
        model.setHost("127.0.0.1"); model.setAuthorized(true)
        controller.get().onStartCommand(Intent().setAction(ScanForegroundService.START), 0, 1)
        awaitTerminal()
        assertEquals(ScanPhase.FAILED, model.state.value.phase)
        assertFalse(ShadowPowerManager.getLatestWakeLock().isHeld)
    }

    @Test fun nullRestartAndMissingConsentNeverStartScanning() {
        controller.get().onStartCommand(null, 0, 1)
        assertEquals(0, calls.get())
        model.setAuthorized(false)
        controller.get().onStartCommand(Intent().setAction(ScanForegroundService.START), 0, 2)
        assertEquals(0, calls.get())
        assertFalse(ShadowPowerManager.getLatestWakeLock().isHeld)
    }

    @Test fun maximumWakeTimeStopsWithExplicitIncompleteError() {
        start()
        val lock = ShadowPowerManager.getLatestWakeLock()
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(ScanForegroundService.MAX_RUN_MS))
        awaitTerminal()
        assertFalse(lock.isHeld)
        assertEquals(ScanPhase.FAILED, model.state.value.phase)
        assertTrue(model.state.value.error.orEmpty().contains("Two-hour"))
        assertEquals(1, model.state.value.summary?.unreported)
    }
}
