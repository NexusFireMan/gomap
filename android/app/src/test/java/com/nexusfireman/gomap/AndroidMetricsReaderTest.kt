package com.nexusfireman.gomap

import android.app.Application
import android.content.Intent
import android.os.BatteryManager
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [31], application = Application::class)
class AndroidMetricsReaderTest {
    @Test fun batteryUnitsAndUnsupportedChargeCounterAreExplicit() {
        val context = RuntimeEnvironment.getApplication()
        val manager = context.getSystemService(BatteryManager::class.java)
        shadowOf(manager).setIntProperty(BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER, Int.MIN_VALUE)
        val state = Intent(Intent.ACTION_BATTERY_CHANGED).putExtra(BatteryManager.EXTRA_LEVEL, 1)
            .putExtra(BatteryManager.EXTRA_SCALE, 2).putExtra(BatteryManager.EXTRA_TEMPERATURE, 293)
            .putExtra(BatteryManager.EXTRA_PLUGGED, BatteryManager.BATTERY_PLUGGED_USB)
        val reading = AndroidMetricsReader(context) { state }.read()
        assertEquals(50.0, reading.batteryPercent!!, 0.0)
        assertEquals(29.3, reading.batteryTemperatureC!!, 0.0001)
        assertEquals(true, reading.plugged)
        assertNull(reading.chargeCounterUah)
        assertNull(reading.rssKiB)
    }

    @Test fun absentOrInvalidBatteryExtrasAreNotZeroReadings() {
        val context = RuntimeEnvironment.getApplication()
        for (intent in listOf(null, Intent().putExtra(BatteryManager.EXTRA_LEVEL, 50).putExtra(BatteryManager.EXTRA_SCALE, 0))) {
            val reading = AndroidMetricsReader(context) { intent }.read()
            assertNull(reading.batteryPercent)
            assertNull(reading.batteryTemperatureC)
            assertNull(reading.plugged)
        }
    }
}
