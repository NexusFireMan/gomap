package com.nexusfireman.gomap

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class DiagnosticsBuildPolicyTest {
    @Test fun diagnosticsRequireDebugBuildEvenWithCollectorConfigured() {
        val model = ScanViewModel(ScanBackend { _, _ -> finishedFixture() }, diagnosticsFactory = {
            RunDiagnostics { diagnosticFixture() }
        })
        try {
            assertEquals(BuildConfig.DEBUG, model.state.value.diagnosticsEnabled)
            model.setDiagnosticsEnabled(false)
            assertFalse(model.state.value.diagnosticsEnabled)
            model.setDiagnosticsEnabled(true)
            assertEquals(BuildConfig.DEBUG, model.state.value.diagnosticsEnabled)
        } finally { model.dispose() }
    }

    @Test fun diagnosticsCannotBeEnabledWithoutCollector() {
        val model = ScanViewModel(ScanBackend { _, _ -> finishedFixture() })
        try {
            model.setDiagnosticsEnabled(true)
            assertFalse(model.state.value.diagnosticsEnabled)
        } finally { model.dispose() }
    }
}
