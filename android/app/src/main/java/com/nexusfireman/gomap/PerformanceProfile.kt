package com.nexusfireman.gomap

enum class PerformanceProfile(val wireName: String, val defaultTimeoutMs: Int) {
    CONSERVATIVE("conservative", 1500), BALANCED("balanced", 750), FAST("fast", 750),
}
