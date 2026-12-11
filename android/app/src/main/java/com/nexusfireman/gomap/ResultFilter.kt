package com.nexusfireman.gomap

internal fun visiblePortResults(rows: List<Observation>, onlyOpen: Boolean): List<Observation> =
    rows.filter { it.state == "open" || (!onlyOpen && it.state == "filtered") }

internal data class HostPortGroup(val host: String, val hostname: String?, val openCount: Int, val rows: List<Observation>)

internal fun groupedPortResults(rows: List<Observation>, onlyOpen: Boolean, fallbackHost: String): List<HostPortGroup> =
    rows.groupBy { it.host.ifEmpty { fallbackHost } }.toSortedMap().mapNotNull { (host, all) ->
        val visible = visiblePortResults(all, onlyOpen)
        if (visible.isEmpty()) null else HostPortGroup(host,
            all.map { it.hostname }.filter { it.isNotBlank() }.distinct().singleOrNull(),
            all.count { it.state == "open" }, visible)
    }
