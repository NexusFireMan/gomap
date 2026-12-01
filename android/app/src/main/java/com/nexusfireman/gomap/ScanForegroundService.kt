package com.nexusfireman.gomap

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.Manifest
import android.content.Intent
import android.content.pm.ServiceInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

class ScanForegroundService : Service() {
    companion object {
        const val START = "com.nexusfireman.gomap.START_SCAN"
        const val STOP = "com.nexusfireman.gomap.STOP_SCAN"
        internal const val CHANNEL = "active_scan"
        internal const val NOTIFICATION_ID = 1
        internal const val MAX_RUN_MS = 2 * 60 * 60 * 1000L
    }

    private val scan get() = (application as GoMapApplication).scan
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var monitor: Job? = null
    private var wakeLock: PowerManager.WakeLock? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (monitor?.isCompleted == true) monitor = null
        if (intent?.action == STOP) {
            scan.stop()
            if (monitor == null) stopSelf(startId)
            return START_NOT_STICKY
        }
        if (intent?.action != START || monitor != null) {
            if (monitor == null) stopSelf(startId)
            return START_NOT_STICKY
        }
        try {
            val manager = getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(NotificationChannel(CHANNEL, getString(R.string.scan_channel), NotificationManager.IMPORTANCE_LOW))
            val notification = notification(scan.state.value)
            if (Build.VERSION.SDK_INT >= 34) startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            else startForeground(NOTIFICATION_ID, notification)
            wakeLock = getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "GoMap:ActiveScan").apply {
                setReferenceCounted(false)
                acquire(MAX_RUN_MS + 5000)
            }
            scan.start()
            monitor = scope.launch {
                try {
                    var lastUpdate = 0L
                    val finished = withTimeoutOrNull(MAX_RUN_MS) {
                        scan.state.first { state ->
                            val now = System.nanoTime()
                            if (state.running && now - lastUpdate >= 1_000_000_000L &&
                                (Build.VERSION.SDK_INT < 33 || checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED)) {
                                manager.notify(NOTIFICATION_ID, notification(state))
                                lastUpdate = now
                            }
                            !state.running
                        }
                    }
                    if (finished == null) scan.failBackground(getString(R.string.background_limit))
                } catch (_: CancellationException) {
                    // Service teardown already cancels the native session.
                } catch (_: RuntimeException) {
                    scan.failBackground(getString(R.string.background_failed))
                } finally {
                    scan.stop()
                    releaseWakeLock()
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf(startId)
                }
            }
        } catch (_: RuntimeException) {
            scan.failBackground(getString(R.string.background_failed))
            releaseWakeLock()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    private fun notification(state: ScanState): Notification {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val stop = PendingIntent.getService(this, 1, Intent(this, ScanForegroundService::class.java).setAction(STOP), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val progress = state.progress
        val count = if (progress?.stage == "discovery") state.hosts.size else state.observations.size
        val text = if (progress == null) getString(R.string.running) else getString(
            if (progress.stage == "discovery") R.string.discovery_progress else R.string.port_progress, count, progress.requested)
        val public = Notification.Builder(this, CHANNEL).setSmallIcon(android.R.drawable.ic_menu_search)
            .setContentTitle("GoMap").setContentText(getString(R.string.active_scan)).build()
        return Notification.Builder(this, CHANNEL).setSmallIcon(android.R.drawable.ic_menu_search)
            .setContentTitle("GoMap").setContentText(text).setContentIntent(open)
            .setOngoing(true).setOnlyAlertOnce(true).setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(public).setCategory(Notification.CATEGORY_PROGRESS)
            .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
            .setProgress(progress?.requested ?: 0, count, progress == null)
            .addAction(Notification.Action.Builder(null, getString(R.string.stop), stop).build()).build()
    }

    private fun releaseWakeLock() {
        wakeLock?.let { if (it.isHeld) it.release() }
        wakeLock = null
    }

    override fun onDestroy() {
        scan.stop()
        scope.cancel()
        releaseWakeLock()
        super.onDestroy()
    }
}
