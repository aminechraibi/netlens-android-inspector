package com.example.vpn

import android.app.Notification
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.example.MainActivity
import com.example.NetLensApp
import com.example.R
import com.example.model.CaptureMode
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class InspectorVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunInterface: ParcelFileDescriptor? = null
    private var packetRouter: TunPacketRouter? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpnCapture()
                return START_NOT_STICKY
            }
            ACTION_RELOAD -> {
                startForeground(NOTIFICATION_ID, buildNotification())
                serviceScope.launch {
                    packetRouter?.stop()
                    packetRouter = null
                    runCatching { tunInterface?.close() }
                    tunInterface = null
                    startVpnCapture()
                }
                return START_STICKY
            }
        }

        startForeground(NOTIFICATION_ID, buildNotification())
        serviceScope.launch {
            startVpnCapture()
        }
        return START_STICKY
    }

    private suspend fun startVpnCapture() {
        if (tunInterface != null) return
        val app = NetLensApp.instance
        val settings = app.settingsRepository.settingsFlow.first()

        if (settings.selectedPackages.isEmpty() && !settings.captureNoAppTraffic) {
            app.flowRepository.setVpnState(
                false,
                "All capture switches are off. Enable at least one app or No-App Requests in the Apps tab."
            )
            stopSelf()
            return
        }

        try {
            val builder = Builder()
                .setSession("NetLens Local Inspector")
                .setMtu(1500)
                .addAddress("10.215.173.1", 24)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("8.8.8.8")
                .addDnsServer("1.1.1.1")

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            if (!settings.captureNoAppTraffic) {
                settings.selectedPackages.forEach { pkg ->
                    if (pkg != packageName) {
                        runCatching { builder.addAllowedApplication(pkg) }
                    }
                }
            } else {
                // Allow system / no-app traffic into TUN while excluding all disabled installed apps
                runCatching { builder.addDisallowedApplication(packageName) }
                val installed = app.appInventoryProvider.getInstalledApps()
                installed.forEach { info ->
                    if (info.packageName !in settings.selectedPackages) {
                        runCatching { builder.addDisallowedApplication(info.packageName) }
                    }
                }
            }

            val tun = builder.establish()
            if (tun == null) {
                app.flowRepository.setVpnState(false, "VPN permission was revoked or unavailable.")
                stopSelf()
                return
            }
            tunInterface = tun

            val shouldRecord: (String, Int) -> Boolean = { pkg, _ ->
                if (pkg.isBlank()) settings.captureNoAppTraffic else pkg in settings.selectedPackages
            }

            val router = TunPacketRouter(
                vpnService = this,
                tunFd = tun,
                scope = serviceScope,
                flowRepository = app.flowRepository,
                appInventoryProvider = app.appInventoryProvider,
                caManager = app.caManager,
                tlsMitmEnabled = settings.tlsMitmEnabled,
                shouldRecordFlow = shouldRecord
            )
            packetRouter = router
            router.start()
            app.flowRepository.setVpnState(true, null)
        } catch (t: Throwable) {
            app.flowRepository.setVpnState(false, t.message ?: "Failed to start VPN capture")
            stopVpnCapture()
        }
    }

    private fun stopVpnCapture() {
        packetRouter?.stop()
        packetRouter = null
        runCatching { tunInterface?.close() }
        tunInterface = null
        NetLensApp.instance.flowRepository.setVpnState(false, null)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            10,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            11,
            Intent(this, InspectorVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, NetLensApp.CHANNEL_VPN)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(getString(R.string.vpn_notification_title))
            .setContentText(getString(R.string.vpn_notification_text))
            .setContentIntent(openIntent)
            .addAction(0, getString(R.string.action_stop_capture), stopIntent)
            .setOngoing(true)
            .build()
    }

    override fun onRevoke() {
        stopVpnCapture()
        super.onRevoke()
    }

    override fun onDestroy() {
        packetRouter?.stop()
        runCatching { tunInterface?.close() }
        serviceScope.cancel()
        NetLensApp.instance.flowRepository.setVpnState(false, null)
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.example.vpn.START"
        const val ACTION_STOP = "com.example.vpn.STOP"
        const val ACTION_RELOAD = "com.example.vpn.RELOAD"
        private const val NOTIFICATION_ID = 1001

        fun start(context: Context) {
            val intent = Intent(context, InspectorVpnService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun reload(context: Context) {
            val intent = Intent(context, InspectorVpnService::class.java).setAction(ACTION_RELOAD)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, InspectorVpnService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }
    }
}
