package com.example.web

import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.example.MainActivity
import com.example.NetLensApp
import com.example.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class WebDashboardService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var server: EmbeddedWebServer? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopServer()
            return START_NOT_STICKY
        }

        val app = NetLensApp.instance
        startForeground(NOTIFICATION_ID, buildNotification("Starting LAN dashboard..."))

        serviceScope.launch {
            val settings = app.settingsRepository.ensurePasscodeInitialized()
            val port = intent?.getIntExtra(EXTRA_PORT, settings.webServerPort) ?: settings.webServerPort
            val web = EmbeddedWebServer(
                context = applicationContext,
                scope = serviceScope,
                flowRepository = app.flowRepository,
                settingsRepository = app.settingsRepository,
                appInventoryProvider = app.appInventoryProvider
            )
            server = web
            web.start(port)
                .onSuccess { url ->
                    app.flowRepository.setWebServerState(true, url)
                    val nm = getSystemService(android.app.NotificationManager::class.java)
                    nm.notify(NOTIFICATION_ID, buildNotification("Listening at $url"))
                }
                .onFailure { err ->
                    app.flowRepository.setWebServerState(false, null)
                    app.flowRepository.setVpnState(app.flowRepository.vpnRunning.value, "Web server error: ${err.message}")
                    stopServer()
                }
        }

        return START_STICKY
    }

    private fun stopServer() {
        server?.stop()
        server = null
        NetLensApp.instance.flowRepository.setWebServerState(false, null)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            20,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            21,
            Intent(this, WebDashboardService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, NetLensApp.CHANNEL_WEB)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(getString(R.string.web_notification_title))
            .setContentText(text)
            .setContentIntent(openIntent)
            .addAction(0, getString(R.string.action_stop_web), stopIntent)
            .setOngoing(true)
            .build()
    }

    override fun onDestroy() {
        server?.stop()
        serviceScope.cancel()
        NetLensApp.instance.flowRepository.setWebServerState(false, null)
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.example.web.START"
        const val ACTION_STOP = "com.example.web.STOP"
        const val EXTRA_PORT = "port"
        private const val NOTIFICATION_ID = 1002

        fun start(context: Context, port: Int) {
            val intent = Intent(context, WebDashboardService::class.java)
                .setAction(ACTION_START)
                .putExtra(EXTRA_PORT, port)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, WebDashboardService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }
    }
}
