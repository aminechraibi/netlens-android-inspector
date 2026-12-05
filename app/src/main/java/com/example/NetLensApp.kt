package com.example

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import com.example.data.AppInventoryProvider
import com.example.data.FlowRepository
import com.example.data.SettingsRepository
import com.example.security.CertificateAuthorityManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

class NetLensApp : Application() {

    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    lateinit var settingsRepository: SettingsRepository
        private set

    lateinit var flowRepository: FlowRepository
        private set

    lateinit var appInventoryProvider: AppInventoryProvider
        private set

    lateinit var caManager: CertificateAuthorityManager
        private set

    override fun onCreate() {
        super.onCreate()
        instance = this
        createNotificationChannels()
        settingsRepository = SettingsRepository(this)
        flowRepository = FlowRepository()
        appInventoryProvider = AppInventoryProvider(this)
        caManager = CertificateAuthorityManager(this)
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val vpnChannel = NotificationChannel(
                CHANNEL_VPN,
                getString(R.string.vpn_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.vpn_channel_desc)
            }
            val webChannel = NotificationChannel(
                CHANNEL_WEB,
                getString(R.string.web_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.web_channel_desc)
            }
            nm.createNotificationChannel(vpnChannel)
            nm.createNotificationChannel(webChannel)
        }
    }

    companion object {
        const val CHANNEL_VPN = "netlens_vpn_channel"
        const val CHANNEL_WEB = "netlens_web_channel"

        @Volatile
        lateinit var instance: NetLensApp
            private set
    }
}
