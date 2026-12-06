package com.example.ui

import android.app.Application
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.NetLensApp
import com.example.export.CaptureExporters
import com.example.model.AppInfo
import com.example.model.CaptureMode
import com.example.model.CaptureStats
import com.example.model.CapturedFlow
import com.example.model.FlowFilter
import com.example.model.InspectorSettings
import com.example.model.ProtocolType
import com.example.vpn.InspectorVpnService
import com.example.web.EmbeddedWebServer
import com.example.web.WebDashboardService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class ExportFormat(val extension: String, val mimeType: String, val defaultFileName: String) {
    PCAP("pcap", "application/vnd.tcpdump.pcap", "netlens_capture.pcap"),
    HAR("har", "application/json", "netlens_capture.har"),
    JSON("json", "application/json", "netlens_capture.json")
}

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as NetLensApp
    private val flowRepo = app.flowRepository
    private val settingsRepo = app.settingsRepository
    private val appInventory = app.appInventoryProvider
    val caManager = app.caManager

    val vpnRunning: StateFlow<Boolean> = flowRepo.vpnRunning
    val vpnError: StateFlow<String?> = flowRepo.vpnError
    val webServerRunning: StateFlow<Boolean> = flowRepo.webServerRunning
    val webServerUrl: StateFlow<String?> = flowRepo.webServerUrl
    val stats: StateFlow<CaptureStats> = flowRepo.stats

    val settings: StateFlow<InspectorSettings> = settingsRepo.settingsFlow.stateIn(
        scope = viewModelScope,
        started = SharingStarted.Eagerly,
        initialValue = InspectorSettings()
    )

    private val _filter = MutableStateFlow(FlowFilter())
    val filter: StateFlow<FlowFilter> = _filter.asStateFlow()

    val filteredFlows: StateFlow<List<CapturedFlow>> = combine(flowRepo.flows, _filter) { flows, flt ->
        EmbeddedWebServer.filterFlows(flows, flt)
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList()
    )

    val flowCountsByPackage: StateFlow<Map<String, Int>> = flowRepo.flows
        .map { flows ->
            val counts = HashMap<String, Int>()
            for (flow in flows) {
                counts[flow.packageName] = (counts[flow.packageName] ?: 0) + 1
            }
            counts
        }
        .stateIn(
            scope = viewModelScope,
            started = SharingStarted.WhileSubscribed(5000),
            initialValue = emptyMap()
        )

    private val _installedApps = MutableStateFlow<List<AppInfo>>(emptyList())
    val installedApps: StateFlow<List<AppInfo>> = _installedApps.asStateFlow()

    private val _selectedFlowId = MutableStateFlow<Long?>(null)
    val selectedFlowId: StateFlow<Long?> = _selectedFlowId.asStateFlow()

    val selectedFlow: StateFlow<CapturedFlow?> = combine(flowRepo.flows, _selectedFlowId) { flows, id ->
        id?.let { target -> flows.firstOrNull { it.id == target } }
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = null
    )

    private val _statusBanner = MutableStateFlow<String?>(null)
    val statusBanner: StateFlow<String?> = _statusBanner.asStateFlow()

    private val _lastSavedCertUri = MutableStateFlow<Uri?>(null)
    val lastSavedCertUri: StateFlow<Uri?> = _lastSavedCertUri.asStateFlow()

    private val _lastSavedExport = MutableStateFlow<Pair<Uri, ExportFormat>?>(null)
    val lastSavedExport: StateFlow<Pair<Uri, ExportFormat>?> = _lastSavedExport.asStateFlow()

    init {
        viewModelScope.launch(Dispatchers.IO) {
            settingsRepo.ensurePasscodeInitialized()
            _installedApps.value = appInventory.getInstalledApps()
        }
    }

    fun selectFlow(id: Long?) {
        _selectedFlowId.value = id
    }

    fun updateQuery(query: String) {
        _filter.value = _filter.value.copy(query = query)
    }

    fun toggleProtocolFilter(protocol: ProtocolType) {
        val cur = _filter.value.protocols.toMutableSet()
        if (!cur.add(protocol)) cur.remove(protocol)
        _filter.value = _filter.value.copy(protocols = cur)
    }

    fun setStatusBucketFilter(bucket: String?) {
        _filter.value = _filter.value.copy(
            statusBucket = if (_filter.value.statusBucket == bucket) null else bucket
        )
    }

    fun setOnlyDecryptedFilter(onlyDecrypted: Boolean) {
        _filter.value = _filter.value.copy(onlyDecrypted = onlyDecrypted)
    }

    fun setAppFilter(packageName: String?) {
        _filter.value = _filter.value.copy(packageName = packageName)
    }

    fun clearFilters() {
        _filter.value = FlowFilter()
    }

    fun startVpn(context: Context) {
        InspectorVpnService.start(context)
    }

    fun stopVpn(context: Context) {
        InspectorVpnService.stop(context)
    }

    fun clearCaptures() {
        flowRepo.clear()
        _selectedFlowId.value = null
    }

    fun prepareVpnIntent(context: Context) = VpnService.prepare(context)

    fun startWebServer(context: Context) {
        viewModelScope.launch {
            val s = settingsRepo.ensurePasscodeInitialized()
            WebDashboardService.start(context, s.webServerPort)
        }
    }

    fun stopWebServer(context: Context) {
        WebDashboardService.stop(context)
    }

    fun setCaptureMode(mode: CaptureMode) {
        viewModelScope.launch { settingsRepo.setCaptureMode(mode) }
    }

    fun togglePackageSelection(pkg: String) {
        viewModelScope.launch { settingsRepo.toggleSelectedPackage(pkg) }
    }

    fun setPackageEnabled(context: Context, pkg: String, enabled: Boolean) {
        viewModelScope.launch {
            settingsRepo.setPackageEnabled(pkg, enabled)
            if (vpnRunning.value) {
                InspectorVpnService.reload(context)
            }
        }
    }

    fun setAllPackagesEnabled(context: Context, enabled: Boolean) {
        viewModelScope.launch {
            val pkgs = if (enabled) _installedApps.value.map { it.packageName }.toSet() else emptySet()
            settingsRepo.setSelectedPackages(pkgs)
            if (vpnRunning.value) {
                if (!enabled && !settings.value.captureNoAppTraffic) {
                    InspectorVpnService.stop(context)
                } else {
                    InspectorVpnService.reload(context)
                }
            }
        }
    }

    fun setCaptureNoAppTraffic(context: Context, enabled: Boolean) {
        viewModelScope.launch {
            settingsRepo.setCaptureNoAppTraffic(enabled)
            if (vpnRunning.value) {
                if (!enabled && settings.value.selectedPackages.isEmpty()) {
                    InspectorVpnService.stop(context)
                } else {
                    InspectorVpnService.reload(context)
                }
            }
        }
    }

    fun setDarkTheme(dark: Boolean) {
        viewModelScope.launch { settingsRepo.setDarkTheme(dark) }
    }

    fun applyAppScopeIfRunning(context: Context) {
        if (vpnRunning.value) {
            InspectorVpnService.reload(context)
            _statusBanner.value = "Updated per-app VPN capture scope."
        }
    }

    fun refreshInstalledApps() {
        viewModelScope.launch(Dispatchers.IO) {
            _installedApps.value = appInventory.getInstalledApps()
        }
    }

    fun setTlsMitmEnabled(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.setTlsMitmEnabled(enabled) }
    }

    fun setRedactCredentials(enabled: Boolean) {
        viewModelScope.launch { settingsRepo.setRedactCredentials(enabled) }
    }

    fun updateWebPort(port: Int) {
        viewModelScope.launch {
            settingsRepo.setWebServerPort(port)
            _statusBanner.value = "Dashboard port updated to $port (restart server if active)."
        }
    }

    fun updateWebPasscode(passcode: String) {
        viewModelScope.launch {
            runCatching { settingsRepo.setWebPasscode(passcode) }
                .onSuccess { _statusBanner.value = "LAN dashboard passcode updated." }
                .onFailure { _statusBanner.value = it.message ?: "Passcode must be at least 6 characters." }
        }
    }

    fun regeneratePasscode() {
        viewModelScope.launch {
            val code = settingsRepo.regenerateWebPasscode()
            _statusBanner.value = "Generated new LAN passcode: $code"
        }
    }

    fun regenerateCa() {
        viewModelScope.launch(Dispatchers.IO) {
            caManager.regenerateCa()
            _statusBanner.value = "New Root CA generated. Re-install certificate to inspect HTTPS."
        }
    }

    fun exportToUri(uri: Uri, format: ExportFormat) {
        viewModelScope.launch(Dispatchers.IO) {
            val context = getApplication<Application>()
            val redact = settings.value.redactCredentials
            val result = runCatching {
                val bytes: ByteArray = when (format) {
                    ExportFormat.PCAP -> CaptureExporters.exportPcap(flowRepo.snapshotRawPackets())
                    ExportFormat.HAR -> CaptureExporters.exportHar(flowRepo.flows.value, redact).toByteArray(Charsets.UTF_8)
                    ExportFormat.JSON -> CaptureExporters.exportJson(flowRepo.flows.value, flowRepo.stats.value, redact).toByteArray(Charsets.UTF_8)
                }
                context.contentResolver.openOutputStream(uri)?.use { os ->
                    os.write(bytes)
                } ?: error("Cannot open destination URI")
            }
            withContext(Dispatchers.Main) {
                if (result.isSuccess) {
                    _lastSavedExport.value = uri to format
                    _statusBanner.value = "Exported ${format.name} successfully."
                } else {
                    _statusBanner.value = "Export failed: ${result.exceptionOrNull()?.message}"
                }
            }
        }
    }

    fun exportCaToUri(uri: Uri) {
        viewModelScope.launch(Dispatchers.IO) {
            val context = getApplication<Application>()
            val result = runCatching {
                val pem = caManager.getCaCertPem()
                context.contentResolver.openOutputStream(uri)?.use { os ->
                    os.write(pem.toByteArray(Charsets.UTF_8))
                } ?: error("Cannot open file destination")
            }
            withContext(Dispatchers.Main) {
                if (result.isSuccess) {
                    _lastSavedCertUri.value = uri
                    _statusBanner.value = "Root CA certificate (.crt) saved."
                } else {
                    _statusBanner.value = "CA export failed: ${result.exceptionOrNull()?.message}"
                }
            }
        }
    }

    fun openSavedCert(context: Context) {
        val uri = _lastSavedCertUri.value ?: return
        openUri(context, uri, "application/x-x509-ca-cert", "Open Saved CA Certificate")
    }

    fun openSavedExport(context: Context) {
        val saved = _lastSavedExport.value ?: return
        openUri(context, saved.first, saved.second.mimeType, "Open Saved ${saved.second.name}")
    }

    private fun openUri(context: Context, uri: Uri, mimeType: String, chooserTitle: String) {
        val viewIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, mimeType)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        val started = runCatching {
            context.startActivity(Intent.createChooser(viewIntent, chooserTitle).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            })
        }.isSuccess
        if (!started) {
            _statusBanner.value = "No installed app can open this file type directly."
        }
    }

    fun dismissBanner() {
        _statusBanner.value = null
    }
}
