package com.example

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.security.KeyChain
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.BarChart
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Waves
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.BarChart
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Waves
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavDestination.Companion.hasRoute
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.toRoute
import com.example.ui.ExportFormat
import com.example.ui.MainViewModel
import com.example.ui.screens.AppsScreen
import com.example.ui.screens.FlowDetailScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.screens.StatsScreen
import com.example.ui.screens.TrafficScreen
import com.example.ui.theme.NetLensTheme
import kotlinx.serialization.Serializable

@Serializable object TrafficRoute
@Serializable object AppsRoute
@Serializable object StatsRoute
@Serializable object SettingsRoute
@Serializable data class FlowDetailRoute(val flowId: Long)

private data class NavTab(
    val route: Any,
    val label: String,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
    val testTag: String
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            NetLensAppRoot()
        }
    }
}

@Composable
fun NetLensAppRoot(viewModel: MainViewModel = viewModel()) {
    val context = LocalContext.current
    val navController = rememberNavController()
    val snackbarHostState = remember { SnackbarHostState() }

    val flows by viewModel.filteredFlows.collectAsStateWithLifecycle()
    val stats by viewModel.stats.collectAsStateWithLifecycle()
    val filter by viewModel.filter.collectAsStateWithLifecycle()
    val vpnRunning by viewModel.vpnRunning.collectAsStateWithLifecycle()
    val vpnError by viewModel.vpnError.collectAsStateWithLifecycle()
    val webServerRunning by viewModel.webServerRunning.collectAsStateWithLifecycle()
    val webServerUrl by viewModel.webServerUrl.collectAsStateWithLifecycle()
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val installedApps by viewModel.installedApps.collectAsStateWithLifecycle()
    val flowCountsByPackage by viewModel.flowCountsByPackage.collectAsStateWithLifecycle()
    val selectedFlowId by viewModel.selectedFlowId.collectAsStateWithLifecycle()
    val selectedFlow by viewModel.selectedFlow.collectAsStateWithLifecycle()
    val statusBanner by viewModel.statusBanner.collectAsStateWithLifecycle()
    val lastSavedCertUri by viewModel.lastSavedCertUri.collectAsStateWithLifecycle()
    val lastSavedExport by viewModel.lastSavedExport.collectAsStateWithLifecycle()

    val activeAppLabel = remember(filter.packageName, installedApps, flows) {
        val pkg = filter.packageName ?: return@remember null
        if (pkg.isEmpty()) "System / No-App"
        else installedApps.firstOrNull { it.packageName == pkg }?.appName
            ?: flows.firstOrNull { it.packageName == pkg }?.appName
            ?: pkg
    }

    var pendingExportFormat by remember { mutableStateOf<ExportFormat?>(null) }

    val vpnPrepareLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            viewModel.startVpn(context)
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        val prep = viewModel.prepareVpnIntent(context)
        if (prep != null) vpnPrepareLauncher.launch(prep) else viewModel.startVpn(context)
    }

    val exportDocLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("*/*")
    ) { uri ->
        val fmt = pendingExportFormat
        pendingExportFormat = null
        if (uri != null && fmt != null) {
            viewModel.exportToUri(uri, fmt)
        }
    }

    val exportCaLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/x-x509-ca-cert")
    ) { uri ->
        if (uri != null) {
            viewModel.exportCaToUri(uri)
        }
    }

    val installCaLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { }

    LaunchedEffect(statusBanner) {
        statusBanner?.let { msg ->
            snackbarHostState.showSnackbar(msg)
            viewModel.dismissBanner()
        }
    }

    fun navigateToTab(route: Any) {
        navController.navigate(route) {
            popUpTo(TrafficRoute) { saveState = true }
            launchSingleTop = true
            restoreState = true
        }
    }

    fun triggerVpnToggle() {
        if (vpnRunning) {
            viewModel.stopVpn(context)
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }
        val prep = viewModel.prepareVpnIntent(context)
        if (prep != null) {
            vpnPrepareLauncher.launch(prep)
        } else {
            viewModel.startVpn(context)
        }
    }

    val tabs = remember {
        listOf(
            NavTab(TrafficRoute, "Traffic", Icons.Filled.Waves, Icons.Outlined.Waves, "nav_traffic"),
            NavTab(AppsRoute, "Apps", Icons.Filled.Apps, Icons.Outlined.Apps, "nav_apps"),
            NavTab(StatsRoute, "Stats", Icons.Filled.BarChart, Icons.Outlined.BarChart, "nav_stats"),
            NavTab(SettingsRoute, "Settings", Icons.Filled.Settings, Icons.Outlined.Settings, "nav_settings")
        )
    }

    val navBackStackEntry by navController.currentBackStackEntryAsState()
    val currentDest = navBackStackEntry?.destination

    NetLensTheme(darkTheme = settings.darkTheme) {
        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val useRail = maxWidth >= 600.dp
            val useSplitDetail = maxWidth >= 840.dp

            Scaffold(
                contentWindowInsets = WindowInsets.safeDrawing,
                snackbarHost = { SnackbarHost(snackbarHostState) },
                bottomBar = {
                    val showBottomBar = !useRail && currentDest?.hasRoute<FlowDetailRoute>() != true
                    if (showBottomBar) {
                        NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                            tabs.forEach { tab ->
                                val selected = currentDest?.hasRoute(tab.route::class) == true
                                NavigationBarItem(
                                    selected = selected,
                                    onClick = { navigateToTab(tab.route) },
                                    icon = {
                                        Icon(
                                            if (selected) tab.selectedIcon else tab.unselectedIcon,
                                            contentDescription = tab.label
                                        )
                                    },
                                    label = { Text(tab.label) },
                                    modifier = Modifier.testTag(tab.testTag)
                                )
                            }
                        }
                    }
                }
            ) { innerPadding ->
                Row(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding)
                ) {
                    if (useRail) {
                        NavigationRail(containerColor = MaterialTheme.colorScheme.surface) {
                            tabs.forEach { tab ->
                                val selected = currentDest?.hasRoute(tab.route::class) == true
                                NavigationRailItem(
                                    selected = selected,
                                    onClick = { navigateToTab(tab.route) },
                                    icon = {
                                        Icon(
                                            if (selected) tab.selectedIcon else tab.unselectedIcon,
                                            contentDescription = tab.label
                                        )
                                    },
                                    label = { Text(tab.label) },
                                    modifier = Modifier.testTag(tab.testTag)
                                )
                            }
                        }
                        VerticalDivider()
                    }

                    NavHost(
                        navController = navController,
                        startDestination = TrafficRoute,
                        modifier = Modifier.weight(1f)
                    ) {
                        composable<TrafficRoute> {
                            if (useSplitDetail) {
                                Row(modifier = Modifier.fillMaxSize()) {
                                    TrafficScreen(
                                        flows = flows,
                                        stats = stats,
                                        filter = filter,
                                        selectedPackagesCount = settings.selectedPackages.size,
                                        captureNoAppTraffic = settings.captureNoAppTraffic,
                                        vpnRunning = vpnRunning,
                                        vpnError = vpnError,
                                        webServerRunning = webServerRunning,
                                        webServerUrl = webServerUrl,
                                        selectedFlowId = selectedFlowId,
                                        onToggleVpn = ::triggerVpnToggle,
                                        onClearCaptures = viewModel::clearCaptures,
                                        onQueryChange = viewModel::updateQuery,
                                        onToggleProtocol = viewModel::toggleProtocolFilter,
                                        onSelectStatusBucket = viewModel::setStatusBucketFilter,
                                        onToggleDecryptedOnly = { viewModel.setOnlyDecryptedFilter(!filter.onlyDecrypted) },
                                        onClearFilters = viewModel::clearFilters,
                                        onSelectFlow = { viewModel.selectFlow(it) },
                                        onOpenApps = { navigateToTab(AppsRoute) },
                                        onOpenSettings = { navigateToTab(SettingsRoute) },
                                        activeAppLabel = activeAppLabel,
                                        onClearAppFilter = { viewModel.setAppFilter(null) },
                                        modifier = Modifier.weight(1.1f).fillMaxHeight()
                                    )
                                    VerticalDivider()
                                    FlowDetailScreen(
                                        flow = selectedFlow,
                                        redactCredentials = settings.redactCredentials,
                                        showBackButton = false,
                                        onBack = {},
                                        modifier = Modifier.weight(1f).fillMaxHeight()
                                    )
                                }
                            } else {
                                TrafficScreen(
                                    flows = flows,
                                    stats = stats,
                                    filter = filter,
                                    selectedPackagesCount = settings.selectedPackages.size,
                                    captureNoAppTraffic = settings.captureNoAppTraffic,
                                    vpnRunning = vpnRunning,
                                    vpnError = vpnError,
                                    webServerRunning = webServerRunning,
                                    webServerUrl = webServerUrl,
                                    selectedFlowId = selectedFlowId,
                                    onToggleVpn = ::triggerVpnToggle,
                                    onClearCaptures = viewModel::clearCaptures,
                                    onQueryChange = viewModel::updateQuery,
                                    onToggleProtocol = viewModel::toggleProtocolFilter,
                                    onSelectStatusBucket = viewModel::setStatusBucketFilter,
                                    onToggleDecryptedOnly = { viewModel.setOnlyDecryptedFilter(!filter.onlyDecrypted) },
                                    onClearFilters = viewModel::clearFilters,
                                    onSelectFlow = { id ->
                                        viewModel.selectFlow(id)
                                        navController.navigate(FlowDetailRoute(id))
                                    },
                                    onOpenApps = { navigateToTab(AppsRoute) },
                                    onOpenSettings = { navigateToTab(SettingsRoute) },
                                    activeAppLabel = activeAppLabel,
                                    onClearAppFilter = { viewModel.setAppFilter(null) }
                                )
                            }
                        }

                        composable<AppsRoute> {
                            AppsScreen(
                                apps = installedApps,
                                enabledPackages = settings.selectedPackages,
                                captureNoAppTraffic = settings.captureNoAppTraffic,
                                onTogglePackage = { pkg, enabled ->
                                    viewModel.setPackageEnabled(context, pkg, enabled)
                                },
                                onToggleNoAppTraffic = { enabled ->
                                    viewModel.setCaptureNoAppTraffic(context, enabled)
                                },
                                onSetAllPackages = { enabled ->
                                    viewModel.setAllPackagesEnabled(context, enabled)
                                },
                                onRefreshApps = viewModel::refreshInstalledApps,
                                appFlowCounts = flowCountsByPackage,
                                noAppFlowCount = flowCountsByPackage[""] ?: 0,
                                onInspectApp = { pkg ->
                                    viewModel.setAppFilter(pkg)
                                    navigateToTab(TrafficRoute)
                                }
                            )
                        }

                        composable<FlowDetailRoute> { entry ->
                            val route = entry.toRoute<FlowDetailRoute>()
                            LaunchedEffect(route.flowId) {
                                viewModel.selectFlow(route.flowId)
                            }
                            FlowDetailScreen(
                                flow = selectedFlow,
                                redactCredentials = settings.redactCredentials,
                                showBackButton = true,
                                onBack = { navController.popBackStack() }
                            )
                        }

                        composable<StatsRoute> {
                            StatsScreen(
                                stats = stats,
                                hasSavedExport = lastSavedExport != null,
                                savedExportLabel = lastSavedExport?.second?.name,
                                onExport = { format ->
                                    pendingExportFormat = format
                                    exportDocLauncher.launch(format.defaultFileName)
                                },
                                onOpenSavedExport = { viewModel.openSavedExport(context) }
                            )
                        }

                        composable<SettingsRoute> {
                            SettingsScreen(
                                settings = settings,
                                webServerRunning = webServerRunning,
                                webServerUrl = webServerUrl,
                                caSubject = viewModel.caManager.getCaSubject(),
                                caFingerprint = viewModel.caManager.getCaFingerprintSha256(),
                                pcapdroidMitmInstalled = viewModel.caManager.isPcapdroidMitmInstalled(),
                                hasSavedCert = lastSavedCertUri != null,
                                onSetDarkTheme = viewModel::setDarkTheme,
                                onSetTlsMitm = viewModel::setTlsMitmEnabled,
                                onSetRedact = viewModel::setRedactCredentials,
                                onInstallCa = {
                                    val der = viewModel.caManager.getCaCertDerBytes()
                                    if (der != null) {
                                        val intent: Intent = KeyChain.createInstallIntent().apply {
                                            putExtra(KeyChain.EXTRA_CERTIFICATE, der)
                                            putExtra(KeyChain.EXTRA_NAME, "NetLens Local Inspection CA")
                                        }
                                        installCaLauncher.launch(intent)
                                    }
                                },
                                onExportCa = { exportCaLauncher.launch("NetLens_Local_CA.crt") },
                                onOpenSavedCert = { viewModel.openSavedCert(context) },
                                onRegenerateCa = viewModel::regenerateCa,
                                onToggleWebServer = {
                                    if (webServerRunning) viewModel.stopWebServer(context)
                                    else viewModel.startWebServer(context)
                                },
                                onUpdatePort = viewModel::updateWebPort,
                                onUpdatePasscode = viewModel::updateWebPasscode,
                                onRegeneratePasscode = viewModel::regeneratePasscode
                            )
                        }
                    }
                }
            }
        }
    }
}
