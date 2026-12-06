package com.example

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import com.example.model.AppInfo
import com.example.model.AppStat
import com.example.model.CaptureStats
import com.example.model.CapturedFlow
import com.example.model.Direction
import com.example.model.DnsAnswer
import com.example.model.DnsQuestion
import com.example.model.DnsRecordInfo
import com.example.model.FlowFilter
import com.example.model.FlowStatus
import com.example.model.HostStat
import com.example.model.HttpExchange
import com.example.model.InspectionStatus
import com.example.model.InspectorSettings
import com.example.model.MqttPacketInfo
import com.example.model.PayloadChunk
import com.example.model.ProtocolType
import com.example.model.WebSocketFrame
import com.example.ui.ExportFormat
import com.example.ui.screens.AppsScreen
import com.example.ui.screens.FlowDetailScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.screens.StatsScreen
import com.example.ui.screens.TrafficScreen
import com.example.ui.theme.LocalIsDarkTheme
import com.example.ui.theme.NetLensTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class NetLensScreensUiTest {

    @get:Rule
    val composeTestRule = createComposeRule()

    @Test
    fun `theme defaults to light and responds to darkTheme parameter`() {
        var darkState by mutableStateOf(false)
        var observedDark: Boolean? = null

        composeTestRule.setContent {
            NetLensTheme(darkTheme = darkState) {
                observedDark = LocalIsDarkTheme.current
            }
        }
        composeTestRule.waitForIdle()
        assertEquals(false, observedDark)

        darkState = true
        composeTestRule.waitForIdle()
        assertEquals(true, observedDark)
    }

    @Test
    fun `apps screen defaults switches off searches apps and toggles no-app and app switches`() {
        val sampleApps = listOf(
            AppInfo("com.example.browser", "Sample Browser", 10101),
            AppInfo("com.example.chat", "Chat App", 10102)
        )
        val toggledPackages = mutableListOf<Pair<String, Boolean>>()
        var noAppValue = false
        var setAllValue: Boolean? = null

        composeTestRule.setContent {
            NetLensTheme {
                AppsScreen(
                    apps = sampleApps,
                    enabledPackages = emptySet(),
                    captureNoAppTraffic = false,
                    onTogglePackage = { pkg, en -> toggledPackages.add(pkg to en) },
                    onToggleNoAppTraffic = { noAppValue = it },
                    onSetAllPackages = { setAllValue = it },
                    onRefreshApps = {}
                )
            }
        }
        composeTestRule.waitForIdle()

        composeTestRule.onNodeWithTag("apps_switch_list").performScrollToNode(hasTestTag("no_app_card"))
        composeTestRule.onNodeWithTag("no_app_capture_switch").assertIsOff()
        composeTestRule.onNodeWithTag("no_app_capture_switch").performClick()
        assertTrue(noAppValue)

        composeTestRule.onNodeWithTag("apps_switch_list").performScrollToNode(hasTestTag("app_switch_com.example.browser"))
        composeTestRule.onNodeWithTag("app_switch_com.example.browser").assertIsOff()
        composeTestRule.onNodeWithTag("app_switch_com.example.browser").performClick()
        assertEquals("com.example.browser" to true, toggledPackages.last())

        composeTestRule.onNodeWithTag("apps_switch_list").performScrollToNode(hasTestTag("app_switch_com.example.chat"))
        composeTestRule.onNodeWithTag("app_switch_com.example.chat").assertIsOff()

        composeTestRule.onNodeWithTag("apps_search_input").performTextInput("Chat")
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("apps_switch_list").performScrollToNode(hasTestTag("app_switch_com.example.chat"))
        composeTestRule.onNodeWithTag("app_switch_com.example.chat").assertIsDisplayed()
        composeTestRule.onAllNodesWithText("Sample Browser").assertCountEquals(0)

        composeTestRule.onNodeWithTag("apps_enable_all_button").performClick()
        assertEquals(true, setAllValue)
        composeTestRule.onNodeWithTag("apps_disable_all_button").performClick()
        assertEquals(false, setAllValue)
    }

    @Test
    fun `apps screen renders app icons filters enabled apps and triggers request inspection`() {
        val sampleApps = listOf(
            AppInfo("com.example.browser", "Sample Browser", 10101),
            AppInfo("com.example.chat", "Chat App", 10102)
        )
        var inspectedPkg: String? = null

        composeTestRule.setContent {
            NetLensTheme {
                AppsScreen(
                    apps = sampleApps,
                    enabledPackages = setOf("com.example.browser"),
                    captureNoAppTraffic = false,
                    onTogglePackage = { _, _ -> },
                    onToggleNoAppTraffic = {},
                    onSetAllPackages = {},
                    onRefreshApps = {},
                    appFlowCounts = mapOf("com.example.browser" to 3),
                    noAppFlowCount = 0,
                    onInspectApp = { inspectedPkg = it }
                )
            }
        }
        composeTestRule.waitForIdle()

        composeTestRule.onNodeWithTag("apps_switch_list").performScrollToNode(hasTestTag("app_card_com.example.browser"))
        composeTestRule.onNodeWithContentDescription("Sample Browser icon").assertIsDisplayed()
        composeTestRule.onNodeWithTag("apps_switch_list").performScrollToNode(hasTestTag("view_app_requests_com.example.browser"))
        composeTestRule.onNodeWithText("3 captured requests").assertIsDisplayed()

        composeTestRule.onNodeWithTag("apps_filter_enabled").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onAllNodesWithText("Chat App").assertCountEquals(0)

        composeTestRule.onNodeWithTag("apps_switch_list").performScrollToNode(hasTestTag("view_app_requests_com.example.browser"))
        composeTestRule.onNodeWithTag("view_app_requests_com.example.browser").performClick()
        assertEquals("com.example.browser", inspectedPkg)
    }

    @Test
    fun `traffic screen empty state guides app selection and switches to live flows`() {
        var openedApps = false
        var selectedFlow = -1L
        val sampleFlow = CapturedFlow(
            id = 42L,
            startedAtMs = 1700000000000L,
            updatedAtMs = 1700000000120L,
            durationMs = 120L,
            appName = "Sample Browser",
            packageName = "com.example.browser",
            protocol = ProtocolType.HTTPS,
            transport = "TCP",
            inspectionStatus = InspectionStatus.TLS_DECRYPTED,
            flowStatus = FlowStatus.CLOSED,
            sourceIp = "10.215.173.1",
            sourcePort = 45000,
            destIp = "93.184.216.34",
            destPort = 443,
            host = "api.example.com",
            bytesSent = 320L,
            bytesReceived = 2048L,
            httpExchanges = listOf(HttpExchange(method = "GET", url = "https://api.example.com/v1/feed", statusCode = 200))
        )

        var flowsState by mutableStateOf<List<CapturedFlow>>(emptyList())
        var statsState by mutableStateOf(CaptureStats())
        var selectedCountState by mutableStateOf(0)
        var noAppState by mutableStateOf(false)
        var vpnRunningState by mutableStateOf(false)

        composeTestRule.setContent {
            NetLensTheme {
                TrafficScreen(
                    flows = flowsState,
                    stats = statsState,
                    filter = FlowFilter(),
                    selectedPackagesCount = selectedCountState,
                    captureNoAppTraffic = noAppState,
                    vpnRunning = vpnRunningState,
                    vpnError = null,
                    webServerRunning = false,
                    webServerUrl = null,
                    selectedFlowId = null,
                    onToggleVpn = {},
                    onClearCaptures = {},
                    onQueryChange = {},
                    onToggleProtocol = {},
                    onSelectStatusBucket = {},
                    onToggleDecryptedOnly = {},
                    onClearFilters = {},
                    onSelectFlow = { selectedFlow = it },
                    onOpenApps = { openedApps = true },
                    onOpenSettings = {}
                )
            }
        }
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("empty_select_apps_button").performScrollTo().assertIsDisplayed().performClick()
        assertTrue(openedApps)

        flowsState = listOf(sampleFlow)
        statsState = CaptureStats(totalFlows = 1, totalBytesSent = 320L, totalBytesReceived = 2048L)
        selectedCountState = 2
        noAppState = true
        vpnRunningState = true
        composeTestRule.waitForIdle()

        composeTestRule.onNodeWithText("Apps: 2 enabled + No-App").assertIsDisplayed()
        composeTestRule.onNodeWithTag("traffic_flow_list").performScrollToNode(hasTestTag("flow_card_42"))
        composeTestRule.onNodeWithTag("flow_card_42").assertIsDisplayed().performClick()
        assertEquals(42L, selectedFlow)
    }

    @Test
    fun `traffic screen displays active app filter banner and clears filter`() {
        var clearedAppFilter = false
        composeTestRule.setContent {
            NetLensTheme {
                TrafficScreen(
                    flows = emptyList(),
                    stats = CaptureStats(),
                    filter = FlowFilter(packageName = "com.example.browser"),
                    selectedPackagesCount = 1,
                    captureNoAppTraffic = false,
                    vpnRunning = false,
                    vpnError = null,
                    webServerRunning = false,
                    webServerUrl = null,
                    selectedFlowId = null,
                    onToggleVpn = {},
                    onClearCaptures = {},
                    onQueryChange = {},
                    onToggleProtocol = {},
                    onSelectStatusBucket = {},
                    onToggleDecryptedOnly = {},
                    onClearFilters = {},
                    onSelectFlow = {},
                    onOpenApps = {},
                    onOpenSettings = {},
                    activeAppLabel = "Sample Browser",
                    onClearAppFilter = { clearedAppFilter = true }
                )
            }
        }
        composeTestRule.waitForIdle()

        composeTestRule.onNodeWithTag("active_app_filter_banner").assertIsDisplayed()
        composeTestRule.onNodeWithText("App: Sample Browser • 0 requests").assertIsDisplayed()
        composeTestRule.onNodeWithTag("clear_app_filter_button").performClick()
        assertTrue(clearedAppFilter)
    }

    @Test
    fun `flow detail screen renders redacted headers json hex and dissector frames`() {
        val richFlow = CapturedFlow(
            id = 7L,
            startedAtMs = 1700000000000L,
            updatedAtMs = 1700000000080L,
            durationMs = 80L,
            uid = 10101,
            packageName = "com.example.chat",
            appName = "Chat App",
            protocol = ProtocolType.WSS,
            transport = "TCP",
            inspectionStatus = InspectionStatus.TLS_DECRYPTED,
            inspectionNote = "Decrypted TLS -> WebSocket (WSS) frames decoded",
            sourceIp = "10.215.173.1",
            sourcePort = 45001,
            destIp = "203.0.113.10",
            destPort = 443,
            host = "realtime.chat.io",
            chunks = listOf(PayloadChunk(1L, Direction.CLIENT_TO_SERVER, "HELLO".toByteArray())),
            httpExchanges = listOf(
                HttpExchange(
                    method = "GET",
                    url = "https://realtime.chat.io/ws?token=leak",
                    requestHeaders = mapOf("Authorization" to "Bearer secret_jwt"),
                    responseHeaders = mapOf("Upgrade" to "websocket"),
                    statusCode = 101,
                    statusMessage = "Switching Protocols",
                    responseBodyText = "{\"connected\":true,\"token\":\"secret_body\"}",
                    responseBodySize = 39
                )
            ),
            webSocketFrames = listOf(
                WebSocketFrame(
                    id = 1L,
                    timestampMs = 2L,
                    direction = Direction.CLIENT_TO_SERVER,
                    fin = true,
                    opcode = 1,
                    opcodeName = "TEXT",
                    masked = true,
                    payloadLength = 10,
                    payloadText = "{\"ping\":1}",
                    payloadHex = "7b 22 70 69 6e 67 22 3a 31 7d"
                )
            ),
            dnsInfo = DnsRecordInfo(
                transactionId = 1,
                isResponse = true,
                opcode = "QUERY",
                rcode = "NOERROR",
                questions = listOf(DnsQuestion("realtime.chat.io", "A", 1)),
                answers = listOf(DnsAnswer("realtime.chat.io", "A", 60L, "203.0.113.10"))
            ),
            mqttPackets = listOf(
                MqttPacketInfo(
                    timestampMs = 3L,
                    direction = Direction.SERVER_TO_CLIENT,
                    packetType = "PUBLISH",
                    topic = "chat/room1",
                    qos = 0,
                    retain = false,
                    payloadPreview = "hi"
                )
            )
        )

        composeTestRule.setContent {
            NetLensTheme {
                FlowDetailScreen(
                    flow = richFlow,
                    redactCredentials = true,
                    showBackButton = true,
                    onBack = {}
                )
            }
        }
        composeTestRule.waitForIdle()
        composeTestRule.onAllNodesWithText("realtime.chat.io").onFirst().assertIsDisplayed()
        composeTestRule.onNodeWithText("203.0.113.10:443").performScrollTo().assertIsDisplayed()

        composeTestRule.onNodeWithTag("detail_tab_1").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("Bearer [REDACTED]").performScrollTo().assertIsDisplayed()

        composeTestRule.onNodeWithTag("detail_tab_2").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("JSON (Formatted)").performScrollTo().assertIsDisplayed()

        composeTestRule.onNodeWithTag("detail_tab_3").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("Client → Server").performScrollTo().assertIsDisplayed()

        composeTestRule.onNodeWithTag("detail_tab_4").performScrollTo().performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("WebSocket Frames (1)").performScrollTo().assertIsDisplayed()
    }

    @Test
    fun `stats screen export buttons and open saved reflect saved state`() {
        var exportedFormat: ExportFormat? = null
        var openedSaved = false
        var hasSaved by mutableStateOf(false)
        var savedLabel by mutableStateOf<String?>(null)

        val sampleStats = CaptureStats(
            totalFlows = 5,
            totalBytesSent = 1024L,
            totalBytesReceived = 4096L,
            protocolCounts = mapOf("HTTPS" to 3, "DNS" to 2),
            protocolBytes = mapOf("HTTPS" to 4800L, "DNS" to 320L),
            decryptedCount = 3,
            encryptedOrOpaqueCount = 2,
            topApps = listOf(AppStat("Sample Browser", "com.example.browser", 3, 4800L)),
            topHosts = listOf(HostStat("api.example.com", 3, 4800L))
        )

        composeTestRule.setContent {
            NetLensTheme {
                StatsScreen(
                    stats = sampleStats,
                    hasSavedExport = hasSaved,
                    savedExportLabel = savedLabel,
                    onExport = { exportedFormat = it },
                    onOpenSavedExport = { openedSaved = true }
                )
            }
        }
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("stats_list").performScrollToNode(hasTestTag("stats_export_card"))
        composeTestRule.onNodeWithTag("open_saved_export_button").assertIsNotEnabled()
        composeTestRule.onNodeWithTag("export_har_button").performClick()
        assertEquals(ExportFormat.HAR, exportedFormat)

        hasSaved = true
        savedLabel = "HAR"
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("stats_list").performScrollToNode(hasTestTag("stats_export_card"))
        composeTestRule.onNodeWithTag("open_saved_export_button").assertIsEnabled().performClick()
        assertTrue(openedSaved)
    }

    @Test
    fun `settings tabs switch cleanly without scrolling and open saved cert button reflects state`() {
        var darkChanged: Boolean? = null
        var webToggled = false
        var openedCert = false

        composeTestRule.setContent {
            NetLensTheme {
                SettingsScreen(
                    settings = InspectorSettings(webPasscodePlainPreview = "TestPass99"),
                    webServerRunning = false,
                    webServerUrl = null,
                    caSubject = "CN=NetLens Local Inspection CA",
                    caFingerprint = "AA:BB:CC",
                    pcapdroidMitmInstalled = false,
                    hasSavedCert = true,
                    onSetDarkTheme = { darkChanged = it },
                    onSetTlsMitm = {},
                    onSetRedact = {},
                    onInstallCa = {},
                    onExportCa = {},
                    onOpenSavedCert = { openedCert = true },
                    onRegenerateCa = {},
                    onToggleWebServer = { webToggled = true },
                    onUpdatePort = {},
                    onUpdatePasscode = {},
                    onRegeneratePasscode = {}
                )
            }
        }
        composeTestRule.waitForIdle()

        composeTestRule.onNodeWithTag("dark_theme_switch").performScrollTo().assertIsOff().performClick()
        assertEquals(true, darkChanged)
        composeTestRule.onNodeWithTag("redact_credentials_switch").performScrollTo().assertIsOn()

        composeTestRule.onNodeWithTag("settings_tab_1").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("web_server_toggle_button").performScrollTo().assertIsDisplayed().performClick()
        assertTrue(webToggled)
        composeTestRule.onNodeWithText("TestPass99").performScrollTo().assertIsDisplayed()

        composeTestRule.onNodeWithTag("settings_tab_2").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("tls_mitm_switch").performScrollTo().assertIsOn()
        composeTestRule.onNodeWithTag("open_saved_ca_button").performScrollTo().assertIsEnabled().performClick()
        assertTrue(openedCert)

        composeTestRule.onNodeWithTag("settings_tab_3").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithTag("support_kofi_button").performScrollTo().assertIsDisplayed()
        assertFalse(InspectorSettings().darkTheme)
    }
}
