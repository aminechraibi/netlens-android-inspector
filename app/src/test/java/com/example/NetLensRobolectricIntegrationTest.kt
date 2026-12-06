package com.example

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.example.data.FlowRepository
import com.example.data.SettingsRepository
import com.example.model.CapturedFlow
import com.example.model.HttpExchange
import com.example.model.InspectionStatus
import com.example.model.ProtocolType
import com.example.security.CertificateAuthorityManager
import com.example.web.EmbeddedWebServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.net.HttpURLConnection
import java.net.URL

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class NetLensRobolectricIntegrationTest {

    @Test
    fun `certificate authority generates exports crt issues leaf ssl context and rotates`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val ca = CertificateAuthorityManager(context)

        assertTrue(ca.isCaReady())
        val initialFp = ca.getCaFingerprintSha256()
        assertTrue(initialFp.contains(":"))
        assertTrue(ca.getCaSubject().contains("NetLens"))

        val pem = ca.getCaCertPem()
        assertTrue(pem.startsWith("-----BEGIN CERTIFICATE-----"))
        assertTrue(pem.trim().endsWith("-----END CERTIFICATE-----"))

        val crtFile = ca.writeExportedCrtFile()
        assertTrue(crtFile.exists())
        assertTrue(crtFile.readText().contains("BEGIN CERTIFICATE"))

        // Issue leaf certs for domain and IP
        val domainCtx = ca.getSslContextForHost("api.example.com")
        val ipCtx = ca.getSslContextForHost("192.168.1.10")
        assertTrue(domainCtx.protocol == "TLS")
        assertTrue(ipCtx.protocol == "TLS")

        // Rotate CA changes fingerprint
        ca.regenerateCa()
        assertTrue(ca.isCaReady())
        assertNotEquals(initialFp, ca.getCaFingerprintSha256())
    }

    @Test
    fun `settings repository persists defaults packages no-app capture dark theme and passcodes`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val repo = SettingsRepository(context)

        val initial = repo.settingsFlow.first()
        assertFalse(initial.darkTheme)
        assertFalse(initial.captureNoAppTraffic)
        assertTrue(initial.selectedPackages.isEmpty())

        repo.setPackageEnabled("com.example.one", true)
        repo.setPackageEnabled("com.example.two", true)
        repo.setPackageEnabled("com.example.one", false)
        repo.setCaptureNoAppTraffic(true)
        repo.setDarkTheme(true)

        val updated = repo.settingsFlow.first()
        assertEquals(setOf("com.example.two"), updated.selectedPackages)
        assertTrue(updated.captureNoAppTraffic)
        assertTrue(updated.darkTheme)

        val withPasscode = repo.ensurePasscodeInitialized()
        val code = withPasscode.webPasscodePlainPreview
        assertTrue(code.length >= 6)
        assertTrue(repo.verifyPasscode(code, withPasscode))
        assertFalse(repo.verifyPasscode("wrong-passcode", withPasscode))

        val rotated = repo.regenerateWebPasscode()
        assertNotEquals(code, rotated)
    }

    @Test
    fun `embedded web server authenticates rate-limits serves redacted flows and exports over loopback`() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val settingsRepo = SettingsRepository(context)
        val flowRepo = FlowRepository()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        val settings = settingsRepo.ensurePasscodeInitialized()
        val passcode = settings.webPasscodePlainPreview

        flowRepo.upsertFlow(
            CapturedFlow(
                id = flowRepo.allocateFlowId(),
                startedAtMs = 1700000000000L,
                updatedAtMs = 1700000000050L,
                durationMs = 50L,
                packageName = "com.example.client",
                appName = "Client",
                protocol = ProtocolType.HTTPS,
                transport = "TCP",
                inspectionStatus = InspectionStatus.TLS_DECRYPTED,
                sourceIp = "10.215.173.1",
                sourcePort = 46000,
                destIp = "93.184.216.34",
                destPort = 443,
                host = "api.service.dev",
                httpExchanges = listOf(
                    HttpExchange(
                        method = "GET",
                        path = "/profile",
                        url = "https://api.service.dev/profile",
                        requestHeaders = mapOf("Authorization" to "Bearer secret_live_token"),
                        statusCode = 200
                    )
                )
            )
        )

        val server = EmbeddedWebServer(context, scope, flowRepo, settingsRepo)
        try {
            val startResult = server.start(0)
            assertTrue(startResult.isSuccess)
            val port = server.boundPort
            val base = "http://127.0.0.1:$port"

            // 1. Dashboard HTML is served
            val htmlConn = (URL("$base/").openConnection() as HttpURLConnection)
            assertEquals(200, htmlConn.responseCode)
            htmlConn.disconnect()

            // 2. Unauthenticated /api/flows returns 401
            val unauthConn = (URL("$base/api/flows").openConnection() as HttpURLConnection)
            assertEquals(401, unauthConn.responseCode)
            unauthConn.disconnect()

            // 3. Invalid logins trigger 401 then 429 rate limit after 5 attempts
            repeat(5) {
                val bad = (URL("$base/api/auth/login").openConnection() as HttpURLConnection).apply {
                    requestMethod = "POST"
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json")
                    outputStream.write("""{"passcode":"wrong123"}""".toByteArray())
                }
                assertEquals(401, bad.responseCode)
                bad.disconnect()
            }
            val limited = (URL("$base/api/auth/login").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
                outputStream.write("""{"passcode":"$passcode"}""".toByteArray())
            }
            assertEquals(429, limited.responseCode)
            limited.disconnect()

            // 4. Bypass IP rate limit via a second server instance for authenticated endpoint integration checks
            server.stop()
            val server2 = EmbeddedWebServer(context, scope, flowRepo, settingsRepo)
            assertTrue(server2.start(0).isSuccess)
            val base2 = "http://127.0.0.1:${server2.boundPort}"

            val loginConn = (URL("$base2/api/auth/login").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
                outputStream.write("""{"passcode":"$passcode"}""".toByteArray())
            }
            assertEquals(200, loginConn.responseCode)
            val cookie = loginConn.getHeaderField("Set-Cookie").orEmpty().substringBefore(';')
            assertTrue(cookie.startsWith("netlens_session="))
            loginConn.disconnect()

            val flowsConn = (URL("$base2/api/flows").openConnection() as HttpURLConnection).apply {
                setRequestProperty("Cookie", cookie)
            }
            assertEquals(200, flowsConn.responseCode)
            val flowsJson = flowsConn.inputStream.bufferedReader().readText()
            assertTrue(flowsJson.contains("api.service.dev"))
            assertFalse(flowsJson.contains("secret_live_token"))
            flowsConn.disconnect()

            // Test per-app web endpoints: /api/apps, /api/apps/toggle, and /api/flows?package=
            flowRepo.upsertFlow(
                CapturedFlow(
                    id = flowRepo.allocateFlowId(),
                    startedAtMs = 1700000000100L,
                    updatedAtMs = 1700000000120L,
                    durationMs = 20L,
                    packageName = "",
                    appName = "DNS Resolver (netd)",
                    protocol = ProtocolType.DNS,
                    transport = "UDP",
                    inspectionStatus = InspectionStatus.CLEARTEXT,
                    sourceIp = "10.215.173.1",
                    sourcePort = 51000,
                    destIp = "8.8.8.8",
                    destPort = 53,
                    host = "dns.google"
                )
            )

            val toggleAppConn = (URL("$base2/api/apps/toggle").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                setRequestProperty("Cookie", cookie)
                setRequestProperty("X-Requested-With", "NetLensDashboard")
                setRequestProperty("Content-Type", "application/json")
                outputStream.write("""{"packageName":"com.example.client","enabled":true}""".toByteArray())
            }
            assertEquals(200, toggleAppConn.responseCode)
            toggleAppConn.disconnect()

            val appsConn = (URL("$base2/api/apps").openConnection() as HttpURLConnection).apply {
                setRequestProperty("Cookie", cookie)
            }
            assertEquals(200, appsConn.responseCode)
            val appsJson = appsConn.inputStream.bufferedReader().readText()
            assertTrue(appsJson.contains("com.example.client"))
            assertTrue(appsJson.contains("\"enabled\":true"))
            assertTrue(appsJson.contains("\"noAppFlowCount\":1"))
            appsConn.disconnect()

            val pkgFlowsConn = (URL("$base2/api/flows?package=com.example.client").openConnection() as HttpURLConnection).apply {
                setRequestProperty("Cookie", cookie)
            }
            assertEquals(200, pkgFlowsConn.responseCode)
            val pkgFlowsJson = pkgFlowsConn.inputStream.bufferedReader().readText()
            assertTrue(pkgFlowsJson.contains("api.service.dev"))
            assertFalse(pkgFlowsJson.contains("dns.google"))
            pkgFlowsConn.disconnect()

            val noAppFlowsConn = (URL("$base2/api/flows?package=${EmbeddedWebServer.NO_APP_QUERY_KEY}").openConnection() as HttpURLConnection).apply {
                setRequestProperty("Cookie", cookie)
            }
            assertEquals(200, noAppFlowsConn.responseCode)
            val noAppFlowsJson = noAppFlowsConn.inputStream.bufferedReader().readText()
            assertTrue(noAppFlowsJson.contains("dns.google"))
            assertFalse(noAppFlowsJson.contains("api.service.dev"))
            noAppFlowsConn.disconnect()

            val harConn = (URL("$base2/api/export/har").openConnection() as HttpURLConnection).apply {
                setRequestProperty("Cookie", cookie)
            }
            assertEquals(200, harConn.responseCode)
            val harText = harConn.inputStream.bufferedReader().readText()
            assertTrue(harText.contains("api.service.dev"))
            assertFalse(harText.contains("secret_live_token"))
            harConn.disconnect()

            val logoutConn = (URL("$base2/api/auth/logout").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                setRequestProperty("Cookie", cookie)
                setRequestProperty("X-Requested-With", "NetLensDashboard")
            }
            assertEquals(200, logoutConn.responseCode)
            logoutConn.disconnect()

            val afterLogout = (URL("$base2/api/flows").openConnection() as HttpURLConnection).apply {
                setRequestProperty("Cookie", cookie)
            }
            assertEquals(401, afterLogout.responseCode)
            afterLogout.disconnect()

            server2.stop()
        } finally {
            server.stop()
            scope.cancel()
        }
    }
}
