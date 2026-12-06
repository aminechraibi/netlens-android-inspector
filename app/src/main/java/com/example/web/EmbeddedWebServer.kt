package com.example.web

import android.content.Context
import android.net.VpnService
import com.example.data.AppInventoryProvider
import com.example.data.FlowRepository
import com.example.data.SettingsRepository
import com.example.export.CaptureExporters
import com.example.model.AppInfo
import com.example.model.CapturedFlow
import com.example.model.Direction
import com.example.model.FlowFilter
import com.example.model.ProtocolType
import com.example.protocol.PacketCodec
import com.example.vpn.InspectorVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.URLDecoder
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap

class EmbeddedWebServer(
    private val context: Context,
    private val scope: CoroutineScope,
    private val flowRepository: FlowRepository,
    private val settingsRepository: SettingsRepository,
    private val appInventoryProvider: AppInventoryProvider = AppInventoryProvider(context)
) {

    private val json = Json { encodeDefaults = true }
    private val random = SecureRandom()
    private val sessions = ConcurrentHashMap<String, Long>()
    private val failedAttempts = ConcurrentHashMap<String, MutableList<Long>>()

    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null

    @Volatile
    var boundPort: Int = 8888
        private set

    fun start(port: Int): Result<String> {
        stop()
        return runCatching {
            val ss = ServerSocket(port, 32, InetAddress.getByName("0.0.0.0"))
            serverSocket = ss
            boundPort = ss.localPort
            acceptJob = scope.launch(Dispatchers.IO) {
                while (isActive && !ss.isClosed) {
                    val client = runCatching { ss.accept() }.getOrNull() ?: break
                    launch(Dispatchers.IO) {
                        handleClient(client)
                    }
                }
            }
            val lanIp = findLanIpv4Address() ?: "127.0.0.1"
            "http://$lanIp:$boundPort"
        }
    }

    fun stop() {
        acceptJob?.cancel()
        acceptJob = null
        runCatching { serverSocket?.close() }
        serverSocket = null
        sessions.clear()
    }

    private suspend fun handleClient(socket: Socket) {
        socket.soTimeout = 30_000
        val remoteIp = socket.inetAddress?.hostAddress ?: "unknown"
        try {
            val inp = BufferedInputStream(socket.getInputStream())
            val out = socket.getOutputStream()

            val request = readHttpRequest(inp) ?: return
            val pathOnly = request.path.substringBefore('?')
            val queryParams = parseQueryParams(request.path.substringAfter('?', ""))

            // Serve static dashboard HTML shell (requires login inside UI before API access)
            if (request.method == "GET" && (pathOnly == "/" || pathOnly == "/index.html")) {
                val html = context.assets.open("web/index.html").use { it.readBytes() }
                writeResponse(out, 200, "OK", "text/html; charset=utf-8", html)
                return
            }

            if (request.method == "GET" && pathOnly == "/api/health") {
                val payload = buildJsonObject {
                    put("status", "ok")
                    put("vpnRunning", flowRepository.vpnRunning.value)
                    put("authenticated", isAuthenticated(request))
                }.toString().toByteArray(Charsets.UTF_8)
                writeResponse(out, 200, "OK", "application/json; charset=utf-8", payload)
                return
            }

            if (request.method == "POST" && pathOnly == "/api/auth/login") {
                if (isRateLimited(remoteIp)) {
                    writeJsonError(out, 429, "Too Many Requests", "Too many failed attempts. Wait 60 seconds.")
                    return
                }
                val bodyStr = String(request.body, Charsets.UTF_8)
                val passcode = extractJsonStringField(bodyStr, "passcode")
                val settings = settingsRepository.ensurePasscodeInitialized()
                if (passcode != null && settingsRepository.verifyPasscode(passcode, settings)) {
                    failedAttempts.remove(remoteIp)
                    val token = generateSessionToken()
                    sessions[token] = System.currentTimeMillis() + SESSION_TTL_MS
                    val jsonBody = buildJsonObject {
                        put("authenticated", true)
                        put("token", token)
                    }.toString().toByteArray(Charsets.UTF_8)
                    val extraHeaders = mapOf(
                        "Set-Cookie" to "netlens_session=$token; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200"
                    )
                    writeResponse(out, 200, "OK", "application/json; charset=utf-8", jsonBody, extraHeaders)
                } else {
                    recordFailedAttempt(remoteIp)
                    writeJsonError(out, 401, "Unauthorized", "Invalid LAN dashboard passcode.")
                }
                return
            }

            // Enforce authentication on all remaining /api/* endpoints
            if (!isAuthenticated(request)) {
                writeJsonError(out, 401, "Unauthorized", "Authentication required.")
                return
            }

            // Origin / CSRF protection on mutating endpoints
            if (request.method == "POST" && !isSameOriginOrCustomHeader(request)) {
                writeJsonError(out, 403, "Forbidden", "Cross-origin mutation blocked.")
                return
            }

            when {
                request.method == "POST" && pathOnly == "/api/auth/logout" -> {
                    extractSessionToken(request)?.let { sessions.remove(it) }
                    val extraHeaders = mapOf(
                        "Set-Cookie" to "netlens_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                    )
                    writeResponse(out, 200, "OK", "application/json; charset=utf-8", """{"ok":true}""".toByteArray(), extraHeaders)
                }

                request.method == "GET" && pathOnly == "/api/stats" -> {
                    val settings = settingsRepository.settingsFlow.first()
                    val payload = buildJsonObject {
                        put("vpnRunning", flowRepository.vpnRunning.value)
                        put("vpnError", flowRepository.vpnError.value ?: "")
                        put("tlsMitmEnabled", settings.tlsMitmEnabled)
                        put("redactCredentials", settings.redactCredentials)
                        put("stats", json.parseToJsonElement(json.encodeToString(flowRepository.stats.value)))
                    }.toString().toByteArray(Charsets.UTF_8)
                    writeResponse(out, 200, "OK", "application/json; charset=utf-8", payload)
                }

                request.method == "GET" && pathOnly == "/api/apps" -> {
                    val settings = settingsRepository.settingsFlow.first()
                    val allFlows = flowRepository.flows.value
                    val flowCounts = HashMap<String, Int>()
                    val flowBytes = HashMap<String, Long>()
                    val flowAppNames = HashMap<String, String>()
                    for (flow in allFlows) {
                        flowCounts[flow.packageName] = (flowCounts[flow.packageName] ?: 0) + 1
                        flowBytes[flow.packageName] = (flowBytes[flow.packageName] ?: 0L) + flow.bytesSent + flow.bytesReceived
                        if (flow.packageName.isNotBlank() && flow.appName.isNotBlank()) {
                            flowAppNames.putIfAbsent(flow.packageName, flow.appName)
                        }
                    }

                    val merged = LinkedHashMap<String, AppInfo>()
                    for (appInfo in appInventoryProvider.getInstalledApps()) {
                        merged[appInfo.packageName] = appInfo
                    }
                    for (pkg in settings.selectedPackages + flowAppNames.keys) {
                        if (pkg.isNotBlank() && !merged.containsKey(pkg)) {
                            merged[pkg] = AppInfo(
                                packageName = pkg,
                                appName = flowAppNames[pkg] ?: pkg,
                                uid = -1
                            )
                        }
                    }

                    val sortedApps = merged.values.sortedWith(
                        compareByDescending<AppInfo> { it.packageName in settings.selectedPackages }
                            .thenByDescending { flowCounts[it.packageName] ?: 0 }
                            .thenBy { it.appName.lowercase() }
                    )

                    val appsJson = buildJsonArray {
                        for (appInfo in sortedApps) {
                            val pkg = appInfo.packageName
                            val iconDataUrl = AppInventoryProvider.loadAppIconDataUrl(context, pkg)
                            add(
                                buildJsonObject {
                                    put("packageName", pkg)
                                    put("appName", appInfo.appName)
                                    put("uid", appInfo.uid)
                                    put("enabled", pkg in settings.selectedPackages)
                                    put("flowCount", flowCounts[pkg] ?: 0)
                                    put("totalBytes", flowBytes[pkg] ?: 0L)
                                    if (iconDataUrl != null) {
                                        put("iconDataUrl", iconDataUrl)
                                    }
                                }
                            )
                        }
                    }

                    val payload = buildJsonObject {
                        put("captureNoAppTraffic", settings.captureNoAppTraffic)
                        put("noAppFlowCount", flowCounts[""] ?: 0)
                        put("noAppBytes", flowBytes[""] ?: 0L)
                        put("enabledCount", settings.selectedPackages.size)
                        put("apps", appsJson)
                    }.toString().toByteArray(Charsets.UTF_8)
                    writeResponse(out, 200, "OK", "application/json; charset=utf-8", payload)
                }

                request.method == "POST" && pathOnly == "/api/apps/toggle" -> {
                    val bodyStr = String(request.body, Charsets.UTF_8)
                    val obj = runCatching { json.parseToJsonElement(bodyStr) as? JsonObject }.getOrNull()
                    if (obj == null) {
                        writeJsonError(out, 400, "Bad Request", "Invalid JSON payload.")
                    } else {
                        val noApp = (obj["noApp"] as? JsonPrimitive)?.booleanOrNull == true
                        val pkg = (obj["packageName"] as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()
                        val enabled = (obj["enabled"] as? JsonPrimitive)?.booleanOrNull
                        if (enabled == null || (!noApp && pkg.isEmpty())) {
                            writeJsonError(out, 400, "Bad Request", "Specify enabled and either packageName or noApp.")
                        } else {
                            if (noApp) {
                                settingsRepository.setCaptureNoAppTraffic(enabled)
                            } else {
                                settingsRepository.setPackageEnabled(pkg, enabled)
                            }
                            val updated = settingsRepository.settingsFlow.first()
                            if (flowRepository.vpnRunning.value) {
                                if (!updated.captureNoAppTraffic && updated.selectedPackages.isEmpty()) {
                                    InspectorVpnService.stop(context)
                                } else {
                                    InspectorVpnService.reload(context)
                                }
                            }
                            val payload = buildJsonObject {
                                put("ok", true)
                                put("captureNoAppTraffic", updated.captureNoAppTraffic)
                                put("selectedPackages", buildJsonArray {
                                    updated.selectedPackages.sorted().forEach { add(JsonPrimitive(it)) }
                                })
                            }.toString().toByteArray(Charsets.UTF_8)
                            writeResponse(out, 200, "OK", "application/json; charset=utf-8", payload)
                        }
                    }
                }

                request.method == "GET" && pathOnly == "/api/flows" -> {
                    val settings = settingsRepository.settingsFlow.first()
                    val q = queryParams["q"].orEmpty().trim()
                    val protoFilter = queryParams["protocol"]?.takeIf { it.isNotBlank() }?.let { raw ->
                        runCatching { ProtocolType.valueOf(raw) }.getOrNull()
                    }
                    val rawPkg = queryParams["package"]
                    val packageFilter = when {
                        rawPkg.isNullOrEmpty() -> null
                        rawPkg == NO_APP_QUERY_KEY -> ""
                        else -> rawPkg
                    }
                    val filter = FlowFilter(
                        query = q,
                        protocols = protoFilter?.let { setOf(it) } ?: emptySet(),
                        statusBucket = queryParams["status"]?.takeIf { it.isNotBlank() },
                        packageName = packageFilter
                    )
                    val filtered = filterFlows(flowRepository.flows.value, filter).take(500)
                    val arr = buildJsonArray {
                        for (flow in filtered) {
                            add(json.parseToJsonElement(json.encodeToString(CaptureExporters.toSanitizedDto(flow, settings.redactCredentials))))
                        }
                    }
                    writeResponse(out, 200, "OK", "application/json; charset=utf-8", arr.toString().toByteArray(Charsets.UTF_8))
                }

                request.method == "GET" && pathOnly.startsWith("/api/flows/") -> {
                    val id = pathOnly.removePrefix("/api/flows/").toLongOrNull()
                    val flow = id?.let { flowRepository.getFlow(it) }
                    if (flow == null) {
                        writeJsonError(out, 404, "Not Found", "Flow not found.")
                    } else {
                        val settings = settingsRepository.settingsFlow.first()
                        val dto = CaptureExporters.toSanitizedDto(flow, settings.redactCredentials)
                        val clientBuf = ByteArrayOutputStream()
                        val serverBuf = ByteArrayOutputStream()
                        val combinedBuf = ByteArrayOutputStream()
                        for (c in flow.chunks) {
                            combinedBuf.write(c.bytes)
                            if (c.direction == Direction.CLIENT_TO_SERVER) clientBuf.write(c.bytes)
                            else serverBuf.write(c.bytes)
                        }
                        val payload = buildJsonObject {
                            put("flow", json.parseToJsonElement(json.encodeToString(dto)))
                            put("hexCombined", PacketCodec.formatHexDump(combinedBuf.toByteArray(), 4096))
                            put("hexClient", PacketCodec.formatHexDump(clientBuf.toByteArray(), 4096))
                            put("hexServer", PacketCodec.formatHexDump(serverBuf.toByteArray(), 4096))
                        }.toString().toByteArray(Charsets.UTF_8)
                        writeResponse(out, 200, "OK", "application/json; charset=utf-8", payload)
                    }
                }

                request.method == "GET" && pathOnly == "/api/stream" -> {
                    serveSseStream(socket, out)
                }

                request.method == "POST" && pathOnly == "/api/capture/start" -> {
                    val prepared = VpnService.prepare(context)
                    if (prepared != null) {
                        writeJsonError(
                            out,
                            409,
                            "Conflict",
                            "Android VPN permission must be granted on the device screen first."
                        )
                    } else {
                        InspectorVpnService.start(context)
                        writeResponse(out, 200, "OK", "application/json; charset=utf-8", """{"started":true}""".toByteArray())
                    }
                }

                request.method == "POST" && pathOnly == "/api/capture/stop" -> {
                    InspectorVpnService.stop(context)
                    writeResponse(out, 200, "OK", "application/json; charset=utf-8", """{"stopped":true}""".toByteArray())
                }

                request.method == "POST" && pathOnly == "/api/capture/clear" -> {
                    flowRepository.clear()
                    writeResponse(out, 200, "OK", "application/json; charset=utf-8", """{"cleared":true}""".toByteArray())
                }

                request.method == "GET" && pathOnly == "/api/export/pcap" -> {
                    val bytes = CaptureExporters.exportPcap(flowRepository.snapshotRawPackets())
                    val extra = mapOf("Content-Disposition" to "attachment; filename=\"netlens_capture.pcap\"")
                    writeResponse(out, 200, "OK", "application/vnd.tcpdump.pcap", bytes, extra)
                }

                request.method == "GET" && pathOnly == "/api/export/har" -> {
                    val settings = settingsRepository.settingsFlow.first()
                    val har = CaptureExporters.exportHar(flowRepository.flows.value, settings.redactCredentials)
                    val extra = mapOf("Content-Disposition" to "attachment; filename=\"netlens_capture.har\"")
                    writeResponse(out, 200, "OK", "application/json; charset=utf-8", har.toByteArray(Charsets.UTF_8), extra)
                }

                request.method == "GET" && pathOnly == "/api/export/json" -> {
                    val settings = settingsRepository.settingsFlow.first()
                    val data = CaptureExporters.exportJson(
                        flowRepository.flows.value,
                        flowRepository.stats.value,
                        settings.redactCredentials
                    )
                    val extra = mapOf("Content-Disposition" to "attachment; filename=\"netlens_capture.json\"")
                    writeResponse(out, 200, "OK", "application/json; charset=utf-8", data.toByteArray(Charsets.UTF_8), extra)
                }

                else -> {
                    writeJsonError(out, 404, "Not Found", "Unknown endpoint.")
                }
            }
        } catch (_: Throwable) {
            // Client disconnected or timed out
        } finally {
            runCatching { socket.close() }
        }
    }

    private suspend fun serveSseStream(socket: Socket, out: OutputStream) {
        socket.soTimeout = 0
        val headers = buildString {
            append("HTTP/1.1 200 OK\r\n")
            append("Content-Type: text/event-stream; charset=utf-8\r\n")
            append("Cache-Control: no-cache\r\n")
            append("Connection: keep-alive\r\n")
            append("X-Content-Type-Options: nosniff\r\n\r\n")
        }
        out.write(headers.toByteArray(Charsets.US_ASCII))
        out.flush()

        var lastSent = 0L
        flowRepository.flowUpdates.collect {
            val now = System.currentTimeMillis()
            if (now - lastSent < 250L) return@collect
            lastSent = now
            val msg = "event: update\ndata: {\"ts\":$now}\n\n"
            out.write(msg.toByteArray(Charsets.UTF_8))
            out.flush()
        }
    }

    private data class HttpRequest(
        val method: String,
        val path: String,
        val headers: Map<String, String>,
        val body: ByteArray
    )

    private fun readHttpRequest(inp: InputStream): HttpRequest? {
        val headerBuf = ByteArrayOutputStream()
        var prev3 = 0
        var prev2 = 0
        var prev1 = 0
        var count = 0
        while (count < 32768) {
            val b = inp.read()
            if (b < 0) return null
            headerBuf.write(b)
            count++
            if (prev3 == '\r'.code && prev2 == '\n'.code && prev1 == '\r'.code && b == '\n'.code) {
                break
            }
            prev3 = prev2
            prev2 = prev1
            prev1 = b
        }

        val headerStr = String(headerBuf.toByteArray(), Charsets.ISO_8859_1)
        val lines = headerStr.split("\r\n")
        val reqParts = lines.firstOrNull()?.split(" ") ?: return null
        if (reqParts.size < 2) return null
        val method = reqParts[0].uppercase()
        val path = reqParts[1]

        val headers = linkedMapOf<String, String>()
        for (i in 1 until lines.size) {
            val line = lines[i]
            val idx = line.indexOf(':')
            if (idx > 0) {
                headers[line.substring(0, idx).trim().lowercase()] = line.substring(idx + 1).trim()
            }
        }

        val contentLength = (headers["content-length"]?.toIntOrNull() ?: 0).coerceIn(0, 1024 * 1024)
        val body = ByteArray(contentLength)
        var readTotal = 0
        while (readTotal < contentLength) {
            val n = inp.read(body, readTotal, contentLength - readTotal)
            if (n <= 0) break
            readTotal += n
        }
        return HttpRequest(method, path, headers, if (readTotal == contentLength) body else body.copyOf(readTotal))
    }

    private fun writeResponse(
        out: OutputStream,
        code: Int,
        reason: String,
        contentType: String,
        body: ByteArray,
        extraHeaders: Map<String, String> = emptyMap()
    ) {
        val sb = StringBuilder()
        sb.append("HTTP/1.1 $code $reason\r\n")
        sb.append("Content-Type: $contentType\r\n")
        sb.append("Content-Length: ${body.size}\r\n")
        sb.append("Cache-Control: no-store\r\n")
        sb.append("X-Content-Type-Options: nosniff\r\n")
        sb.append("Connection: close\r\n")
        extraHeaders.forEach { (k, v) -> sb.append("$k: $v\r\n") }
        sb.append("\r\n")
        out.write(sb.toString().toByteArray(Charsets.US_ASCII))
        out.write(body)
        out.flush()
    }

    private fun writeJsonError(out: OutputStream, code: Int, reason: String, message: String) {
        val body = buildJsonObject {
            put("error", message)
        }.toString().toByteArray(Charsets.UTF_8)
        writeResponse(out, code, reason, "application/json; charset=utf-8", body)
    }

    private fun isAuthenticated(request: HttpRequest): Boolean {
        val token = extractSessionToken(request) ?: return false
        val expiry = sessions[token] ?: return false
        if (System.currentTimeMillis() > expiry) {
            sessions.remove(token)
            return false
        }
        return true
    }

    private fun extractSessionToken(request: HttpRequest): String? {
        val authHeader = request.headers["authorization"]
        if (authHeader != null && authHeader.startsWith("Bearer ", ignoreCase = true)) {
            return authHeader.substring(7).trim()
        }
        val cookieHeader = request.headers["cookie"] ?: return null
        for (part in cookieHeader.split(';')) {
            val kv = part.trim().split('=', limit = 2)
            if (kv.size == 2 && kv[0] == "netlens_session") {
                return kv[1].trim()
            }
        }
        return null
    }

    private fun isSameOriginOrCustomHeader(request: HttpRequest): Boolean {
        val origin = request.headers["origin"]
        val host = request.headers["host"]
        if (origin != null && host != null) {
            val originHost = origin.removePrefix("http://").removePrefix("https://").substringBefore('/')
            if (!originHost.equals(host, ignoreCase = true)) return false
        }
        return origin != null || request.headers["x-requested-with"] == "NetLensDashboard"
    }

    private fun isRateLimited(ip: String): Boolean {
        val now = System.currentTimeMillis()
        val list = failedAttempts[ip] ?: return false
        synchronized(list) {
            list.removeAll { now - it > 60_000L }
            return list.size >= 5
        }
    }

    private fun recordFailedAttempt(ip: String) {
        val now = System.currentTimeMillis()
        val list = failedAttempts.getOrPut(ip) { mutableListOf() }
        synchronized(list) {
            list.removeAll { now - it > 60_000L }
            list.add(now)
        }
    }

    private fun generateSessionToken(): String {
        val bytes = ByteArray(32)
        random.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    private fun extractJsonStringField(jsonStr: String, field: String): String? {
        return runCatching {
            val obj = json.parseToJsonElement(jsonStr) as? kotlinx.serialization.json.JsonObject ?: return null
            (obj[field] as? kotlinx.serialization.json.JsonPrimitive)?.content
        }.getOrNull()
    }

    private fun parseQueryParams(query: String): Map<String, String> {
        if (query.isBlank()) return emptyMap()
        val map = linkedMapOf<String, String>()
        query.split('&').forEach { pair ->
            val idx = pair.indexOf('=')
            if (idx > 0) {
                val k = URLDecoder.decode(pair.substring(0, idx), "UTF-8")
                val v = URLDecoder.decode(pair.substring(idx + 1), "UTF-8")
                map[k] = v
            }
        }
        return map
    }

    companion object {
        const val NO_APP_QUERY_KEY = "__NO_APP__"
        private const val SESSION_TTL_MS = 12L * 60L * 60L * 1000L

        fun filterFlows(flows: List<CapturedFlow>, filter: FlowFilter): List<CapturedFlow> {
            val q = filter.query.trim().lowercase()
            return flows.filter { flow ->
                if (filter.protocols.isNotEmpty() && flow.protocol !in filter.protocols) return@filter false
                if (filter.packageName != null && flow.packageName != filter.packageName) return@filter false
                if (filter.onlyDecrypted && flow.inspectionStatus.isOpaque) return@filter false

                when (filter.statusBucket) {
                    "2xx", "3xx", "4xx", "5xx" -> {
                        val code = flow.primaryStatusCode ?: return@filter false
                        if ("${code / 100}xx" != filter.statusBucket) return@filter false
                    }
                    "OPAQUE" -> if (!flow.inspectionStatus.isOpaque) return@filter false
                    "ERRORS" -> if (flow.flowStatus.name != "ERROR" && flow.flowStatus.name != "RESET" && (flow.primaryStatusCode ?: 0) < 400) return@filter false
                }

                if (q.isNotEmpty()) {
                    val haystack = buildString {
                        append(flow.displayHost).append(' ')
                        append(flow.appName).append(' ')
                        append(flow.packageName).append(' ')
                        append(flow.destIp).append(':').append(flow.destPort).append(' ')
                        append(flow.primarySummary).append(' ')
                        flow.httpExchanges.forEach { ex ->
                            append(ex.method).append(' ').append(ex.url).append(' ')
                            append(ex.requestBodyText.take(512)).append(' ')
                            append(ex.responseBodyText.take(512)).append(' ')
                        }
                        flow.mqttPackets.forEach { m ->
                            append(m.topic ?: "").append(' ').append(m.payloadPreview).append(' ')
                        }
                        flow.dnsInfo?.questions?.forEach { append(it.name).append(' ') }
                    }.lowercase()
                    if (!haystack.contains(q)) return@filter false
                }
                true
            }
        }

        fun findLanIpv4Address(): String? {
            return runCatching {
                val interfaces = NetworkInterface.getNetworkInterfaces().toList()
                var fallbackSiteLocal: String? = null
                for (nif in interfaces) {
                    if (!nif.isUp || nif.isLoopback || nif.name.startsWith("tun")) continue
                    for (addr in nif.inetAddresses) {
                        if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                            val ip = addr.hostAddress ?: continue
                            if (ip.startsWith("10.215.173.")) continue // ignore NetLens TUN subnet
                            if (nif.name.startsWith("wlan") || nif.name.startsWith("eth")) {
                                return@runCatching ip
                            }
                            if (addr.isSiteLocalAddress && fallbackSiteLocal == null) {
                                fallbackSiteLocal = ip
                            }
                        }
                    }
                }
                fallbackSiteLocal
            }.getOrNull()
        }
    }
}
