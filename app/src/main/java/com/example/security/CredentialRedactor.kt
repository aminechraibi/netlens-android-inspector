package com.example.security

/**
 * Redacts sensitive credentials across HTTP headers, URLs/query params, JSON payloads, and MQTT metadata.
 */
object CredentialRedactor {

    private const val REDACTED = "[REDACTED]"

    private val sensitiveHeaderNames = setOf(
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
        "api-key",
        "apikey",
        "x-amz-security-token"
    )

    private val sensitiveQueryParams = setOf(
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "key",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "session",
        "sessionid",
        "sig",
        "signature",
        "auth",
        "x-amz-signature",
        "x-amz-credential"
    )

    private val jsonSecretRegex = Regex(
        """("(?:password|passwd|pwd|secret|client_secret|token|access_token|refresh_token|id_token|api_key|apiKey|apikey|authorization|private_key|credit_card|card_number|cvv|ssn)"\s*:\s*")([^"\\]*(?:\\.[^"\\]*)*)(")""",
        RegexOption.IGNORE_CASE
    )

    private val bearerRegex = Regex("""\b(Bearer|Basic|Digest|Token)\s+[A-Za-z0-9\-._~+/=]+""", RegexOption.IGNORE_CASE)

    fun redactHeaders(headers: Map<String, String>, enabled: Boolean = true): Map<String, String> {
        if (!enabled) return headers
        return headers.mapValues { (k, v) ->
            if (k.lowercase() in sensitiveHeaderNames) {
                if (k.lowercase() == "authorization" || k.lowercase() == "proxy-authorization") {
                    val spaceIdx = v.indexOf(' ')
                    if (spaceIdx > 0) "${v.substring(0, spaceIdx)} $REDACTED" else REDACTED
                } else {
                    REDACTED
                }
            } else {
                bearerRegex.replace(v) { "${it.groupValues[1]} $REDACTED" }
            }
        }
    }

    fun redactUrl(url: String, enabled: Boolean = true): String {
        if (!enabled || url.isBlank()) return url
        val qIdx = url.indexOf('?')
        if (qIdx < 0) return redactUserInfoInUrl(url)
        val base = redactUserInfoInUrl(url.substring(0, qIdx))
        val query = url.substring(qIdx + 1)
        val fragmentIdx = query.indexOf('#')
        val queryPart = if (fragmentIdx >= 0) query.substring(0, fragmentIdx) else query
        val fragmentPart = if (fragmentIdx >= 0) query.substring(fragmentIdx) else ""

        val redactedParams = queryPart.split('&').joinToString("&") { pair ->
            val eqIdx = pair.indexOf('=')
            if (eqIdx <= 0) {
                pair
            } else {
                val key = pair.substring(0, eqIdx)
                if (key.lowercase() in sensitiveQueryParams) {
                    "$key=$REDACTED"
                } else {
                    pair
                }
            }
        }
        return "$base?$redactedParams$fragmentPart"
    }

    private fun redactUserInfoInUrl(url: String): String {
        val schemeEnd = url.indexOf("://")
        if (schemeEnd < 0) return url
        val authorityStart = schemeEnd + 3
        val slashIdx = url.indexOf('/', authorityStart)
        val authorityEnd = if (slashIdx >= 0) slashIdx else url.length
        val authority = url.substring(authorityStart, authorityEnd)
        val atIdx = authority.indexOf('@')
        if (atIdx < 0) return url
        return url.substring(0, authorityStart) + "$REDACTED@" + authority.substring(atIdx + 1) + url.substring(authorityEnd)
    }

    fun redactBody(body: String, enabled: Boolean = true): String {
        if (!enabled || body.isBlank()) return body
        var out = jsonSecretRegex.replace(body) { match ->
            "${match.groupValues[1]}$REDACTED${match.groupValues[3]}"
        }
        out = bearerRegex.replace(out) { "${it.groupValues[1]} $REDACTED" }
        return out
    }
}
