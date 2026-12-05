package com.example.data

import android.content.Context
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.model.CaptureMode
import com.example.model.InspectorSettings
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import java.security.MessageDigest
import java.security.SecureRandom

private val Context.dataStore by preferencesDataStore(name = "netlens_settings")

class SettingsRepository(private val context: Context) {

    private object Keys {
        val CAPTURE_MODE = stringPreferencesKey("capture_mode")
        val SELECTED_PACKAGES = stringSetPreferencesKey("selected_packages")
        val CAPTURE_NO_APP = booleanPreferencesKey("capture_no_app")
        val DARK_THEME = booleanPreferencesKey("dark_theme")
        val TLS_MITM_ENABLED = booleanPreferencesKey("tls_mitm_enabled")
        val REDACT_CREDENTIALS = booleanPreferencesKey("redact_credentials")
        val WEB_PORT = intPreferencesKey("web_port")
        val WEB_PASSCODE_HASH = stringPreferencesKey("web_passcode_hash")
        val WEB_PASSCODE_SALT = stringPreferencesKey("web_passcode_salt")
        val WEB_PASSCODE_PREVIEW = stringPreferencesKey("web_passcode_preview")
    }

    val settingsFlow: Flow<InspectorSettings> = context.dataStore.data.map { prefs ->
        val mode = prefs[Keys.CAPTURE_MODE]?.let {
            runCatching { CaptureMode.valueOf(it) }.getOrNull()
        } ?: CaptureMode.INCLUDE_ONLY

        InspectorSettings(
            captureMode = mode,
            selectedPackages = prefs[Keys.SELECTED_PACKAGES] ?: emptySet(),
            captureNoAppTraffic = prefs[Keys.CAPTURE_NO_APP] ?: false,
            darkTheme = prefs[Keys.DARK_THEME] ?: false,
            tlsMitmEnabled = prefs[Keys.TLS_MITM_ENABLED] ?: true,
            redactCredentials = prefs[Keys.REDACT_CREDENTIALS] ?: true,
            webServerPort = (prefs[Keys.WEB_PORT] ?: 8888).coerceIn(1024, 65535),
            webPasscodePlainPreview = prefs[Keys.WEB_PASSCODE_PREVIEW] ?: "",
            webPasscodeHash = prefs[Keys.WEB_PASSCODE_HASH] ?: "",
            webPasscodeSalt = prefs[Keys.WEB_PASSCODE_SALT] ?: ""
        )
    }

    suspend fun ensurePasscodeInitialized(): InspectorSettings {
        val current = settingsFlow.first()
        if (current.webPasscodeHash.isNotBlank() && current.webPasscodeSalt.isNotBlank()) {
            return current
        }
        val generated = generateRandomPasscode(12)
        setWebPasscode(generated)
        return settingsFlow.first()
    }

    suspend fun setCaptureMode(mode: CaptureMode) {
        context.dataStore.edit { it[Keys.CAPTURE_MODE] = mode.name }
    }

    suspend fun toggleSelectedPackage(packageName: String) {
        context.dataStore.edit { prefs ->
            val current = prefs[Keys.SELECTED_PACKAGES]?.toMutableSet() ?: mutableSetOf()
            if (!current.add(packageName)) {
                current.remove(packageName)
            }
            prefs[Keys.SELECTED_PACKAGES] = current
        }
    }

    suspend fun setPackageEnabled(packageName: String, enabled: Boolean) {
        context.dataStore.edit { prefs ->
            val current = prefs[Keys.SELECTED_PACKAGES]?.toMutableSet() ?: mutableSetOf()
            if (enabled) current.add(packageName) else current.remove(packageName)
            prefs[Keys.SELECTED_PACKAGES] = current
        }
    }

    suspend fun setSelectedPackages(packages: Set<String>) {
        context.dataStore.edit { it[Keys.SELECTED_PACKAGES] = packages }
    }

    suspend fun setCaptureNoAppTraffic(enabled: Boolean) {
        context.dataStore.edit { it[Keys.CAPTURE_NO_APP] = enabled }
    }

    suspend fun setDarkTheme(dark: Boolean) {
        context.dataStore.edit { it[Keys.DARK_THEME] = dark }
    }

    suspend fun setTlsMitmEnabled(enabled: Boolean) {
        context.dataStore.edit { it[Keys.TLS_MITM_ENABLED] = enabled }
    }

    suspend fun setRedactCredentials(enabled: Boolean) {
        context.dataStore.edit { it[Keys.REDACT_CREDENTIALS] = enabled }
    }

    suspend fun setWebServerPort(port: Int) {
        context.dataStore.edit { it[Keys.WEB_PORT] = port.coerceIn(1024, 65535) }
    }

    suspend fun setWebPasscode(passcode: String) {
        val trimmed = passcode.trim()
        require(trimmed.length >= 6) { "Passcode must be at least 6 characters" }
        val salt = generateSalt()
        val hash = hashPasscode(trimmed, salt)
        context.dataStore.edit { prefs ->
            prefs[Keys.WEB_PASSCODE_SALT] = salt
            prefs[Keys.WEB_PASSCODE_HASH] = hash
            // Masked preview only for local UI hint; server verifies solely via salted hash
            prefs[Keys.WEB_PASSCODE_PREVIEW] = trimmed
        }
    }

    suspend fun regenerateWebPasscode(): String {
        val newCode = generateRandomPasscode(12)
        setWebPasscode(newCode)
        return newCode
    }

    fun verifyPasscode(candidate: String, settings: InspectorSettings): Boolean {
        if (settings.webPasscodeHash.isBlank() || settings.webPasscodeSalt.isBlank()) return false
        val candidateHash = hashPasscode(candidate, settings.webPasscodeSalt)
        return constantTimeEquals(candidateHash, settings.webPasscodeHash)
    }

    companion object {
        private const val PASSCODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789abcdefghjkmnpqrstuvwxyz"
        private val random = SecureRandom()

        fun generateRandomPasscode(length: Int = 12): String {
            return buildString(length) {
                repeat(length) {
                    append(PASSCODE_ALPHABET[random.nextInt(PASSCODE_ALPHABET.length)])
                }
            }
        }

        private fun generateSalt(): String {
            val bytes = ByteArray(16)
            random.nextBytes(bytes)
            return bytes.joinToString("") { "%02x".format(it) }
        }

        fun hashPasscode(passcode: String, salt: String): String {
            val digest = MessageDigest.getInstance("SHA-256")
            // Iterative stretching for passcode verification
            var bytes = "$salt:$passcode".toByteArray(Charsets.UTF_8)
            repeat(5000) {
                digest.reset()
                bytes = digest.digest(bytes)
            }
            return bytes.joinToString("") { "%02x".format(it) }
        }

        fun constantTimeEquals(a: String, b: String): Boolean {
            if (a.length != b.length) return false
            var diff = 0
            for (i in a.indices) {
                diff = diff or (a[i].code xor b[i].code)
            }
            return diff == 0
        }
    }
}
