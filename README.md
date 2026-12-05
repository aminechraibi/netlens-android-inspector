# NetLens — No-Root Android Network Inspector & Packet Sniffer (`VpnService`)

**NetLens** is a native Android network traffic analyzer, HTTPS/HTTP2/WSS TLS inspector, and packet sniffer built with **Kotlin**, **Jetpack Compose**, and Android's local **`VpnService`** — **no root access or external PC proxy required**.

Inspect live requests, responses, WebSocket frames, DNS queries, MQTT messages, formatted JSON payloads, hex dumps, and traffic analytics directly on your Android device or remotely from any PC browser via the built-in authenticated LAN web dashboard.

---

## ✨ Key Features

- **No-Root Local `VpnService` Packet Capture**: Routes device traffic locally over a virtual TUN interface with zero root privileges required.
- **Dedicated Per-App & System Capture Switches**:
  - Dedicated **Apps** tab with per-app enable/disable switches (all disabled by default for focused, noise-free captures).
  - Dedicated **Requests From No App (System)** switch to capture kernel, `netd` DNS, or unresolved-UID system traffic when needed.
- **Multi-Protocol Dissection**:
  - **HTTP/1.1 & HTTP/2**: Request/response headers, status codes, methods, and formatted JSON payloads.
  - **HTTPS & WSS (Local TLS Inspection)**: On-device Root CA + dynamic SNI leaf certificate engine (BouncyCastle) with **Install CA**, **Export `.crt`**, **Open Saved**, and **Rotate CA** controls.
  - **WebSocket (`WS` / `WSS`)**: Live frame-by-frame send/receive payload decoding.
  - **DNS, MQTT, TCP & UDP**: Parsed DNS questions/answers/TTL, MQTT topics/QoS/payloads, TCP flags, and raw hex viewer.
- **Honest Visibility Reporting & Privacy**:
  - Explicitly labels certificate-pinned or untrusted TLS flows as *Encrypted (Pinned / Untrusted CA)* and QUIC as *Encrypted* instead of simulating unreadable traffic.
  - Built-in **Credential Redaction** masks `Authorization` Bearer tokens, cookies, API keys, and passwords across UI, exports, and the web dashboard.
- **Analytics & Multi-Format Export**:
  - Real-time KPI cards, protocol distribution bar charts, TLS inspection visibility donut chart, and top apps/destinations.
  - Export captures to **PCAP** (Wireshark-compatible), **HAR 1.2** (Browser DevTools), and **JSON**, with an **Open Saved** shortcut.
- **Authenticated Embedded LAN Web Dashboard**:
  - Start/stop an embedded local HTTP + SSE dashboard server on a configurable port (`1024–65535`) protected by a rotating/custom passcode and `HttpOnly` session cookies.
  - View live traffic, charts, filters, capture controls, and remote exports right from your desktop browser on the same Wi-Fi/LAN.
- **Light & Dark Material 3 Themes**: Clean Light theme active by default with a one-tap Dark Theme switch in Settings.

---

## 🛠️ Tech Stack

- **Language & UI**: Kotlin, Jetpack Compose, Material Design 3, Navigation Compose (`@Serializable` type-safe routes)
- **Networking & Capture**: Android `VpnService`, custom IPv4/TCP/UDP/DNS/HTTP/WebSocket/MQTT codecs, local TLS MITM engine (BouncyCastle `bcpkix` / `bcprov`)
- **State & Persistence**: `ViewModel`, Kotlin Coroutines & `StateFlow`, Jetpack `DataStore` Preferences
- **Remote Web Server**: Lightweight embedded `ServerSocket` HTTP + Server-Sent Events (SSE) LAN server with rate-limited salted SHA-256 authentication

---

## 🚀 Building & Automated Releases (GitHub Actions)

### Local Build
1. Open the project in Android Studio (JDK 21, Android SDK 36).
2. Run unit tests:
   ```bash
   ./gradlew :app:testDebugUnitTest
   ```
3. Build a debug APK:
   ```bash
   ./gradlew :app:assembleDebug
   ```

### Signed Release CI/CD (`release.yml`)
This repository includes a single unified GitHub Actions workflow at `.github/workflows/release.yml` that runs unit tests, builds a signed release APK, verifies the APK signature with `apksigner`, generates a `.sha256` checksum, creates a version tag (`v<versionName>`), and publishes a GitHub Release.

Configure these repository secrets in **GitHub → Settings → Secrets and variables → Actions**:
- `ANDROID_KEYSTORE_BASE64`: Base64-encoded `.jks` release keystore
- `ANDROID_KEYSTORE_PASSWORD`: Keystore password
- `ANDROID_KEY_ALIAS`: Signing key alias
- `ANDROID_KEY_PASSWORD`: Signing key password

---

## 🔒 Security & Responsible Use

NetLens is intended for **authorized mobile debugging, API inspection, QA testing, and security research** on your own devices and applications. Always keep credential redaction enabled before sharing capture exports.

---

## ☕ Support

Found this useful? A coffee goes a long way ☕

<a href='https://ko-fi.com/P5P21ZQGK2' target='_blank'><img height='72' style='border:0px;height:72px;' src='https://storage.ko-fi.com/cdn/kofi6.png?v=6' border='0' alt='Buy Me a Coffee at ko-fi.com' /></a>
