package com.example.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Security
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext

/**
 * Local X.509 Certificate Authority and dynamic leaf certificate issuer for local TLS inspection.
 * Also checks whether companion PCAPdroid-mitm addon is installed for ecosystem awareness.
 */
class CertificateAuthorityManager(private val context: Context) {

    private val lock = Any()
    private val leafCache = ConcurrentHashMap<String, SSLContext>()
    private val secureRandom = SecureRandom()

    private var caCert: X509Certificate? = null
    private var caPrivateKey: PrivateKey? = null

    init {
        ensureBcProvider()
        loadOrCreateCa()
    }

    private fun ensureBcProvider() {
        // Android ships a stripped BC provider; register full BouncyCastle if absent or replace cleanly
        val existing = Security.getProvider("BC")
        if (existing == null || existing.javaClass.name != BouncyCastleProvider::class.java.name) {
            Security.removeProvider("BC")
            Security.addProvider(bcProvider)
        }
    }

    private val certsDir: File
        get() = File(context.filesDir, "certs").apply { mkdirs() }

    private val keyStoreFile: File
        get() = File(certsDir, "netlens_ca.p12")

    private val certExportFile: File
        get() = File(certsDir, "NetLens_Local_CA.crt")

    fun isCaReady(): Boolean = caCert != null && caPrivateKey != null

    fun getCaFingerprintSha256(): String {
        val cert = caCert ?: return "Not generated"
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        return digest.joinToString(":") { "%02X".format(it) }
    }

    fun getCaSubject(): String = caCert?.subjectX500Principal?.name ?: "Not initialized"

    fun getCaCertDerBytes(): ByteArray? = caCert?.encoded

    fun getCaCertPem(): String {
        val der = caCert?.encoded ?: return ""
        val b64 = org.bouncycastle.util.encoders.Base64.toBase64String(der)
        val chunked = b64.chunked(64).joinToString("\n")
        return "-----BEGIN CERTIFICATE-----\n$chunked\n-----END CERTIFICATE-----\n"
    }

    fun writeExportedCrtFile(): File {
        val pem = getCaCertPem()
        certExportFile.writeText(pem, Charsets.UTF_8)
        return certExportFile
    }

    fun isPcapdroidMitmInstalled(): Boolean {
        val pm = context.packageManager
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo("com.emanuele_f.pcapdroid_mitm", PackageManager.PackageInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo("com.emanuele_f.pcapdroid_mitm", 0)
            }
            true
        }.getOrDefault(false)
    }

    fun regenerateCa() {
        synchronized(lock) {
            leafCache.clear()
            keyStoreFile.delete()
            certExportFile.delete()
            caCert = null
            caPrivateKey = null
            generateAndSaveCa()
        }
    }

    private fun loadOrCreateCa() {
        synchronized(lock) {
            if (keyStoreFile.exists()) {
                val loaded = runCatching {
                    val ks = KeyStore.getInstance("PKCS12")
                    FileInputStream(keyStoreFile).use { fis ->
                        ks.load(fis, CA_STORE_PASSWORD)
                    }
                    val key = ks.getKey(CA_ALIAS, CA_STORE_PASSWORD) as PrivateKey
                    val cert = ks.getCertificate(CA_ALIAS) as X509Certificate
                    caPrivateKey = key
                    caCert = cert
                }.isSuccess
                if (loaded && caCert != null && caPrivateKey != null) return
            }
            generateAndSaveCa()
        }
    }

    private fun generateAndSaveCa() {
        ensureBcProvider()
        val kpGen = KeyPairGenerator.getInstance("RSA")
        kpGen.initialize(2048, secureRandom)
        val keyPair: KeyPair = kpGen.generateKeyPair()

        val now = System.currentTimeMillis()
        val notBefore = Date(now - 24L * 60L * 60L * 1000L)
        val notAfter = Date(now + 10L * 365L * 24L * 60L * 60L * 1000L)
        val serial = BigInteger(128, secureRandom).abs()

        val issuer = X500Name("CN=NetLens Local Inspection CA, O=NetLens, C=US")
        val builder = JcaX509v3CertificateBuilder(
            issuer,
            serial,
            notBefore,
            notAfter,
            issuer,
            keyPair.public
        )
        val extUtils = JcaX509ExtensionUtils()
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        builder.addExtension(
            Extension.keyUsage,
            true,
            KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign or KeyUsage.digitalSignature)
        )
        builder.addExtension(
            Extension.subjectKeyIdentifier,
            false,
            extUtils.createSubjectKeyIdentifier(keyPair.public)
        )

        val signer = JcaContentSignerBuilder("SHA256WithRSAEncryption")
            .setProvider(bcProvider)
            .build(keyPair.private)
        val holder = builder.build(signer)
        val cert = JcaX509CertificateConverter()
            .setProvider(bcProvider)
            .getCertificate(holder)

        val ks = KeyStore.getInstance("PKCS12")
        ks.load(null, null)
        ks.setKeyEntry(CA_ALIAS, keyPair.private, CA_STORE_PASSWORD, arrayOf(cert))
        FileOutputStream(keyStoreFile).use { fos ->
            ks.store(fos, CA_STORE_PASSWORD)
        }

        caPrivateKey = keyPair.private
        caCert = cert
    }

    fun getSslContextForHost(hostname: String): SSLContext {
        val cleanHost = hostname.trim().ifBlank { "localhost" }
        leafCache[cleanHost]?.let { return it }

        val ctx = synchronized(lock) {
            leafCache[cleanHost]?.let { return it }
            val rootCert = caCert ?: error("Root CA not initialized")
            val rootKey = caPrivateKey ?: error("Root CA private key not initialized")

            val kpGen = KeyPairGenerator.getInstance("RSA")
            kpGen.initialize(2048, secureRandom)
            val leafKp = kpGen.generateKeyPair()

            val now = System.currentTimeMillis()
            val notBefore = Date(now - 24L * 60L * 60L * 1000L)
            val notAfter = Date(now + 365L * 24L * 60L * 60L * 1000L)
            val serial = BigInteger(128, secureRandom).abs()

            val issuer = X500Name.getInstance(rootCert.subjectX500Principal.encoded)
            val subject = X500Name("CN=$cleanHost")
            val builder = JcaX509v3CertificateBuilder(
                issuer,
                serial,
                notBefore,
                notAfter,
                subject,
                leafKp.public
            )

            val isIp = cleanHost.matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$""")) || cleanHost.contains(':')
            val generalName = if (isIp) {
                GeneralName(GeneralName.iPAddress, cleanHost)
            } else {
                GeneralName(GeneralName.dNSName, cleanHost)
            }

            builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            builder.addExtension(
                Extension.keyUsage,
                true,
                KeyUsage(KeyUsage.digitalSignature or KeyUsage.keyEncipherment)
            )
            builder.addExtension(
                Extension.extendedKeyUsage,
                false,
                ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth)
            )
            builder.addExtension(
                Extension.subjectAlternativeName,
                false,
                GeneralNames(generalName)
            )

            val signer = JcaContentSignerBuilder("SHA256WithRSAEncryption")
                .setProvider(bcProvider)
                .build(rootKey)
            val holder = builder.build(signer)
            val leafCert = JcaX509CertificateConverter()
                .setProvider(bcProvider)
                .getCertificate(holder)

            val ks = KeyStore.getInstance("PKCS12")
            ks.load(null, null)
            ks.setKeyEntry(
                "leaf",
                leafKp.private,
                LEAF_PASSWORD,
                arrayOf(leafCert, rootCert)
            )

            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            kmf.init(ks, LEAF_PASSWORD)

            val sslContext = SSLContext.getInstance("TLS")
            sslContext.init(kmf.keyManagers, null, secureRandom)
            if (leafCache.size > 256) leafCache.clear()
            leafCache[cleanHost] = sslContext
            sslContext
        }
        return ctx
    }

    companion object {
        private const val CA_ALIAS = "netlens_ca"
        private val CA_STORE_PASSWORD = "netlens-local-ca".toCharArray()
        private val LEAF_PASSWORD = "leaf".toCharArray()
        private val bcProvider = BouncyCastleProvider()
    }
}
