package com.example.data

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import android.system.OsConstants
import android.util.Base64
import android.util.LruCache
import com.example.model.AppInfo
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap

class AppInventoryProvider(private val context: Context) {

    private val uidCache = ConcurrentHashMap<Int, AppInfo>()

    fun getInstalledApps(): List<AppInfo> {
        val pm = context.packageManager
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(intent, 0)
        }

        val unique = LinkedHashMap<String, AppInfo>()
        for (ri in resolved) {
            val appInfo = ri.activityInfo?.applicationInfo ?: continue
            val pkg = appInfo.packageName
            if (pkg == context.packageName || unique.containsKey(pkg)) continue
            val label = pm.getApplicationLabel(appInfo).toString().ifBlank { pkg }
            unique[pkg] = AppInfo(
                packageName = pkg,
                appName = label,
                uid = appInfo.uid
            )
        }
        return unique.values.sortedBy { it.appName.lowercase() }
    }

    fun resolveAppForConnection(
        protocol: Int,
        srcIp: String,
        srcPort: Int,
        dstIp: String,
        dstPort: Int
    ): AppInfo {
        var uid = Process.INVALID_UID
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching {
                val cm = context.getSystemService(ConnectivityManager::class.java)
                uid = cm.getConnectionOwnerUid(
                    protocol,
                    InetSocketAddress(srcIp, srcPort),
                    InetSocketAddress(dstIp, dstPort)
                )
            }
        }
        if (uid == Process.INVALID_UID || uid < 0) {
            uid = lookupUidFromProc(protocol, srcPort)
        }
        return resolveAppForUid(uid)
    }

    fun resolveAppForUid(uid: Int): AppInfo {
        if (uid < 0) {
            return AppInfo(packageName = "", appName = "System / Unknown", uid = -1)
        }
        uidCache[uid]?.let { return it }

        val pm = context.packageManager
        val packages = pm.getPackagesForUid(uid)
        val info = if (!packages.isNullOrEmpty()) {
            val pkg = packages[0]
            val label = runCatching {
                val ai = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0L))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getApplicationInfo(pkg, 0)
                }
                pm.getApplicationLabel(ai).toString()
            }.getOrNull()?.ifBlank { pkg } ?: pkg
            AppInfo(packageName = pkg, appName = label, uid = uid)
        } else {
            val name = when (uid) {
                0 -> "Root / Kernel"
                1000 -> "Android System"
                1051 -> "DNS Resolver (netd)"
                else -> "UID $uid"
            }
            AppInfo(packageName = "", appName = name, uid = uid)
        }
        uidCache[uid] = info
        return info
    }

    private fun lookupUidFromProc(protocol: Int, localPort: Int): Int {
        val procPaths = when (protocol) {
            OsConstants.IPPROTO_TCP -> listOf("/proc/net/tcp6", "/proc/net/tcp")
            OsConstants.IPPROTO_UDP -> listOf("/proc/net/udp6", "/proc/net/udp")
            else -> emptyList()
        }
        val portHex = "%04X".format(localPort and 0xFFFF)
        for (path in procPaths) {
            runCatching {
                val file = File(path)
                if (!file.canRead()) continue
                file.bufferedReader().useLines { lines ->
                    lines.drop(1).forEach { line ->
                        val parts = line.trim().split(Regex("\\s+"))
                        if (parts.size >= 8) {
                            val localAddr = parts[1]
                            if (localAddr.endsWith(":$portHex", ignoreCase = true)) {
                                return parts[7].toIntOrNull() ?: Process.INVALID_UID
                            }
                        }
                    }
                }
            }
        }
        return Process.INVALID_UID
    }

    companion object {
        private val bitmapCache = LruCache<String, Bitmap>(96)
        private val missingIcons = ConcurrentHashMap.newKeySet<String>()
        private val dataUrlCache = ConcurrentHashMap<String, String>()

        fun loadAppIconBitmap(context: Context, packageName: String, sizePx: Int = 96): Bitmap? {
            if (packageName.isBlank()) return null
            val key = "$packageName:$sizePx"
            bitmapCache.get(key)?.let { return it }
            if (key in missingIcons) return null

            val bmp = runCatching {
                val drawable = context.packageManager.getApplicationIcon(packageName)
                drawableToBitmap(drawable, sizePx)
            }.getOrNull()

            if (bmp != null) {
                bitmapCache.put(key, bmp)
            } else {
                missingIcons.add(key)
            }
            return bmp
        }

        fun loadAppIconDataUrl(context: Context, packageName: String): String? {
            if (packageName.isBlank()) return null
            dataUrlCache[packageName]?.let { return it }
            val bmp = loadAppIconBitmap(context, packageName, sizePx = 48) ?: return null
            val url = runCatching {
                val out = ByteArrayOutputStream()
                bmp.compress(Bitmap.CompressFormat.PNG, 90, out)
                val b64 = Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
                "data:image/png;base64,$b64"
            }.getOrNull() ?: return null
            if (dataUrlCache.size < 160) {
                dataUrlCache[packageName] = url
            }
            return url
        }

        private fun drawableToBitmap(drawable: Drawable, sizePx: Int): Bitmap {
            if (drawable is BitmapDrawable && drawable.bitmap != null &&
                drawable.bitmap.width == sizePx && drawable.bitmap.height == sizePx
            ) {
                return drawable.bitmap
            }
            val bitmap = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bitmap)
            drawable.setBounds(0, 0, canvas.width, canvas.height)
            drawable.draw(canvas)
            return bitmap
        }
    }
}
