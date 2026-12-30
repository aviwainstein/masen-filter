package com.avi.kosher

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.Build
import android.provider.Settings
import java.io.File
import java.io.FileInputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import javax.net.ssl.HttpsURLConnection
import kotlin.concurrent.thread

/**
 * In-app update mechanism.
 *
 * The app fetches a small JSON manifest from an HTTPS URL and, if it
 * advertises a newer versionCode, offers to download and install it.
 * Safety rules enforced here:
 *  - HTTPS only, for the manifest and for the APK (including redirects).
 *  - The downloaded APK's SHA-256 must match the manifest, or it is deleted
 *    and never installed.
 *  - Android itself refuses an update signed with a different key, so a
 *    new version must be signed with the same keystore as this one.
 *  - Installation always goes through the system installer UI and needs
 *    the user's explicit approval; silent install is not possible (and
 *    not attempted) for an app like this.
 * No tokens or passwords are involved anywhere.
 */
object UpdateConfig {
    /**
     * Default manifest location. The mechanism starts working once
     * update.json is published at this address (see UPDATE.md); the admin
     * can point the app at a different HTTPS URL from the admin UI.
     */
    const val UPDATE_MANIFEST_URL =
        "https://raw.githubusercontent.com/aviwainstein/kosher-filter/main/update.json"

    const val CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000L
}

data class UpdateManifest(
    val versionCode: Int,
    val versionName: String,
    val apkUrl: String,
    val sha256: String,
    val notes: String,
    val minSupportedVersionCode: Int,
    val security: Boolean
)

/** Only absolute https:// URLs with a host are accepted, anywhere. */
fun isHttpsUrl(url: String): Boolean {
    return try {
        val u = URL(url.trim())
        u.protocol.equals("https", ignoreCase = true) && !u.host.isNullOrBlank()
    } catch (e: Exception) {
        false
    }
}

private fun jsonStringField(json: String, field: String): String? {
    val regex = Regex(
        "\"" + Regex.escape(field) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\""
    )
    val raw = regex.find(json)?.groupValues?.get(1) ?: return null
    return raw
        .replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\t", "\t")
        .replace("\\\"", "\"")
        .replace("\\\\", "\\")
        .replace("\\/", "/")
}

private fun jsonIntField(json: String, field: String): Int? {
    val regex = Regex("\"" + Regex.escape(field) + "\"\\s*:\\s*(-?\\d+)")
    return regex.find(json)?.groupValues?.get(1)?.toIntOrNull()
}

private fun jsonBoolField(json: String, field: String): Boolean {
    val regex = Regex("\"" + Regex.escape(field) + "\"\\s*:\\s*(true|false)")
    return regex.find(json)?.groupValues?.get(1) == "true"
}

/**
 * Parse and validate an update manifest. Returns null on anything malformed
 * or unsafe (non-HTTPS APK URL, missing/short SHA-256, non-positive
 * versionCode), so a broken or hostile manifest can never trigger a download.
 */
fun parseUpdateManifest(json: String): UpdateManifest? {
    val versionCode = jsonIntField(json, "versionCode") ?: return null
    val versionName = jsonStringField(json, "versionName")?.trim().orEmpty()
    val apkUrl = jsonStringField(json, "apkUrl")?.trim().orEmpty()
    val sha256 = jsonStringField(json, "sha256")?.trim()?.lowercase().orEmpty()
    val notes = jsonStringField(json, "notes")?.trim().orEmpty()
    val minSupported = jsonIntField(json, "minSupportedVersionCode") ?: 0
    val security = jsonBoolField(json, "security")
    if (versionCode <= 0) return null
    if (versionName.isEmpty()) return null
    if (!isHttpsUrl(apkUrl)) return null
    if (!Regex("^[0-9a-f]{64}$").matches(sha256)) return null
    return UpdateManifest(versionCode, versionName, apkUrl, sha256, notes, minSupported, security)
}

/** True when [manifest] is newer than the installed [currentVersionCode]. */
fun isUpdateAvailable(manifest: UpdateManifest, currentVersionCode: Int): Boolean =
    manifest.versionCode > currentVersionCode

/** True when the installed version is below the manifest's supported floor. */
fun isBelowMinSupported(manifest: UpdateManifest, currentVersionCode: Int): Boolean =
    manifest.minSupportedVersionCode > 0 && currentVersionCode < manifest.minSupportedVersionCode

/** Lowercase hex SHA-256 of [bytes]. */
fun sha256Hex(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it) }

/** Whether an automatic check is due (at most once per [UpdateConfig.CHECK_INTERVAL_MS]). */
fun isUpdateCheckDue(nowMs: Long, lastCheckMs: Long): Boolean =
    lastCheckMs <= 0L || nowMs - lastCheckMs >= UpdateConfig.CHECK_INTERVAL_MS

object Updater {

    sealed class CheckResult {
        data class Available(val manifest: UpdateManifest) : CheckResult()
        object UpToDate : CheckResult()
        data class Failed(val message: String) : CheckResult()
    }

    fun currentVersionCode(ctx: Context): Int = try {
        val info = ctx.packageManager.getPackageInfo(ctx.packageName, 0)
        if (Build.VERSION.SDK_INT >= 28) info.longVersionCode.toInt()
        else @Suppress("DEPRECATION") info.versionCode
    } catch (e: Exception) {
        0
    }

    fun currentVersionName(ctx: Context): String = try {
        ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName ?: "?"
    } catch (e: Exception) {
        "?"
    }

    /** Whether Android currently lets this app ask to install packages. */
    fun canInstallPackages(ctx: Context): Boolean =
        ctx.packageManager.canRequestPackageInstalls()

    /** System screen where the user grants "install unknown apps" to Kosher. */
    fun unknownSourcesIntent(ctx: Context): Intent =
        Intent(
            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
            Uri.parse("package:${ctx.packageName}")
        )

    /**
     * Open an HTTPS connection, following redirects manually so every hop is
     * re-validated as HTTPS (GitHub release downloads redirect to storage).
     */
    private fun openHttps(url: String): HttpsURLConnection {
        var current = url
        repeat(6) {
            if (!isHttpsUrl(current)) throw IllegalArgumentException("כתובת לא בטוחה (נדרש HTTPS)")
            val conn = URL(current).openConnection() as HttpsURLConnection
            conn.instanceFollowRedirects = false
            conn.connectTimeout = 15_000
            conn.readTimeout = 30_000
            conn.setRequestProperty("User-Agent", "KosherFilter-Android")
            val code = conn.responseCode
            if (code in 301..308) {
                val location = conn.getHeaderField("Location")
                    ?: throw IllegalStateException("הפניה בלי כתובת יעד")
                conn.disconnect()
                current = URL(URL(current), location).toString()
            } else {
                return conn
            }
        }
        throw IllegalStateException("יותר מדי הפניות")
    }

    /** Fetch and parse the manifest. Blocking; call from a background thread. */
    fun checkForUpdate(ctx: Context): CheckResult {
        val url = Prefs.updateManifestUrl(ctx)
        if (!isHttpsUrl(url)) {
            return CheckResult.Failed("כתובת העדכונים אינה HTTPS תקינה")
        }
        return try {
            val conn = openHttps(url)
            if (conn.responseCode != HttpURLConnection.HTTP_OK) {
                val code = conn.responseCode
                conn.disconnect()
                return CheckResult.Failed(
                    "שרת העדכונים החזיר שגיאה $code. ייתכן שקובץ העדכונים עוד לא פורסם בכתובת הזו"
                )
            }
            val json = conn.inputStream.bufferedReader().use { it.readText() }
            conn.disconnect()
            Prefs.setLastUpdateCheckAt(ctx, System.currentTimeMillis())
            val manifest = parseUpdateManifest(json)
                ?: return CheckResult.Failed("קובץ העדכונים אינו תקין או אינו בטוח")
            if (isUpdateAvailable(manifest, currentVersionCode(ctx))) {
                CheckResult.Available(manifest)
            } else {
                CheckResult.UpToDate
            }
        } catch (e: Exception) {
            CheckResult.Failed("בדיקת העדכון נכשלה: ${e.message ?: "שגיאת רשת"}")
        }
    }

    /**
     * Download the APK into app-private cache and verify its SHA-256 against
     * the manifest. On any mismatch the file is deleted and an exception is
     * thrown, so an unverified APK is never handed to the installer.
     * Blocking; call from a background thread.
     */
    fun downloadAndVerify(ctx: Context, manifest: UpdateManifest): File {
        if (!isHttpsUrl(manifest.apkUrl)) throw IllegalArgumentException("כתובת ה־APK אינה HTTPS")
        val dir = File(ctx.cacheDir, "updates").apply { mkdirs() }
        val file = File(dir, "kosher-update-${manifest.versionCode}.apk")
        val conn = openHttps(manifest.apkUrl)
        if (conn.responseCode != HttpURLConnection.HTTP_OK) {
            val code = conn.responseCode
            conn.disconnect()
            throw IllegalStateException("הורדת העדכון נכשלה (שגיאת שרת $code)")
        }
        conn.inputStream.use { input ->
            file.outputStream().use { output -> input.copyTo(output) }
        }
        conn.disconnect()

        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
            }
        }
        val actual = digest.digest().joinToString("") { "%02x".format(it) }
        if (!actual.equals(manifest.sha256, ignoreCase = true)) {
            file.delete()
            throw IllegalStateException(
                "טביעת האצבע (SHA-256) של הקובץ שהורד אינה תואמת למניפסט. ההתקנה בוטלה מטעמי אבטחה"
            )
        }
        return file
    }

    /**
     * Hand a verified APK to Android's PackageInstaller. The system shows
     * its own confirmation UI; nothing installs without the user's approval,
     * and Android rejects the update if the signing key differs.
     */
    fun installApk(ctx: Context, file: File) {
        val installer = ctx.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(
            PackageInstaller.SessionParams.MODE_FULL_INSTALL
        ).apply {
            setAppPackageName(ctx.packageName)
        }
        val sessionId = installer.createSession(params)
        installer.openSession(sessionId).use { session ->
            FileInputStream(file).use { input ->
                session.openWrite("kosher-update.apk", 0, file.length()).use { output ->
                    input.copyTo(output)
                    session.fsync(output)
                }
            }
            val statusIntent = Intent(ctx, UpdateInstallReceiver::class.java)
                .setAction(ACTION_INSTALL_STATUS)
            val pending = PendingIntent.getBroadcast(
                ctx, sessionId, statusIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            )
            session.commit(pending.intentSender)
        }
    }

    const val ACTION_INSTALL_STATUS = "com.avi.kosher.UPDATE_INSTALL_STATUS"

    private const val CHANNEL = "kosher_updates"
    private const val NOTIF_ID = 3

    /** Notify once per new version (security updates always notify). */
    fun notifyUpdateAvailable(ctx: Context, manifest: UpdateManifest) {
        if (!manifest.security &&
            Prefs.lastNotifiedUpdateVersion(ctx) == manifest.versionCode
        ) return
        Prefs.setLastNotifiedUpdateVersion(ctx, manifest.versionCode)

        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, "עדכוני אפליקציה", NotificationManager.IMPORTANCE_HIGH)
                .apply { description = "התראה כשיש גרסה חדשה של Kosher" }
        )
        val openApp = PendingIntent.getActivity(
            ctx, 3,
            Intent(ctx, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                putExtra("open_updates", true)
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val title = if (manifest.security) {
            "עדכון אבטחה זמין ל־Kosher 🔒"
        } else {
            "גרסה חדשה של Kosher זמינה"
        }
        val text = "גרסה ${manifest.versionName} מוכנה להתקנה." +
            if (manifest.notes.isNotBlank()) " ${manifest.notes}" else ""
        val notification = Notification.Builder(ctx, CHANNEL)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(
                "$text\nפתח את Kosher כדי להוריד ולהתקין. ההתקנה תמיד באישורך."
            ))
            .setSmallIcon(R.drawable.ic_stat_filter)
            .setContentIntent(openApp)
            .setAutoCancel(true)
            .build()
        try { nm.notify(NOTIF_ID, notification) } catch (e: Exception) { /* no permission */ }
    }

    /** Schedule the light daily background check (inexact, no wakeup storm). */
    fun scheduleDailyCheck(ctx: Context) {
        try {
            val am = ctx.getSystemService(Context.ALARM_SERVICE) as android.app.AlarmManager
            val pending = PendingIntent.getBroadcast(
                ctx, 9, Intent(ctx, UpdateCheckReceiver::class.java),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
            am.setInexactRepeating(
                android.app.AlarmManager.ELAPSED_REALTIME,
                android.os.SystemClock.elapsedRealtime() + UpdateConfig.CHECK_INTERVAL_MS,
                UpdateConfig.CHECK_INTERVAL_MS,
                pending
            )
        } catch (e: Exception) { /* best effort */ }
    }
}

/** Daily background update check; notifies only when a newer version exists. */
class UpdateCheckReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (!isUpdateCheckDue(System.currentTimeMillis(), Prefs.lastUpdateCheckAt(context))) return
        val pending = goAsync()
        thread(name = "update-check", isDaemon = true) {
            try {
                val result = Updater.checkForUpdate(context)
                if (result is Updater.CheckResult.Available) {
                    Updater.notifyUpdateAvailable(context, result.manifest)
                }
            } catch (e: Exception) {
                // Silent: a failed background check must never bother the user.
            } finally {
                pending.finish()
            }
        }
    }
}

/** Receives PackageInstaller session results and surfaces the system UI. */
class UpdateInstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                @Suppress("DEPRECATION")
                val confirm = intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                if (confirm != null) {
                    confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    try { context.startActivity(confirm) } catch (e: Exception) { }
                }
            }
            PackageInstaller.STATUS_SUCCESS -> {
                android.widget.Toast.makeText(
                    context, "Kosher עודכנה בהצלחה ✅", android.widget.Toast.LENGTH_LONG
                ).show()
            }
            else -> {
                val msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
                android.widget.Toast.makeText(
                    context,
                    "התקנת העדכון נכשלה" + if (!msg.isNullOrBlank()) ": $msg" else "",
                    android.widget.Toast.LENGTH_LONG
                ).show()
            }
        }
    }
}
