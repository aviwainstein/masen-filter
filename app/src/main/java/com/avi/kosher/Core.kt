package com.avi.kosher

import android.content.Context
import android.content.SharedPreferences
import android.util.Base64
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

object Categories {
    val all = linkedMapOf(
        "porn" to "פורנוגרפיה ותוכן למבוגרים",
        "gambling" to "הימורים",
        "social" to "רשתות חברתיות ומסרים",
        "streaming" to "סטרימינג, וידאו וטורנטים",
        "games" to "משחקים",
        "news" to "חדשות",
        "shopping" to "קניות",
        "drugs" to "סמים"
    )
}

object Prefs {
    private fun sp(ctx: Context): SharedPreferences =
        ctx.getSharedPreferences("kosher", Context.MODE_PRIVATE)

    fun isFilterOn(ctx: Context) = sp(ctx).getBoolean("filter_on", false)
    fun setFilterOn(ctx: Context, on: Boolean) = sp(ctx).edit().putBoolean("filter_on", on).apply()

    fun lastError(ctx: Context): String = sp(ctx).getString("last_error", "") ?: ""
    fun setLastError(ctx: Context, msg: String) = sp(ctx).edit().putString("last_error", msg).apply()
    fun clearLastError(ctx: Context) = sp(ctx).edit().remove("last_error").apply()

    fun enabledCategories(ctx: Context): Set<String> =
        sp(ctx).getStringSet("categories", setOf("porn")) ?: setOf("porn")

    fun setCategory(ctx: Context, cat: String, on: Boolean) {
        val s = enabledCategories(ctx).toMutableSet()
        if (on) s.add(cat) else s.remove(cat)
        sp(ctx).edit().putStringSet("categories", s).apply()
    }

    fun blacklist(ctx: Context): Set<String> =
        sp(ctx).getStringSet("blacklist", emptySet()) ?: emptySet()

    fun whitelist(ctx: Context): Set<String> =
        sp(ctx).getStringSet("whitelist", emptySet()) ?: emptySet()

    fun addToList(ctx: Context, key: String, domain: String) {
        val cur = (if (key == "blacklist") blacklist(ctx) else whitelist(ctx)).toMutableSet()
        cur.add(domain)
        sp(ctx).edit().putStringSet(key, cur).apply()
    }

    fun removeFromList(ctx: Context, key: String, domain: String) {
        val cur = (if (key == "blacklist") blacklist(ctx) else whitelist(ctx)).toMutableSet()
        cur.remove(domain)
        sp(ctx).edit().putStringSet(key, cur).apply()
    }

    fun blockedApps(ctx: Context): Set<String> =
        sp(ctx).getStringSet("blocked_apps", emptySet()) ?: emptySet()

    fun setAppBlocked(ctx: Context, pkg: String, blocked: Boolean) {
        val s = blockedApps(ctx).toMutableSet()
        if (blocked) s.add(pkg) else s.remove(pkg)
        sp(ctx).edit().putStringSet("blocked_apps", s).apply()
    }

    fun safeSearch(ctx: Context) = sp(ctx).getBoolean("safesearch", true)
    fun setSafeSearch(ctx: Context, on: Boolean) = sp(ctx).edit().putBoolean("safesearch", on).apply()

    fun adminExists(ctx: Context) = sp(ctx).contains("admin_hash")
    fun adminUser(ctx: Context) = sp(ctx).getString("admin_user", "") ?: ""

    fun createAdmin(ctx: Context, user: String, password: String) {
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val hash = pbkdf2(password, salt)
        sp(ctx).edit()
            .putString("admin_user", user)
            .putString("admin_salt", Base64.encodeToString(salt, Base64.NO_WRAP))
            .putString("admin_hash", Base64.encodeToString(hash, Base64.NO_WRAP))
            .apply()
    }

    /**
     * Change admin username and/or password. Requires the current password.
     * A null [newPassword] keeps the current password. Always stores with a
     * fresh salt. Returns false if the current password is wrong.
     */
    fun changeAdmin(ctx: Context, currentPassword: String, newUser: String, newPassword: String?): Boolean {
        if (!verifyAdmin(ctx, adminUser(ctx), currentPassword)) return false
        createAdmin(ctx, newUser, newPassword ?: currentPassword)
        return true
    }

    fun verifyAdmin(ctx: Context, user: String, password: String): Boolean {
        if (user != adminUser(ctx)) return false
        val salt = Base64.decode(sp(ctx).getString("admin_salt", "") ?: "", Base64.NO_WRAP)
        val expected = Base64.decode(sp(ctx).getString("admin_hash", "") ?: "", Base64.NO_WRAP)
        return MessageDigest.isEqual(expected, pbkdf2(password, salt))
    }

    // ---------- Admin recovery code ----------
    // A long random code, shown once, stored only as a PBKDF2 hash. It lets
    // the owner reset the admin credentials if the password is lost — vital
    // once uninstall protection (Device Admin) is on.

    fun hasRecoveryCode(ctx: Context) = sp(ctx).contains("recovery_hash")

    /** Generate a fresh recovery code, store only its hash, return it for one-time display. */
    fun createRecoveryCode(ctx: Context): String {
        val code = generateRecoveryCode()
        val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val hash = pbkdf2(normalizeRecoveryCode(code), salt)
        sp(ctx).edit()
            .putString("recovery_salt", Base64.encodeToString(salt, Base64.NO_WRAP))
            .putString("recovery_hash", Base64.encodeToString(hash, Base64.NO_WRAP))
            .putInt("recovery_attempts", 0)
            .putLong("recovery_lock_until", 0L)
            .apply()
        return code
    }

    sealed class RecoveryResult {
        /** Code accepted; admin reset done and a NEW recovery code was issued. */
        data class Success(val newRecoveryCode: String) : RecoveryResult()
        object WrongCode : RecoveryResult()
        object NoCodeSet : RecoveryResult()
        data class Locked(val remainingMs: Long) : RecoveryResult()
    }

    /**
     * Verify [code]; on success set new admin credentials and issue a fresh
     * recovery code (the old one stops working). Failed attempts are rate
     * limited: after [RECOVERY_MAX_ATTEMPTS] failures, recovery locks for
     * [RECOVERY_LOCK_MS].
     */
    fun resetAdminWithRecovery(
        ctx: Context, code: String, newUser: String, newPassword: String
    ): RecoveryResult {
        if (!hasRecoveryCode(ctx)) return RecoveryResult.NoCodeSet
        val now = System.currentTimeMillis()
        val lockUntil = sp(ctx).getLong("recovery_lock_until", 0L)
        val remaining = recoveryCooldownRemainingMs(now, lockUntil)
        if (remaining > 0) return RecoveryResult.Locked(remaining)

        val salt = Base64.decode(sp(ctx).getString("recovery_salt", "") ?: "", Base64.NO_WRAP)
        val expected = Base64.decode(sp(ctx).getString("recovery_hash", "") ?: "", Base64.NO_WRAP)
        val ok = MessageDigest.isEqual(
            expected, pbkdf2(normalizeRecoveryCode(code), salt)
        )
        if (!ok) {
            val attempts = sp(ctx).getInt("recovery_attempts", 0) + 1
            val editor = sp(ctx).edit().putInt("recovery_attempts", attempts)
            if (attempts >= RECOVERY_MAX_ATTEMPTS) {
                editor.putLong("recovery_lock_until", now + RECOVERY_LOCK_MS)
                    .putInt("recovery_attempts", 0)
            }
            editor.apply()
            return RecoveryResult.WrongCode
        }
        createAdmin(ctx, newUser, newPassword)
        return RecoveryResult.Success(createRecoveryCode(ctx))
    }

    /** Timestamp until which the accessibility guard lets the system Device Admin screen show. */
    fun allowDeviceAdminScreenUntil(ctx: Context) =
        sp(ctx).getLong("allow_device_admin_until", 0L)
    fun setAllowDeviceAdminScreen(ctx: Context, untilMs: Long) =
        sp(ctx).edit().putLong("allow_device_admin_until", untilMs).apply()

    // ---------- Settings guard allow-window ----------
    // After a successful admin login (or when the admin opens a system
    // screen from the app) the settings guard stands down for a few minutes
    // so the admin can legitimately change protected settings. Reuses the
    // Device Admin allow-window key so both guards share one window.
    fun settingsGuardAllowUntil(ctx: Context) = allowDeviceAdminScreenUntil(ctx)

    fun openSettingsGuardWindow(ctx: Context, minutes: Long = SETTINGS_GUARD_WINDOW_MINUTES) {
        setAllowDeviceAdminScreen(ctx, System.currentTimeMillis() + minutes * 60 * 1000L)
    }

    /** Milliseconds left in the admin settings window, 0 if closed. */
    fun settingsGuardWindowRemainingMs(ctx: Context): Long =
        maxOf(0L, settingsGuardAllowUntil(ctx) - System.currentTimeMillis())

    // ---------- Search-word filtering ----------
    fun blockSearchWords(ctx: Context) = sp(ctx).getBoolean("block_search_words", true)
    fun setBlockSearchWords(ctx: Context, on: Boolean) =
        sp(ctx).edit().putBoolean("block_search_words", on).apply()

    fun blockVisualWords(ctx: Context) = sp(ctx).getBoolean("block_visual_words", true)
    fun setBlockVisualWords(ctx: Context, on: Boolean) =
        sp(ctx).edit().putBoolean("block_visual_words", on).apply()

    fun customBlockedWords(ctx: Context): Set<String> =
        sp(ctx).getStringSet("custom_blocked_words", emptySet()) ?: emptySet()

    fun customVisualWords(ctx: Context): Set<String> =
        sp(ctx).getStringSet("custom_visual_words", emptySet()) ?: emptySet()

    fun addCustomWord(ctx: Context, visual: Boolean, word: String) {
        val key = if (visual) "custom_visual_words" else "custom_blocked_words"
        val cur = (if (visual) customVisualWords(ctx) else customBlockedWords(ctx))
            .toMutableSet()
        cur.add(word.trim())
        sp(ctx).edit().putStringSet(key, cur).apply()
    }

    fun removeCustomWord(ctx: Context, visual: Boolean, word: String) {
        val key = if (visual) "custom_visual_words" else "custom_blocked_words"
        val cur = (if (visual) customVisualWords(ctx) else customBlockedWords(ctx))
            .toMutableSet()
        cur.remove(word)
        sp(ctx).edit().putStringSet(key, cur).apply()
    }

    fun lastFallNotificationAt(ctx: Context) = sp(ctx).getLong("last_fall_notif", 0L)
    fun setLastFallNotificationAt(ctx: Context, atMs: Long) =
        sp(ctx).edit().putLong("last_fall_notif", atMs).apply()

    // ---------- In-app updates ----------
    fun updateManifestUrl(ctx: Context): String =
        sp(ctx).getString("update_manifest_url", null)?.takeIf { it.isNotBlank() }
            ?: UpdateConfig.UPDATE_MANIFEST_URL
    fun setUpdateManifestUrl(ctx: Context, url: String) =
        sp(ctx).edit().putString("update_manifest_url", url.trim()).apply()

    fun lastUpdateCheckAt(ctx: Context) = sp(ctx).getLong("last_update_check", 0L)
    fun setLastUpdateCheckAt(ctx: Context, atMs: Long) =
        sp(ctx).edit().putLong("last_update_check", atMs).apply()

    fun lastNotifiedUpdateVersion(ctx: Context) =
        sp(ctx).getInt("last_notified_update_version", 0)
    fun setLastNotifiedUpdateVersion(ctx: Context, versionCode: Int) =
        sp(ctx).edit().putInt("last_notified_update_version", versionCode).apply()

    private fun pbkdf2(password: String, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(password.toCharArray(), salt, 120_000, 256)
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
    }
}

object AdminSession {
    @Volatile var loggedIn: Boolean = false
}

/** Minutes the settings guard stands down after admin login. */
const val SETTINGS_GUARD_WINDOW_MINUTES = 5L

const val RECOVERY_MAX_ATTEMPTS = 5
const val RECOVERY_LOCK_MS = 15 * 60 * 1000L

/** Unambiguous alphabet (no 0/O, 1/I): 32 symbols, 20 chars = 100 bits. */
private const val RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

/** Generate a grouped recovery code like "K7PX-9QMD-2RTA-8WNB-5ZHF". */
fun generateRecoveryCode(random: SecureRandom = SecureRandom()): String {
    val chars = (1..20).map { RECOVERY_ALPHABET[random.nextInt(RECOVERY_ALPHABET.length)] }
    return chars.chunked(4).joinToString("-") { it.joinToString("") }
}

/** Strip grouping/whitespace and uppercase, so entry format doesn't matter. */
fun normalizeRecoveryCode(input: String): String =
    input.uppercase().filter { it.isLetterOrDigit() }

fun isValidRecoveryFormat(input: String): Boolean {
    val n = normalizeRecoveryCode(input)
    return n.length == 20 && n.all { it in RECOVERY_ALPHABET }
}

/** Milliseconds left in a recovery lockout, 0 if not locked. */
fun recoveryCooldownRemainingMs(nowMs: Long, lockUntilMs: Long): Long =
    maxOf(0L, lockUntilMs - nowMs)

/** Normalize user-entered domain/URL to a bare lowercase domain, or null if invalid. */
fun normalizeDomain(input: String): String? {
    var d = input.trim().lowercase()
    d = d.removePrefix("https://").removePrefix("http://")
    d = d.substringBefore('/').substringBefore('?').substringBefore(':')
    d = d.removePrefix("www.").trim('.')
    if (d.isEmpty() || !d.contains('.')) return null
    if (!d.all { it.isLetterOrDigit() || it == '-' || it == '.' }) return null
    if (d.startsWith('.') || d.contains("..")) return null
    return d
}

/** True if [domain] equals an entry in [set] or is a subdomain of one. */
fun domainMatches(domain: String, set: Set<String>): Boolean {
    var d = domain.lowercase().trim('.')
    while (true) {
        if (set.contains(d)) return true
        val dot = d.indexOf('.')
        if (dot < 0) return false
        d = d.substring(dot + 1)
        if (!d.contains('.')) return set.contains(d)
    }
}

class BlockLists(private val ctx: Context) {
    private val cache = mutableMapOf<String, Set<String>>()

    @Synchronized
    fun category(cat: String): Set<String> = cache.getOrPut(cat) {
        try {
            ctx.assets.open("lists/$cat.txt").bufferedReader().useLines { lines ->
                lines.map { it.trim().lowercase() }.filter { it.isNotEmpty() }.toHashSet()
            }
        } catch (e: Exception) {
            emptySet()
        }
    }

    /** Decision for a DNS query domain given current settings. */
    fun isBlocked(domain: String): Boolean {
        val d = domain.lowercase().trim('.')
        if (domainMatches(d, Prefs.whitelist(ctx))) return false
        if (domainMatches(d, Prefs.blacklist(ctx))) return true
        // Always block known DNS-over-HTTPS endpoints so browsers can't bypass DNS filtering.
        if (domainMatches(d, category("doh"))) return true
        for (cat in Prefs.enabledCategories(ctx)) {
            if (domainMatches(d, category(cat))) return true
        }
        return false
    }
}

/** Forced SafeSearch / restricted-mode DNS targets. */
object SafeSearch {
    private val googleRegex = Regex("^www\\.google\\.[a-z]{2,}(\\.[a-z]{2})?$")
    private val map = mapOf(
        "google.com" to "forcesafesearch.google.com",
        "www.google.com" to "forcesafesearch.google.com",
        "bing.com" to "strict.bing.com",
        "www.bing.com" to "strict.bing.com",
        "duckduckgo.com" to "safe.duckduckgo.com",
        "www.duckduckgo.com" to "safe.duckduckgo.com",
        "html.duckduckgo.com" to "safe.duckduckgo.com",
        "lite.duckduckgo.com" to "safe.duckduckgo.com",
        "youtube.com" to "restrict.youtube.com",
        "www.youtube.com" to "restrict.youtube.com",
        "m.youtube.com" to "restrict.youtube.com",
        "youtubei.googleapis.com" to "restrict.youtube.com",
        "youtube.googleapis.com" to "restrict.youtube.com"
    )
    /** Well-known anycast addresses, used only if live resolution fails. */
    val fallbackIps = mapOf(
        "forcesafesearch.google.com" to listOf("216.239.38.120"),
        "restrict.youtube.com" to listOf("216.239.38.120"),
        "strict.bing.com" to listOf("204.79.197.220"),
        "safe.duckduckgo.com" to listOf("40.89.244.232")
    )
    fun targetFor(domain: String): String? {
        val d = domain.lowercase().trim('.')
        map[d]?.let { return it }
        if (googleRegex.matches(d)) return "forcesafesearch.google.com"
        return null
    }
}

/** Extract a bare domain from browser address-bar text, or null if it looks like a search query. */
fun extractDomainFromAddressBar(text: String?): String? {
    if (text.isNullOrBlank()) return null
    val t = text.trim()
    if (t.contains(' ') && !t.contains("://")) return null
    return normalizeDomain(t)
}

/**
 * Validate an admin-credentials change. Returns a Hebrew error message, or
 * null if valid. An empty [newPassword] means "keep the current password".
 */
fun validateAdminChange(
    currentUser: String,
    newUser: String,
    newPassword: String,
    newPasswordConfirm: String
): String? = when {
    newUser.isBlank() -> "הזן שם משתמש"
    newPassword.isNotEmpty() && newPassword.length < 4 -> "הסיסמה החדשה קצרה מדי (לפחות 4 תווים)"
    newPassword != newPasswordConfirm -> "הסיסמאות החדשות אינן תואמות"
    newUser == currentUser && newPassword.isEmpty() -> "לא בוצע שינוי: שם המשתמש זהה והסיסמה לא שונתה"
    else -> null
}
