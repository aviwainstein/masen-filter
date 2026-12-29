package com.avi.masen

import android.content.Context
import java.net.URLDecoder
import java.text.Normalizer

/**
 * Settings guard + search-word filtering logic (pure functions, unit tested).
 *
 * Settings guard: the accessibility service watches system-settings screens
 * and blocks the ones that can disable Masen's protections (app info with
 * uninstall/force-stop, VPN, accessibility service, usage access, Device
 * Admin, battery optimization, Private DNS, install-unknown-apps) while
 * filtering or uninstall protection is active. An admin who just logged in
 * gets a short allow-window so legitimate changes still work.
 *
 * Search words: DNS cannot see search terms inside HTTPS, so the
 * accessibility service reads the browser address bar / search field,
 * extracts the query, and blocks explicit sexual terms in several
 * languages, plus ambiguous terms when the user switches to image/video
 * results.
 */

// ---------------------------------------------------------------------------
// Settings guard
// ---------------------------------------------------------------------------

// Explicit settings/security packages only. A broad com.miui./com.xiaomi.
// prefix also matched the MIUI launcher, so scrolling the app drawer was
// scanned as a settings screen and the block page flashed (v1.8 bug).
private val SETTINGS_PACKAGES = setOf(
    "com.android.settings",
    "com.android.settings.intelligence",
    "com.miui.securitycenter",
    "com.miui.packageinstaller",
    "com.miui.powerkeeper",
    "com.samsung.android.settings",
    "com.android.permissioncontroller",
    "com.google.android.permissioncontroller",
    "com.android.packageinstaller",
    "com.google.android.packageinstaller"
)

// Launchers are never settings screens: the app drawer merely lists app
// labels (including "מסנן"), which must not trigger the guard.
private val LAUNCHER_PACKAGES = setOf(
    "com.miui.home",
    "com.android.launcher",
    "com.android.launcher2",
    "com.android.launcher3",
    "com.google.android.apps.nexuslauncher",
    "com.sec.android.app.launcher",
    "com.huawei.android.launcher",
    "com.oppo.launcher",
    "com.oneplus.launcher",
    "com.teslacoilsw.launcher",
    "ch.deletescape.lawnchair.plah",
    "app.lawnchair"
)

fun isLauncherPackage(pkg: String): Boolean =
    pkg in LAUNCHER_PACKAGES || pkg.startsWith("com.android.launcher")

fun isSettingsPackage(pkg: String): Boolean =
    !isLauncherPackage(pkg) && pkg in SETTINGS_PACKAGES

private fun normScreenText(texts: List<String>): String =
    texts.joinToString(" \n ").lowercase()

private fun mentionsMasen(joined: String): Boolean =
    joined.contains("מסנן") || joined.contains("com.avi.masen") ||
        joined.contains("masen")

private fun containsAny(haystack: String, needles: List<String>): Boolean =
    needles.any { haystack.contains(it) }

/**
 * True if this settings screen can be used to disable Masen's protections.
 * Deliberately narrow: normal settings navigation (Wi-Fi, display, other
 * apps) must not be blocked. [className] is the window/activity class,
 * [texts] are the visible texts on screen.
 */
fun isProtectedSettingsScreen(pkg: String, className: String?, texts: List<String>): Boolean {
    if (!isSettingsPackage(pkg)) return false
    val cls = (className ?: "").lowercase()
    val joined = normScreenText(texts)
    val app = mentionsMasen(joined)

    // Device Admin deactivation for our app.
    if (cls.contains("deviceadmin") && app) return true

    // App info / installed-app details for Masen (uninstall, force stop,
    // clear data, disable).
    if (app && containsAny(
            cls,
            listOf(
                "appinfo", "installedappdetails", "appdetails",
                "manageapplications", "applicationinfo", "appinfodashboard",
                "subsettings\$app", "allapps"
            )
        ) && containsAny(
            joined,
            listOf(
                "הסר", "uninstall", "כיבוי כוח", "force stop", "עצור בכוח",
                "מחק נתונים", "clear storage", "clear data", "אחסון", "storage"
            )
        )
    ) return true

    // Generic danger actions on a screen that names Masen.
    if (app && containsAny(
            joined,
            listOf(
                "הסר התקנה", "uninstall", "כיבוי כוח", "force stop",
                "עצור בכוח", "מחק את כל הנתונים", "clear all data",
                "מחיקת נתונים", "clear storage"
            )
        )
    ) return true

    // VPN settings naming Masen (disconnect / forget the filter VPN).
    if (app && (cls.contains("vpn") || joined.contains("vpn"))) return true
    if (cls.contains("vpnsettings") && app) return true

    // Accessibility screens naming Masen (turning our service off kills the
    // guard itself, so this is the critical one to cover).
    if (app && (cls.contains("accessibility") ||
            containsAny(joined, listOf("נגישות", "accessibility")))
    ) return true

    // Usage access for Masen.
    if (app && (cls.contains("usageaccess") || cls.contains("appops") ||
            containsAny(
                joined,
                listOf("גישה לנתוני שימוש", "usage access", "נתוני שימוש")
            ))
    ) return true

    // Battery optimization / autostart for Masen.
    if (app && (containsAny(
            cls,
            listOf("battery", "fuelgauge", "autostart", "powerkeeper")
        ) || containsAny(
            joined,
            listOf(
                "אופטימיזציית סוללה", "battery optimization",
                "הפעלה אוטומטית", "autostart", "חיסכון סוללה",
                "ללא הגבלה", "no restrictions"
            )
        ))
    ) return true

    // Install unknown apps permission for Masen.
    if (app && (containsAny(
            cls,
            listOf("unknownsource", "externalsource", "manageunknown")
        ) || containsAny(
            joined,
            listOf(
                "התקנה ממקורות לא ידועים", "install unknown apps",
                "מקורות לא ידועים", "unknown apps"
            )
        ))
    ) return true

    // Overlay permission for Masen.
    if (app && (containsAny(cls, listOf("manageoverlay", "appoverlay")) ||
            containsAny(
                joined,
                listOf("הצגה מעל אפליקציות", "display over other apps", "draw over")
            ))
    ) return true

    // Private DNS: changing it bypasses DNS filtering entirely. Only the
    // dedicated screen/dialog, not the general network list that merely
    // mentions the entry.
    if (cls.contains("privatedns")) return true
    if (containsAny(joined, listOf("dns פרטי", "private dns")) &&
        containsAny(
            joined,
            listOf(
                "שם מארח", "provider hostname", "שם המארח של ספק",
                "dns.google", "one.one.one.one"
            )
        )
    ) return true

    return false
}

// ---------------------------------------------------------------------------
// Search-word filtering
// ---------------------------------------------------------------------------

/**
 * Normalize text for word matching: lowercase, strip diacritics/niqqud/
 * harakat, unify Arabic and Hebrew final letters, undo common leetspeak in
 * Latin tokens, and turn punctuation into spaces.
 */
fun normalizeForWordMatch(input: String): String {
    var s = input.lowercase()
    // Hebrew niqqud and Arabic harakat / tatweel.
    s = s.replace(Regex("[\u0591-\u05C7\u064B-\u0652\u0640]"), "")
    // Arabic letter unification.
    s = s.replace('ة', 'ه').replace('ى', 'ي')
        .replace('إ', 'ا').replace('أ', 'ا').replace('آ', 'ا')
        .replace('ؤ', 'و').replace('ئ', 'ي')
    // Hebrew final letters -> regular forms.
    s = s.replace('ך', 'כ').replace('ם', 'מ').replace('ן', 'נ')
        .replace('ף', 'פ').replace('ץ', 'צ')
    // Latin diacritics (é -> e etc.).
    s = Normalizer.normalize(s, Normalizer.Form.NFD)
        .replace(Regex("\\p{Mn}+"), "")
    // Leetspeak inside Latin words.
    s = s.replace('@', 'a').replace('$', 's')
    // Punctuation -> space, collapse whitespace.
    s = s.replace(Regex("[^\\p{L}\\p{N}]+"), " ").trim()
    s = s.replace(Regex("\\s+"), " ")
    // Digit leetspeak only inside tokens that also contain a Latin letter.
    return s.split(' ').joinToString(" ") { token ->
        if (token.any { it in 'a'..'z' }) {
            token.replace('0', 'o').replace('3', 'e').replace('4', 'a')
                .replace('1', 'i').replace('5', 's').replace('7', 't')
        } else token
    }
}

private fun tokenVariants(token: String): Set<String> {
    val variants = mutableSetOf(token)
    // Hebrew one/two-letter prefixes: ה, ו, ל, ב, מ, ש, כ, וה, ול, מה...
    val prefixes = listOf("וה", "ול", "מה", "שה", "ה", "ו", "ל", "ב", "מ", "ש", "כ")
    for (p in prefixes) {
        if (token.length > p.length + 2 && token.startsWith(p)) {
            variants.add(token.removePrefix(p))
        }
    }
    // English plural of the entry may appear in the query and vice versa.
    if (token.endsWith("s") && token.length > 3) variants.add(token.dropLast(1))
    return variants
}

/**
 * True if [query] contains any entry of [words] as whole words (phrases
 * match consecutive tokens). Whole-token matching avoids false positives
 * like "sex" inside "Sussex".
 */
fun queryMatchesWords(query: String, words: Collection<String>): Boolean {
    val queryTokens = normalizeForWordMatch(query).split(' ').filter { it.isNotEmpty() }
    if (queryTokens.isEmpty()) return false
    val variantTokens = queryTokens.map { tokenVariants(it) }
    for (word in words) {
        val entryTokens = normalizeForWordMatch(word).split(' ').filter { it.isNotEmpty() }
        if (entryTokens.isEmpty() || entryTokens.size > queryTokens.size) continue
        for (start in 0..queryTokens.size - entryTokens.size) {
            var ok = true
            for (i in entryTokens.indices) {
                val entry = entryTokens[i]
                val candidates = variantTokens[start + i]
                if (entry !in candidates && (entry + "s") !in candidates &&
                    (entry + "es") !in candidates
                ) {
                    ok = false
                    break
                }
            }
            if (ok) return true
        }
    }
    return false
}

private val QUERY_PARAMS = listOf(
    "q", "query", "p", "text", "wd", "search_query", "keyword", "k", "term",
    "search", "s", "querytext"
)

/** Extract a search query from address-bar text (full URL or bare query). */
fun extractSearchQuery(addressBarText: String?): String? {
    if (addressBarText.isNullOrBlank()) return null
    val t = addressBarText.trim()
    val qIndex = t.indexOf('?')
    if (qIndex >= 0) {
        val params = t.substring(qIndex + 1).substringBefore('#')
        for (pair in params.split('&')) {
            val eq = pair.indexOf('=')
            if (eq <= 0) continue
            val key = pair.substring(0, eq).lowercase()
            if (key in QUERY_PARAMS) {
                val value = try {
                    URLDecoder.decode(pair.substring(eq + 1), "UTF-8")
                } catch (e: Exception) {
                    pair.substring(eq + 1)
                }
                if (value.isNotBlank()) return value.trim()
            }
        }
        return null
    }
    // No URL parameters: if it is not a domain, the address bar is showing
    // the typed search phrase itself.
    if (extractDomainFromAddressBar(t) == null && t.any { it.isLetter() }) return t
    return null
}

/** True if the URL is an image/video results tab of a known search engine. */
fun isVisualSearchUrl(addressBarText: String?): Boolean {
    if (addressBarText.isNullOrBlank()) return false
    val t = addressBarText.trim().lowercase()
    val params = t.substringAfter('?', "").substringBefore('#')
    val paramMap = params.split('&').mapNotNull { pair ->
        val eq = pair.indexOf('=')
        if (eq <= 0) null else pair.substring(0, eq) to pair.substring(eq + 1)
    }.toMap()
    when (paramMap["tbm"]) { "isch", "vid" -> return true }
    when (paramMap["udm"]) { "2", "7" -> return true }
    when (paramMap["ia"]) { "images", "videos" -> return true }
    when (paramMap["iax"]) { "images", "videos" -> return true }
    when (paramMap["tab"]) { "images", "videos", "image", "video" -> return true }
    when (paramMap["vertical"]) { "images", "videos" -> return true }
    val path = t.substringBefore('?')
    return containsAny(
        path,
        listOf(
            "/images/", "/images/search", "/videos/", "/videos/search",
            "/search/images", "/search/videos", "images.search",
            "/imgres", "/video/search"
        )
    ) || path.endsWith("/images") || path.endsWith("/videos")
}

/** True if a selected tab label means images/videos results. */
fun isVisualTabLabel(text: String?): Boolean {
    if (text.isNullOrBlank()) return false
    val t = text.trim().lowercase()
    return t in setOf(
        "תמונות", "סרטונים", "וידאו", "images", "videos", "video",
        "صور", "فيديو", "картинки", "видео", "images.", "vidéos",
        "imágenes", "vídeos", "bilder"
    )
}

enum class SearchDecision { ALLOWED, EXPLICIT_WORD, VISUAL_AMBIGUOUS }

/**
 * Decide whether a search query is blocked. Explicit sexual terms are
 * blocked everywhere; ambiguous terms only on image/video results.
 */
fun evaluateSearch(
    query: String?,
    isVisual: Boolean,
    explicitWords: Collection<String>,
    ambiguousWords: Collection<String>,
    blockExplicit: Boolean,
    blockVisualAmbiguous: Boolean
): SearchDecision {
    if (query.isNullOrBlank()) return SearchDecision.ALLOWED
    if (blockExplicit && queryMatchesWords(query, explicitWords)) {
        return SearchDecision.EXPLICIT_WORD
    }
    if (blockVisualAmbiguous && isVisual &&
        queryMatchesWords(query, ambiguousWords)
    ) {
        return SearchDecision.VISUAL_AMBIGUOUS
    }
    return SearchDecision.ALLOWED
}

/** Built-in word lists from assets, merged with the admin's personal lists. */
object SearchWords {
    private var explicitCache: List<String>? = null
    private var ambiguousCache: List<String>? = null

    private fun load(ctx: Context, asset: String): List<String> = try {
        ctx.assets.open(asset).bufferedReader().useLines { lines ->
            lines.map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
                .toList()
        }
    } catch (e: Exception) {
        emptyList()
    }

    @Synchronized
    fun explicit(ctx: Context): List<String> {
        val base = explicitCache ?: load(ctx, "words/blocked_words.txt")
            .also { explicitCache = it }
        return base + Prefs.customBlockedWords(ctx)
    }

    @Synchronized
    fun ambiguous(ctx: Context): List<String> {
        val base = ambiguousCache ?: load(ctx, "words/visual_words.txt")
            .also { ambiguousCache = it }
        return base + Prefs.customVisualWords(ctx)
    }
}
