package com.avi.kosher

import android.accessibilityservice.AccessibilityService
import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.Rect
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.view.Gravity
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.Button
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView

/** Designed blocked page, shared by site blocking and app blocking. */
fun blockedLayout(
    activity: Activity,
    heading: String,
    sub: String,
    detail: String?,
    onBack: () -> Unit
): LinearLayout {
    val layout = LinearLayout(activity).apply {
        orientation = LinearLayout.VERTICAL
        gravity = Gravity.CENTER
        setPadding(72, 72, 72, 72)
        background = GradientDrawable(
            GradientDrawable.Orientation.TOP_BOTTOM,
            intArrayOf(Color.rgb(15, 43, 70), Color.rgb(10, 25, 47))
        )
    }
    layout.addView(ImageView(activity).apply {
        setImageResource(R.drawable.logo_kosher)
        layoutParams = LinearLayout.LayoutParams(360, 360)
    })
    layout.addView(TextView(activity).apply {
        text = "המכשיר שלך כשר"
        textSize = 30f
        gravity = Gravity.CENTER
        setTextColor(Color.WHITE)
        setPadding(0, 36, 0, 8)
    })
    layout.addView(TextView(activity).apply {
        text = heading
        textSize = 22f
        gravity = Gravity.CENTER
        setTextColor(Color.rgb(45, 212, 191))
        setPadding(0, 0, 0, 20)
    })
    if (!detail.isNullOrBlank()) {
        layout.addView(TextView(activity).apply {
            text = detail
            textSize = 17f
            gravity = Gravity.CENTER
            setTextColor(Color.rgb(203, 225, 255))
            setPadding(36, 18, 36, 18)
            background = GradientDrawable().apply {
                cornerRadius = 48f
                setColor(Color.argb(40, 255, 255, 255))
            }
        })
    }
    layout.addView(TextView(activity).apply {
        text = sub
        textSize = 15f
        gravity = Gravity.CENTER
        setTextColor(Color.rgb(148, 184, 220))
        setPadding(0, 28, 0, 56)
    })
    layout.addView(Button(activity).apply {
        text = "חזרה"
        textSize = 18f
        setPadding(96, 24, 96, 24)
        setOnClickListener { onBack() }
    })
    return layout
}

fun goHome(activity: Activity) {
    val home = Intent(Intent.ACTION_MAIN).apply {
        addCategory(Intent.CATEGORY_HOME)
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    activity.startActivity(home)
    activity.finish()
}

class BlockedSiteActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val domain = intent.getStringExtra("blocked_domain") ?: ""
        val heading = intent.getStringExtra("blocked_heading") ?: "אתר זה חסום"
        val sub = intent.getStringExtra("blocked_sub")
            ?: "האתר נחסם על ידי הגדרות הסינון של מנהל המכשיר."
        setContentView(
            blockedLayout(
                this,
                heading = heading,
                sub = sub,
                detail = domain.ifBlank { null }
            ) { goHome(this) }
        )
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() = goHome(this)
}

/**
 * Optional accessibility service: watches the browser address bar and shows a
 * designed blocked page for blocked domains. HTTPS content itself is never read.
 */
class BrowserBlockService : AccessibilityService() {

    private lateinit var lists: BlockLists
    private var lastDomain: String? = null
    private var lastShownAt = 0L

    override fun onServiceConnected() {
        super.onServiceConnected()
        lists = BlockLists(this)
    }

    override fun onInterrupt() {}

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        event ?: return
        val pkg = event.packageName?.toString() ?: return
        if (pkg == packageName) return
        // Guard system-settings screens that can disable Kosher's
        // protections (app info, VPN, accessibility, usage access, Device
        // Admin, battery, Private DNS, install-unknown-apps).
        if (maybeGuardSettingsScreen(event, pkg)) return
        if (!Prefs.isFilterOn(this)) return
        val ids = URL_BAR_IDS[pkg] ?: return
        val root = rootInActiveWindow ?: return
        if (root.packageName?.toString() != pkg) return

        var urlText: String? = null
        for (id in ids) {
            val nodes = try { root.findAccessibilityNodeInfosByViewId(id) } catch (e: Exception) { emptyList() }
            for (node in nodes) {
                val t = node.text?.toString()?.trim()
                if (!t.isNullOrEmpty()) { urlText = t; break }
            }
            if (urlText != null) break
        }
        if (urlText == null) urlText = findUrlBarFallback(root)

        // Search-word filtering: explicit sexual terms in any language are
        // blocked, and ambiguous terms are blocked on image/video results.
        if (maybeBlockSearchWords(root, urlText)) return

        val domain = extractDomainFromAddressBar(urlText) ?: return
        if (!lists.isBlocked(domain)) return

        val now = System.currentTimeMillis()
        if (domain == lastDomain && now - lastShownAt < 5000) return
        lastDomain = domain
        lastShownAt = now
        showBlockedPage(domain, "אתר זה חסום",
            "האתר נחסם על ידי הגדרות הסינון של מנהל המכשיר.")
    }

    private fun showBlockedPage(detail: String?, heading: String, sub: String) {
        val intent = Intent(this, BlockedSiteActivity::class.java).apply {
            addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP
            )
            putExtra("blocked_domain", detail ?: "")
            putExtra("blocked_heading", heading)
            putExtra("blocked_sub", sub)
        }
        try { startActivity(intent) } catch (e: Exception) { /* overlay permission may be missing */ }
    }

    private var lastSettingsGuardAt = 0L
    private var lastGuardScanKey: String? = null
    private var lastGuardScanAt = 0L

    /**
     * If a protected system-settings screen is showing while filtering or
     * uninstall protection is active, send the user home and show the
     * designed blocked page. Detection is narrow (see
     * [isProtectedSettingsScreen]) so normal settings navigation is
     * untouched. A recently logged-in admin gets a short allow-window.
     * Returns true if the event was handled here.
     */
    private fun maybeGuardSettingsScreen(event: AccessibilityEvent, pkg: String): Boolean {
        // Never scan the launcher/app drawer (v1.8 flicker bug).
        if (isLauncherPackage(pkg)) return false
        if (!isSettingsPackage(pkg)) return false
        if (!Prefs.isFilterOn(this) && !DeviceAdmin.isActive(this)) return false
        if (Prefs.settingsGuardWindowRemainingMs(this) > 0) return false
        // Throttle content-change scans to once a second per screen;
        // window-state changes (a new screen) are scanned immediately.
        val scanKey = pkg + "/" + (event.className?.toString() ?: "")
        val scanNow = System.currentTimeMillis()
        if (event.eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED &&
            scanKey == lastGuardScanKey && scanNow - lastGuardScanAt < 1000
        ) return false
        lastGuardScanKey = scanKey
        lastGuardScanAt = scanNow
        val root = rootInActiveWindow ?: return false
        if (root.packageName?.toString() != pkg) return false
        val texts = collectWindowTexts(root, limit = 120)
        if (!isProtectedSettingsScreen(pkg, event.className?.toString(), texts)) return false

        val now = System.currentTimeMillis()
        if (now - lastSettingsGuardAt < 5000) return true
        lastSettingsGuardAt = now
        performGlobalAction(GLOBAL_ACTION_HOME)
        showBlockedPage(
            "הגדרות אלו מוגנות",
            "הגדרות אלו מוגנות",
            "שינוי הגדרות הסינון וההגנה אפשרי רק למנהל המכשיר, " +
                "אחרי התחברות כמנהל באפליקציית Kosher."
        )
        return true
    }

    private var lastSearchBlockKey: String? = null
    private var lastSearchBlockAt = 0L

    /**
     * Block sexual search terms. DNS cannot see search words inside HTTPS,
     * so the query is read from the address bar URL parameters and from the
     * visible search field on search-engine pages.
     */
    private fun maybeBlockSearchWords(
        root: AccessibilityNodeInfo,
        urlText: String?
    ): Boolean {
        val blockExplicit = Prefs.blockSearchWords(this)
        val blockVisual = Prefs.blockVisualWords(this)
        if (!blockExplicit && !blockVisual) return false

        val queries = mutableListOf<String>()
        extractSearchQuery(urlText)?.let { queries.add(it) }
        val domain = extractDomainFromAddressBar(urlText)
        if (domain != null && isSearchEngineDomain(domain)) {
            collectEditableTexts(root).forEach { queries.add(it) }
        }
        if (queries.isEmpty()) return false

        val visual = isVisualSearchUrl(urlText) ||
            collectSelectedTexts(root).any { isVisualTabLabel(it) }
        val explicitWords = if (blockExplicit) SearchWords.explicit(this) else emptyList()
        val ambiguousWords = if (blockVisual) SearchWords.ambiguous(this) else emptyList()

        for (query in queries) {
            when (evaluateSearch(
                query, visual, explicitWords, ambiguousWords,
                blockExplicit, blockVisual
            )) {
                SearchDecision.EXPLICIT_WORD -> {
                    if (!searchBlockCooldown("explicit:$query")) {
                        performGlobalAction(GLOBAL_ACTION_BACK)
                        showBlockedPage(
                            query,
                            "חיפוש זה חסום",
                            "מילות החיפוש נחסמו על ידי הגדרות הסינון של מנהל המכשיר."
                        )
                    }
                    return true
                }
                SearchDecision.VISUAL_AMBIGUOUS -> {
                    if (!searchBlockCooldown("visual:$query")) {
                        performGlobalAction(GLOBAL_ACTION_BACK)
                        showBlockedPage(
                            query,
                            "תמונות וסרטונים חסומים לחיפוש זה",
                            "חיפוש רגיל מותר, אבל תוצאות תמונות וסרטונים " +
                                "לחיפוש זה נחסמו על ידי מנהל המכשיר."
                        )
                    }
                    return true
                }
                SearchDecision.ALLOWED -> { /* keep checking other candidates */ }
            }
        }
        return false
    }

    private fun searchBlockCooldown(key: String): Boolean {
        val now = System.currentTimeMillis()
        if (key == lastSearchBlockKey && now - lastSearchBlockAt < 5000) return true
        lastSearchBlockKey = key
        lastSearchBlockAt = now
        return false
    }

    private fun isSearchEngineDomain(domain: String): Boolean {
        val d = domain.lowercase()
        return d.contains("google.") || d.endsWith("bing.com") ||
            d.endsWith("duckduckgo.com") || d.contains("yandex.") ||
            d.contains("yahoo.") || d.endsWith("youtube.com") ||
            d.endsWith("ecosia.org") || d.endsWith("brave.com") ||
            d.endsWith("startpage.com") || d.endsWith("mojeek.com")
    }

    private fun collectWindowTexts(
        root: AccessibilityNodeInfo,
        limit: Int
    ): List<String> {
        val out = mutableListOf<String>()
        fun walk(node: AccessibilityNodeInfo?, depth: Int) {
            if (node == null || out.size >= limit || depth > 12) return
            val t = node.text?.toString()?.trim()
                ?: node.contentDescription?.toString()?.trim()
            if (!t.isNullOrEmpty()) out.add(t)
            for (i in 0 until node.childCount) walk(node.getChild(i), depth + 1)
        }
        walk(root, 0)
        return out
    }

    private fun collectEditableTexts(root: AccessibilityNodeInfo): List<String> {
        val out = mutableListOf<String>()
        fun walk(node: AccessibilityNodeInfo?, depth: Int) {
            if (node == null || out.size >= 6 || depth > 12) return
            if (node.isEditable) {
                val t = node.text?.toString()?.trim()
                if (!t.isNullOrEmpty()) out.add(t)
            }
            for (i in 0 until node.childCount) walk(node.getChild(i), depth + 1)
        }
        walk(root, 0)
        return out
    }

    private fun collectSelectedTexts(root: AccessibilityNodeInfo): List<String> {
        val out = mutableListOf<String>()
        fun walk(node: AccessibilityNodeInfo?, depth: Int) {
            if (node == null || out.size >= 20 || depth > 12) return
            if (node.isSelected) {
                val t = node.text?.toString()?.trim()
                    ?: node.contentDescription?.toString()?.trim()
                if (!t.isNullOrEmpty()) out.add(t)
            }
            for (i in 0 until node.childCount) walk(node.getChild(i), depth + 1)
        }
        walk(root, 0)
        return out
    }

    /** Fallback: an editable field near the top of the window containing a domain. */
    private fun findUrlBarFallback(root: AccessibilityNodeInfo): String? {
        val screen = Rect()
        root.getBoundsInScreen(screen)
        val topLimit = screen.top + (screen.height() * 0.18).toInt()
        var found: String? = null
        fun walk(node: AccessibilityNodeInfo?, depth: Int) {
            if (node == null || found != null || depth > 8) return
            val bounds = Rect()
            node.getBoundsInScreen(bounds)
            val text = node.text?.toString()?.trim()
            if (node.isEditable && bounds.top <= topLimit && !text.isNullOrEmpty() &&
                extractDomainFromAddressBar(text) != null
            ) {
                found = text
                return
            }
            for (i in 0 until node.childCount) walk(node.getChild(i), depth + 1)
        }
        walk(root, 0)
        return found
    }

    companion object {
        private val URL_BAR_IDS: Map<String, List<String>> = mapOf(
            "com.android.chrome" to listOf("com.android.chrome:id/url_bar"),
            "com.chrome.beta" to listOf("com.chrome.beta:id/url_bar"),
            "com.chrome.dev" to listOf("com.chrome.dev:id/url_bar"),
            "com.chrome.canary" to listOf("com.chrome.canary:id/url_bar"),
            "com.brave.browser" to listOf("com.brave.browser:id/url_bar"),
            "com.microsoft.emmx" to listOf("com.microsoft.emmx:id/url_bar"),
            "com.sec.android.app.sbrowser" to listOf(
                "com.sec.android.app.sbrowser:id/location_bar_edit_text",
                "com.sec.android.app.sbrowser:id/url_bar"
            ),
            "org.mozilla.firefox" to listOf(
                "org.mozilla.firefox:id/mozac_browser_toolbar_url_view",
                "org.mozilla.firefox:id/url_bar_title"
            ),
            "org.mozilla.firefox_beta" to listOf("org.mozilla.firefox_beta:id/mozac_browser_toolbar_url_view"),
            "com.opera.browser" to listOf("com.opera.browser:id/url_field"),
            "com.opera.mini.native" to listOf("com.opera.mini.native:id/url_field"),
            "com.vivaldi.browser" to listOf("com.vivaldi.browser:id/url_bar"),
            "com.kiwibrowser.browser" to listOf("com.kiwibrowser.browser:id/url_bar")
        )

    }
}
