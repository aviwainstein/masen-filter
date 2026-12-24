package com.avi.masen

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
        setImageResource(R.drawable.logo_masen)
        layoutParams = LinearLayout.LayoutParams(360, 360)
    })
    layout.addView(TextView(activity).apply {
        text = "המכשיר שלך מסונן"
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
        setContentView(
            blockedLayout(
                this,
                heading = "אתר זה חסום",
                sub = "האתר נחסם על ידי הגדרות הסינון של מנהל המכשיר.",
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
        // Guard the system Device Admin deactivation screen while uninstall
        // protection is on (independent of whether filtering is running).
        if (maybeGuardDeviceAdminScreen(event, pkg)) return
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
        val domain = extractDomainFromAddressBar(urlText) ?: return
        if (!lists.isBlocked(domain)) return

        val now = System.currentTimeMillis()
        if (domain == lastDomain && now - lastShownAt < 5000) return
        lastDomain = domain
        lastShownAt = now
        val intent = Intent(this, BlockedSiteActivity::class.java).apply {
            addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP
            )
            putExtra("blocked_domain", domain)
        }
        try { startActivity(intent) } catch (e: Exception) { /* overlay permission may be missing */ }
    }

    private var lastAdminGuardAt = 0L

    /**
     * If the system Device Admin screen for THIS app is showing while
     * uninstall protection is active, send the user home and show the
     * designed blocked page. Narrow on purpose: settings package + a
     * DeviceAdmin activity class + our app name on screen, so normal
     * settings navigation is untouched. The admin can still enable/disable
     * protection from inside the app: that opens a short allow-window.
     * Returns true if the event was handled here.
     */
    private fun maybeGuardDeviceAdminScreen(event: AccessibilityEvent, pkg: String): Boolean {
        if (pkg != "com.android.settings" && !pkg.startsWith("com.miui.")) return false
        val cls = event.className?.toString() ?: return false
        if (!cls.contains("DeviceAdmin", ignoreCase = true)) return false
        if (!DeviceAdmin.isActive(this)) return false
        if (System.currentTimeMillis() < Prefs.allowDeviceAdminScreenUntil(this)) return false
        val root = rootInActiveWindow ?: return false
        if (root.packageName?.toString() != pkg) return false
        if (!windowTextContains(root, "מסנן")) return false

        val now = System.currentTimeMillis()
        if (now - lastAdminGuardAt < 5000) return true
        lastAdminGuardAt = now
        performGlobalAction(GLOBAL_ACTION_HOME)
        val intent = Intent(this, BlockedSiteActivity::class.java).apply {
            addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP
            )
            putExtra("blocked_domain", "הגנת ההסרה פעילה")
        }
        try { startActivity(intent) } catch (e: Exception) { }
        return true
    }

    private fun windowTextContains(root: AccessibilityNodeInfo, needle: String): Boolean {
        var found = false
        fun walk(node: AccessibilityNodeInfo?, depth: Int) {
            if (node == null || found || depth > 10) return
            val t = node.text?.toString() ?: node.contentDescription?.toString()
            if (t != null && t.contains(needle)) { found = true; return }
            for (i in 0 until node.childCount) walk(node.getChild(i), depth + 1)
        }
        walk(root, 0)
        return found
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
