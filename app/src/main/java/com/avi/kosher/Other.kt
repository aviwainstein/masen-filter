package com.avi.kosher

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle

class BlockedActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pkg = intent.getStringExtra("blocked_pkg") ?: ""
        val label = try {
            packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
        } catch (e: Exception) { pkg }
        setContentView(
            blockedLayout(
                this,
                heading = "אפליקציה זו חסומה",
                sub = "האפליקציה נחסמה על ידי הגדרות הסינון של מנהל המכשיר.",
                detail = label.ifBlank { null }
            ) { goHome(this) }
        )
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() = goHome(this)
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED) {
            Updater.scheduleDailyCheck(context)
            if (Prefs.isFilterOn(context)) {
                if (VpnService.prepare(context) == null) {
                    // VPN permission persists; restart filtering after reboot.
                    FilterVpnService.start(context)
                } else {
                    // Permission was revoked: filtering cannot restart alone.
                    FallAlert.notifyFilterStopped(
                        context, "אחרי הפעלה מחדש הסינון לא חזר לפעול כי אישור ה־VPN בוטל."
                    )
                }
            }
        }
    }
}

/**
 * Periodic watchdog (every ~15 minutes while filtering is on): if the VPN
 * died — killed by aggressive battery management, for example — try to
 * restart it when VPN permission still exists, and alert the user either way.
 */
class FilterWatchReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (!Prefs.isFilterOn(context)) return
        if (FilterVpnService.isRunning) return
        if (VpnService.prepare(context) == null) {
            FilterVpnService.start(context)
            FallAlert.notifyFilterStopped(
                context, "הסינון נפל והופעל מחדש אוטומטית. אם זה חוזר, אשר פטור מאופטימיזציית סוללה במסך ההרשאות."
            )
        } else {
            FallAlert.notifyFilterStopped(
                context, "הסינון לא פעיל ואישור ה־VPN בוטל, לכן אי אפשר להפעיל אותו מחדש אוטומטית."
            )
        }
    }
}
