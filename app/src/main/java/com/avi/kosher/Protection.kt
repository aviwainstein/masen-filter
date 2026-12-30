package com.avi.kosher

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.PowerManager
import android.widget.Toast

/**
 * Uninstall protection via Device Admin. While active, Android refuses to
 * uninstall the app until the admin is deactivated. Policies are minimal:
 * no wipe, no password rules — the receiver exists only so uninstall is
 * blocked. Honest limits (also stated in the UI): anyone holding the phone
 * can deactivate the admin in system settings, and a factory reset bypasses
 * it entirely.
 */
class KosherDeviceAdminReceiver : DeviceAdminReceiver() {
    override fun onEnabled(context: Context, intent: Intent) {
        Toast.makeText(context, "הגנת ההסרה הופעלה", Toast.LENGTH_SHORT).show()
    }

    override fun onDisabled(context: Context, intent: Intent) {
        Toast.makeText(context, "הגנת ההסרה כובתה", Toast.LENGTH_SHORT).show()
    }

    override fun onDisableRequested(context: Context, intent: Intent): CharSequence =
        "ביטול הגנת ההסרה יאפשר להסיר את אפליקציית Kosher מהמכשיר. " +
            "אם אינך מנהל המכשיר, אל תמשיך."
}

object DeviceAdmin {
    fun component(ctx: Context) = ComponentName(ctx, KosherDeviceAdminReceiver::class.java)

    fun isActive(ctx: Context): Boolean {
        val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        return dpm.isAdminActive(component(ctx))
    }

    /** System screen asking the user to activate uninstall protection. */
    fun enableIntent(ctx: Context): Intent =
        Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN).apply {
            putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, component(ctx))
            putExtra(
                DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                "הגנת הסרה: לא יהיה אפשר להסיר את Kosher בלי לבטל קודם את ההגנה. " +
                    "ודא ששמרת את קוד שחזור המנהל מחוץ לטלפון."
            )
        }

    /** Deactivate from inside the app. Caller must require admin login first. */
    fun disable(ctx: Context) {
        val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        dpm.removeActiveAdmin(component(ctx))
    }
}

object BatteryExemption {
    fun isExempt(ctx: Context): Boolean {
        val pm = ctx.getSystemService(Context.POWER_SERVICE) as PowerManager
        return pm.isIgnoringBatteryOptimizations(ctx.packageName)
    }

    fun isXiaomiFamily(): Boolean {
        val m = (Build.MANUFACTURER + " " + Build.BRAND).lowercase()
        return m.contains("xiaomi") || m.contains("redmi") || m.contains("poco")
    }
}

/**
 * "הסינון הופסק" alert when filtering should be on but the VPN died
 * (revoked in settings, killed by the system, tunnel broke). Rate limited
 * so a flapping service cannot spam notifications.
 */
object FallAlert {
    private const val CHANNEL = "kosher_fall_alert"
    private const val NOTIF_ID = 2
    private const val COOLDOWN_MS = 30 * 60 * 1000L

    fun notifyFilterStopped(ctx: Context, reason: String) {
        if (!Prefs.isFilterOn(ctx)) return
        val now = System.currentTimeMillis()
        if (now - Prefs.lastFallNotificationAt(ctx) < COOLDOWN_MS) return
        Prefs.setLastFallNotificationAt(ctx, now)

        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, "התראות סינון", NotificationManager.IMPORTANCE_HIGH)
                .apply { description = "התראה כשהסינון מפסיק לפעול במפתיע" }
        )
        val openApp = PendingIntent.getActivity(
            ctx, 1,
            Intent(ctx, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notification = Notification.Builder(ctx, CHANNEL)
            .setContentTitle("הסינון הופסק ⚠️")
            .setContentText(reason)
            .setStyle(Notification.BigTextStyle().bigText(
                "$reason\nלחץ כדי לפתוח את Kosher ולהפעיל את הסינון מחדש."
            ))
            .setSmallIcon(R.drawable.ic_stat_filter)
            .setContentIntent(openApp)
            .addAction(
                Notification.Action.Builder(null, "הפעל מחדש", openApp).build()
            )
            .setAutoCancel(true)
            .build()
        try { nm.notify(NOTIF_ID, notification) } catch (e: Exception) { /* no permission */ }
    }

    fun clear(ctx: Context) {
        try {
            ctx.getSystemService(NotificationManager::class.java).cancel(NOTIF_ID)
        } catch (e: Exception) { }
    }
}
