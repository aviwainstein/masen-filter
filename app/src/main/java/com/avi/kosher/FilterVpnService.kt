package com.avi.kosher

import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.Executors
import kotlin.concurrent.thread

class FilterVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    @Volatile private var running = false
    private val executor = Executors.newCachedThreadPool()
    private lateinit var lists: BlockLists
    private var lastBlockedLaunch = 0L
    /** True only when the admin deliberately stopped filtering from the app. */
    @Volatile private var intentionalStop = false
    private val safeSearchCache = mutableMapOf<String, Pair<Long, List<String>>>()

    override fun onCreate() {
        super.onCreate()
        lists = BlockLists(this)
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL, "סינון תוכן", NotificationManager.IMPORTANCE_LOW)
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopFilter()
            return START_NOT_STICKY
        }
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(
                    NOTIF_ID, buildNotification(),
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else {
                startForeground(NOTIF_ID, buildNotification())
            }
        } catch (e: Exception) {
            failStart("שגיאה בהפעלת שירות החזית", e)
            return START_NOT_STICKY
        }
        if (!running) startFilter()
        return START_STICKY
    }

    private fun buildNotification(): Notification {
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL)
            .setContentTitle("Kosher — סינון תוכן פעיל")
            .setContentText("הסינון פועל ברקע")
            .setSmallIcon(R.drawable.ic_stat_filter)
            .setContentIntent(open)
            .setOngoing(true)
            .build()
    }

    private fun failStart(message: String, e: Exception? = null) {
        val detail = if (e != null) " (${e.javaClass.simpleName}: ${e.message})" else ""
        Prefs.setLastError(this, message + detail)
        Prefs.setFilterOn(this, false)
        running = false
        isRunning = false
        try { tun?.close() } catch (ignored: Exception) { }
        tun = null
        try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (ignored: Exception) { }
        stopSelf()
    }

    private fun startFilter() {
      try {
        val builder = Builder()
            .setSession("Kosher")
            .addAddress("10.0.0.2", 32)
            .addDnsServer("10.0.0.1")
            .addRoute("10.0.0.1", 32)
            .setMtu(1500)
        try {
            builder.addAddress("fd00:1::2", 128)
            builder.addDnsServer("fd00:1::1")
            builder.addRoute("fd00:1::1", 128)
        } catch (e: Exception) { /* IPv6 optional */ }
        // Don't filter our own traffic
        try { builder.addDisallowedApplication(packageName) } catch (e: Exception) { }

        tun = builder.establish()
        if (tun == null) {
            failStart("הפעלת ה־VPN נכשלה: המערכת לא אישרה את החיבור. בדוק שלא פועל VPN אחר ונסה שוב")
            return
        }
        running = true
        isRunning = true
        intentionalStop = false
        Prefs.clearLastError(this)
        Prefs.setFilterOn(this, true)
        FallAlert.clear(this)
        scheduleWatchdog(this)
        thread(name = "dns-loop", isDaemon = true) { dnsLoop() }
        thread(name = "app-watch", isDaemon = true) { appWatchLoop() }
      } catch (e: Exception) {
        failStart("שגיאה בהפעלת הסינון", e)
      }
    }

    private fun stopFilter() {
        intentionalStop = true
        running = false
        isRunning = false
        Prefs.setFilterOn(this, false)
        cancelWatchdog(this)
        FallAlert.clear(this)
        try { tun?.close() } catch (e: Exception) { }
        tun = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        // VPN disabled from system settings (or another VPN took over).
        // Keep filter_on=true: that is the desired state, so the watchdog
        // and the fall alert know filtering was supposed to be running.
        Prefs.setLastError(this, "ה־VPN כובה מהגדרות המערכת")
        running = false
        isRunning = false
        try { tun?.close() } catch (e: Exception) { }
        tun = null
        FallAlert.notifyFilterStopped(this, "ה־VPN כובה מהגדרות המערכת והסינון לא פעיל.")
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        val wasRunning = running
        running = false
        isRunning = false
        try { tun?.close() } catch (e: Exception) { }
        if (wasRunning && !intentionalStop && Prefs.isFilterOn(this)) {
            FallAlert.notifyFilterStopped(this, "שירות הסינון הופסק במפתיע.")
        }
        super.onDestroy()
    }

    // ---------- DNS filtering ----------

    private fun dnsLoop() {
        val fd = tun ?: return
        val input = FileInputStream(fd.fileDescriptor)
        val output = FileOutputStream(fd.fileDescriptor)
        val buffer = ByteArray(32767)
        while (running) {
            val len = try { input.read(buffer) } catch (e: Exception) { break }
            if (len <= 0) continue
            val packetBytes = buffer.copyOf(len)
            executor.execute { handlePacket(packetBytes, len, output) }
        }
        if (running && !intentionalStop) {
            // Tunnel read died while filtering was supposed to be on.
            running = false
            isRunning = false
            Prefs.setLastError(this, "חיבור ה־VPN נקטע")
            FallAlert.notifyFilterStopped(this, "חיבור ה־VPN נקטע והסינון לא פעיל.")
        }
    }

    private fun handlePacket(bytes: ByteArray, len: Int, output: FileOutputStream) {
        val packet = IpUdpPacket.parse(bytes, len) ?: return
        if (packet.dstPort != 53) return
        val domain = Dns.queryDomain(packet.payload)
        if (domain != null && lists.isBlocked(domain)) {
            writePacket(output, packet.buildReply(Dns.nxdomainResponse(packet.payload)))
            return
        }
        // Forced SafeSearch: answer search-engine domains with the restricted endpoint.
        if (domain != null && Prefs.safeSearch(this) &&
            !domainMatches(domain, Prefs.whitelist(this))
        ) {
            val target = SafeSearch.targetFor(domain)
            if (target != null) {
                when (Dns.queryType(packet.payload)) {
                    1 -> { // A
                        val ips = resolveSafeTarget(target)
                        if (ips.isNotEmpty()) {
                            writePacket(output, packet.buildReply(Dns.aResponse(packet.payload, ips)))
                            return
                        }
                    }
                    28, 65 -> { // AAAA / HTTPS: empty answer so IPv6/SVCB cannot bypass
                        writePacket(output, packet.buildReply(Dns.emptyResponse(packet.payload)))
                        return
                    }
                }
            }
        }
        // Forward allowed query to a real resolver over a protected socket
        try {
            DatagramSocket().use { socket ->
                protect(socket)
                socket.soTimeout = 5000
                val server = InetAddress.getByName("8.8.8.8")
                socket.send(DatagramPacket(packet.payload, packet.payload.size, server, 53))
                val buf = ByteArray(4096)
                val resp = DatagramPacket(buf, buf.size)
                socket.receive(resp)
                val payload = buf.copyOf(resp.length)
                writePacket(output, packet.buildReply(payload))
            }
        } catch (e: Exception) {
            // On upstream failure, answer NXDOMAIN so apps fail fast instead of hanging
            try { writePacket(output, packet.buildReply(Dns.nxdomainResponse(packet.payload))) }
            catch (ignored: Exception) { }
        }
    }

    /** Resolve a SafeSearch endpoint via upstream DNS (protected socket), cached 1h. */
    private fun resolveSafeTarget(target: String): List<String> {
        val now = System.currentTimeMillis()
        synchronized(safeSearchCache) {
            safeSearchCache[target]?.let { (ts, ips) ->
                if (now - ts < 3_600_000 && ips.isNotEmpty()) return ips
            }
        }
        var ips: List<String> = emptyList()
        try {
            DatagramSocket().use { socket ->
                protect(socket)
                socket.soTimeout = 4000
                val query = Dns.buildAQuery(target)
                socket.send(DatagramPacket(query, query.size, InetAddress.getByName("8.8.8.8"), 53))
                val buf = ByteArray(4096)
                val resp = DatagramPacket(buf, buf.size)
                socket.receive(resp)
                ips = Dns.parseARecords(buf.copyOf(resp.length))
            }
        } catch (e: Exception) { /* fall through to fallback */ }
        if (ips.isEmpty()) ips = SafeSearch.fallbackIps[target] ?: emptyList()
        if (ips.isNotEmpty()) synchronized(safeSearchCache) { safeSearchCache[target] = now to ips }
        return ips
    }

    private fun writePacket(output: FileOutputStream, data: ByteArray) {
        synchronized(output) {
            try { output.write(data) } catch (e: Exception) { }
        }
    }

    // ---------- App blocking ----------

    private fun appWatchLoop() {
        while (running) {
            try {
                val blocked = Prefs.blockedApps(this)
                if (blocked.isNotEmpty()) {
                    val fg = foregroundPackage()
                    if (fg != null && fg != packageName && blocked.contains(fg)) {
                        val now = System.currentTimeMillis()
                        if (now - lastBlockedLaunch > 1500) {
                            lastBlockedLaunch = now
                            val intent = Intent(this, BlockedActivity::class.java).apply {
                                addFlags(
                                    Intent.FLAG_ACTIVITY_NEW_TASK or
                                        Intent.FLAG_ACTIVITY_CLEAR_TOP or
                                        Intent.FLAG_ACTIVITY_SINGLE_TOP
                                )
                                putExtra("blocked_pkg", fg)
                            }
                            startActivity(intent)
                        }
                    }
                }
            } catch (e: Exception) { }
            try { Thread.sleep(1000) } catch (e: InterruptedException) { break }
        }
    }

    private fun foregroundPackage(): String? {
        val usm = getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
        val end = System.currentTimeMillis()
        val events = usm.queryEvents(end - 10_000, end)
        val event = UsageEvents.Event()
        var last: String? = null
        while (events.hasNextEvent()) {
            events.getNextEvent(event)
            if (event.eventType == UsageEvents.Event.ACTIVITY_RESUMED ||
                event.eventType == UsageEvents.Event.MOVE_TO_FOREGROUND
            ) {
                last = event.packageName
            }
        }
        return last
    }

    companion object {
        /** True only while the TUN interface is actually established. */
        @Volatile var isRunning: Boolean = false
        private const val CHANNEL = "kosher_filter"
        private const val NOTIF_ID = 1
        const val ACTION_STOP = "com.avi.kosher.STOP"

        fun start(ctx: Context) {
            val intent = Intent(ctx, FilterVpnService::class.java)
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) ctx.startForegroundService(intent)
                else ctx.startService(intent)
            } catch (e: Exception) {
                Prefs.setLastError(ctx, "שגיאה בהפעלת שירות הסינון (${e.javaClass.simpleName}: ${e.message})")
                Prefs.setFilterOn(ctx, false)
            }
        }

        fun stop(ctx: Context) {
            val intent = Intent(ctx, FilterVpnService::class.java).setAction(ACTION_STOP)
            ctx.startService(intent)
        }

        private fun watchdogPendingIntent(ctx: Context): PendingIntent =
            PendingIntent.getBroadcast(
                ctx, 7, Intent(ctx, FilterWatchReceiver::class.java),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )

        /** Light periodic check that filtering is still alive. */
        fun scheduleWatchdog(ctx: Context) {
            try {
                val am = ctx.getSystemService(Context.ALARM_SERVICE) as AlarmManager
                am.setInexactRepeating(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    SystemClock.elapsedRealtime() + WATCHDOG_INTERVAL_MS,
                    WATCHDOG_INTERVAL_MS,
                    watchdogPendingIntent(ctx)
                )
            } catch (e: Exception) { /* watchdog is best-effort */ }
        }

        fun cancelWatchdog(ctx: Context) {
            try {
                val am = ctx.getSystemService(Context.ALARM_SERVICE) as AlarmManager
                am.cancel(watchdogPendingIntent(ctx))
            } catch (e: Exception) { }
        }

        private const val WATCHDOG_INTERVAL_MS = 15 * 60 * 1000L
    }
}
