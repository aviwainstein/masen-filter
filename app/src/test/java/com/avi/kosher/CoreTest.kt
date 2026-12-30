package com.avi.kosher

import org.junit.Assert.*
import org.junit.Test

class CoreTest {
    @Test fun normalize() {
        assertEquals("example.com", normalizeDomain("https://www.Example.com/path?x=1"))
        assertEquals("sub.example.co.il", normalizeDomain("sub.example.co.il:8080"))
        assertNull(normalizeDomain("not a domain"))
        assertNull(normalizeDomain("localhost"))
        assertNull(normalizeDomain(""))
    }

    @Test fun suffixMatch() {
        val set = setOf("example.com", "bad-site.org")
        assertTrue(domainMatches("example.com", set))
        assertTrue(domainMatches("www.example.com", set))
        assertTrue(domainMatches("a.b.example.com", set))
        assertFalse(domainMatches("notexample.com", set))
        assertFalse(domainMatches("example.com.evil.com", set))
        assertFalse(domainMatches("other.org", set))
    }

    private fun dnsQuery(domain: String): ByteArray {
        val out = mutableListOf<Byte>()
        out.addAll(listOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00).map { it.toByte() })
        for (label in domain.split('.')) {
            out.add(label.length.toByte())
            label.forEach { out.add(it.code.toByte()) }
        }
        out.add(0)
        out.addAll(listOf(0x00, 0x01, 0x00, 0x01).map { it.toByte() })
        return out.toByteArray()
    }

    @Test fun dnsParseAndNxdomain() {
        val q = dnsQuery("www.example.com")
        assertEquals("www.example.com", Dns.queryDomain(q))
        val resp = Dns.nxdomainResponse(q)
        assertEquals(0x81.toByte(), resp[2])
        assertEquals(0x83.toByte(), resp[3])
        assertEquals("www.example.com", Dns.queryDomain(resp))
    }

    @Test fun ipv4PacketRoundTrip() {
        val payload = dnsQuery("example.com")
        // Build a client->server packet manually: 10.0.0.2:12345 -> 10.0.0.1:53
        val total = 20 + 8 + payload.size
        val pkt = ByteArray(total)
        pkt[0] = 0x45
        pkt[2] = (total ushr 8).toByte(); pkt[3] = total.toByte()
        pkt[8] = 64; pkt[9] = 17
        byteArrayOf(10, 0, 0, 2).copyInto(pkt, 12)
        byteArrayOf(10, 0, 0, 1).copyInto(pkt, 16)
        pkt[20] = (12345 ushr 8).toByte(); pkt[21] = 12345.toByte()
        pkt[22] = 0; pkt[23] = 53
        val udpLen = 8 + payload.size
        pkt[24] = (udpLen ushr 8).toByte(); pkt[25] = udpLen.toByte()
        payload.copyInto(pkt, 28)

        val parsed = IpUdpPacket.parse(pkt, pkt.size)!!
        assertEquals(53, parsed.dstPort)
        assertEquals(12345, parsed.srcPort)
        assertEquals("example.com", Dns.queryDomain(parsed.payload))

        val reply = parsed.buildReply(Dns.nxdomainResponse(parsed.payload))
        val reparsed = IpUdpPacket.parse(reply, reply.size)!!
        assertEquals(53, reparsed.srcPort)
        assertEquals(12345, reparsed.dstPort)
        assertArrayEquals(byteArrayOf(10, 0, 0, 1), reparsed.srcAddr)
        assertArrayEquals(byteArrayOf(10, 0, 0, 2), reparsed.dstAddr)
    }

    @Test fun safeSearchMapping() {
        assertEquals("forcesafesearch.google.com", SafeSearch.targetFor("www.google.com"))
        assertEquals("forcesafesearch.google.com", SafeSearch.targetFor("www.google.co.il"))
        assertEquals("forcesafesearch.google.com", SafeSearch.targetFor("google.com"))
        assertEquals("strict.bing.com", SafeSearch.targetFor("www.bing.com"))
        assertEquals("safe.duckduckgo.com", SafeSearch.targetFor("duckduckgo.com"))
        assertEquals("restrict.youtube.com", SafeSearch.targetFor("m.youtube.com"))
        assertNull(SafeSearch.targetFor("mail.google.com"))
        assertNull(SafeSearch.targetFor("example.com"))
        assertNull(SafeSearch.targetFor("www.google.com.evil.com"))
    }

    @Test fun aResponseRoundTrip() {
        val q = dnsQuery("www.google.com")
        assertEquals(1, Dns.queryType(q))
        val resp = Dns.aResponse(q, listOf("216.239.38.120", "216.239.38.119"))
        assertEquals(listOf("216.239.38.120", "216.239.38.119"), Dns.parseARecords(resp))
        assertEquals("www.google.com", Dns.queryDomain(resp))
        val empty = Dns.emptyResponse(q)
        assertEquals(0x80.toByte(), empty[3])
        assertTrue(Dns.parseARecords(empty).isEmpty())
        val built = Dns.buildAQuery("strict.bing.com")
        assertEquals("strict.bing.com", Dns.queryDomain(built))
        assertEquals(1, Dns.queryType(built))
    }

    @Test fun adminChangeValidation() {
        // Username-only change (empty new password keeps current)
        assertNull(validateAdminChange("avi", "avi2", "", ""))
        // Password-only change
        assertNull(validateAdminChange("avi", "avi", "newpass", "newpass"))
        // Both changed
        assertNull(validateAdminChange("avi", "avi2", "newpass", "newpass"))
        // Errors
        assertNotNull(validateAdminChange("avi", "  ", "", ""))
        assertNotNull(validateAdminChange("avi", "avi", "abc", "abc"))
        assertNotNull(validateAdminChange("avi", "avi", "newpass", "other"))
        assertNotNull(validateAdminChange("avi", "avi", "", "something"))
        assertNotNull(validateAdminChange("avi", "avi", "", ""))
    }

    @Test fun recoveryCodeFormat() {
        val code = generateRecoveryCode()
        // 4 groups of 5? No: 5 groups of 4, dash separated, 24 chars total.
        assertEquals(24, code.length)
        assertEquals(5, code.split('-').size)
        assertTrue(code.split('-').all { it.length == 4 })
        assertTrue(isValidRecoveryFormat(code))
        // Entry format does not matter: lowercase, spaces, no dashes.
        assertTrue(isValidRecoveryFormat(code.lowercase().replace("-", " ")))
        assertEquals(
            normalizeRecoveryCode(code),
            normalizeRecoveryCode(code.lowercase().replace("-", ""))
        )
        assertEquals(20, normalizeRecoveryCode(code).length)
        // Ambiguous characters are never generated and are rejected.
        assertFalse(code.any { it in "0O1I" })
        assertFalse(isValidRecoveryFormat("0O1I-0O1I-0O1I-0O1I-0O1I"))
        assertFalse(isValidRecoveryFormat("SHORT"))
        assertFalse(isValidRecoveryFormat(""))
        // Two generated codes differ (100-bit space).
        assertNotEquals(generateRecoveryCode(), generateRecoveryCode())
    }

    @Test fun recoveryCooldown() {
        assertEquals(0L, recoveryCooldownRemainingMs(1000L, 0L))
        assertEquals(0L, recoveryCooldownRemainingMs(1000L, 1000L))
        assertEquals(500L, recoveryCooldownRemainingMs(1000L, 1500L))
        assertEquals(RECOVERY_LOCK_MS, recoveryCooldownRemainingMs(0L, RECOVERY_LOCK_MS))
    }

    @Test fun updateManifestParsing() {
        val sha = "a".repeat(64)
        val json = """
            {
              "versionCode": 9,
              "versionName": "1.7",
              "apkUrl": "https://example.com/kosher.apk",
              "sha256": "$sha",
              "notes": "תיקון אבטחה",
              "minSupportedVersionCode": 8,
              "security": true
            }
        """.trimIndent()
        val m = parseUpdateManifest(json)!!
        assertEquals(9, m.versionCode)
        assertEquals("1.7", m.versionName)
        assertEquals(sha, m.sha256)
        assertTrue(m.security)
        assertTrue(isUpdateAvailable(m, 8))
        assertFalse(isUpdateAvailable(m, 9))
        assertTrue(isBelowMinSupported(m, 7))
        assertFalse(isBelowMinSupported(m, 8))
        // Optional fields default safely.
        val minimal = parseUpdateManifest(
            """{"versionCode":9,"versionName":"1.7","apkUrl":"https://example.com/a.apk","sha256":"$sha"}"""
        )!!
        assertFalse(minimal.security)
        assertEquals(0, minimal.minSupportedVersionCode)
        assertFalse(isBelowMinSupported(minimal, 1))
    }

    @Test fun updateManifestRejectsUnsafe() {
        val sha = "b".repeat(64)
        // Plain HTTP APK is refused.
        assertNull(parseUpdateManifest(
            """{"versionCode":9,"versionName":"1.7","apkUrl":"http://example.com/a.apk","sha256":"$sha"}"""
        ))
        // Missing/short hash is refused.
        assertNull(parseUpdateManifest(
            """{"versionCode":9,"versionName":"1.7","apkUrl":"https://example.com/a.apk","sha256":"abc"}"""
        ))
        assertNull(parseUpdateManifest(
            """{"versionCode":9,"versionName":"1.7","apkUrl":"https://example.com/a.apk"}"""
        ))
        // Garbage and non-positive versions are refused.
        assertNull(parseUpdateManifest("not json"))
        assertNull(parseUpdateManifest(
            """{"versionCode":0,"versionName":"1.7","apkUrl":"https://example.com/a.apk","sha256":"$sha"}"""
        ))
        assertTrue(isHttpsUrl("https://raw.githubusercontent.com/a/b/main/update.json"))
        assertFalse(isHttpsUrl("http://example.com/update.json"))
        assertFalse(isHttpsUrl("example.com/update.json"))
        assertFalse(isHttpsUrl(""))
    }

    @Test fun updateHashAndSchedule() {
        // Well-known SHA-256 of "abc".
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            sha256Hex("abc".toByteArray())
        )
        val day = UpdateConfig.CHECK_INTERVAL_MS
        assertTrue(isUpdateCheckDue(1_000_000L, 0L))
        assertFalse(isUpdateCheckDue(1_000_000L + day - 1, 1_000_000L))
        assertTrue(isUpdateCheckDue(1_000_000L + day, 1_000_000L))
    }

    @Test fun settingsGuardDetection() {
        val settings = "com.android.settings"
        // App info for Kosher with uninstall/force-stop: protected.
        assertTrue(isProtectedSettingsScreen(
            settings,
            "com.android.settings.applications.InstalledAppDetails",
            listOf("Kosher", "הסר התקנה", "כיבוי כוח", "אחסון")
        ))
        // Device Admin deactivation for Kosher: protected.
        assertTrue(isProtectedSettingsScreen(
            settings,
            "com.android.settings.DeviceAdminAdd",
            listOf("Kosher — הגנת הסרה", "בטל")
        ))
        // Accessibility screen naming Kosher: protected.
        assertTrue(isProtectedSettingsScreen(
            settings,
            "com.android.settings.accessibility.AccessibilitySettings",
            listOf("נגישות", "Kosher", "מופעל")
        ))
        // VPN screen naming Kosher: protected.
        assertTrue(isProtectedSettingsScreen(
            settings,
            "com.android.settings.vpn2.VpnSettings",
            listOf("VPN", "Kosher", "מחובר")
        ))
        // Usage access naming Kosher: protected.
        assertTrue(isProtectedSettingsScreen(
            settings,
            "com.android.settings.applications.UsageAccessSettings",
            listOf("גישה לנתוני שימוש", "Kosher")
        ))
        // Battery optimization naming Kosher: protected.
        assertTrue(isProtectedSettingsScreen(
            settings,
            "com.android.settings.fuelgauge.BatterySaverSettings",
            listOf("אופטימיזציית סוללה", "Kosher")
        ))
        // Private DNS dedicated screen: protected even without app name.
        assertTrue(isProtectedSettingsScreen(
            settings,
            "com.android.settings.network.PrivateDnsSettings",
            listOf("DNS פרטי", "כבוי", "אוטומטי")
        ))
        // MIUI autostart naming Kosher: protected.
        assertTrue(isProtectedSettingsScreen(
            "com.miui.securitycenter",
            "com.miui.permcenter.autostart.AutoStartManagementActivity",
            listOf("הפעלה אוטומטית", "Kosher")
        ))
        // Negatives: normal settings navigation stays open.
        assertFalse(isProtectedSettingsScreen(
            settings,
            "com.android.settings.wifi.WifiSettings",
            listOf("Wi-Fi", "מחובר לרשת הביתית")
        ))
        assertFalse(isProtectedSettingsScreen(
            settings,
            "com.android.settings.display.DisplaySettings",
            listOf("תצוגה", "בהירות")
        ))
        // Another app's info screen is not ours to guard.
        assertFalse(isProtectedSettingsScreen(
            settings,
            "com.android.settings.applications.InstalledAppDetails",
            listOf("WhatsApp", "הסר התקנה", "כיבוי כוח")
        ))
        // Network list merely mentioning Private DNS entry: not blocked.
        assertFalse(isProtectedSettingsScreen(
            settings,
            "com.android.settings.network.NetworkDashboardFragment",
            listOf("רשת ואינטרנט", "DNS פרטי", "כבוי")
        ))
        // Non-settings packages never match.
        assertFalse(isProtectedSettingsScreen(
            "com.android.chrome",
            "org.chromium.chrome.browser.ChromeTabbedActivity",
            listOf("Kosher", "הסר התקנה")
        ))
        // v1.9: the MIUI app drawer lists the "Kosher" label next to other
        // apps; it is a launcher, never a protected settings screen.
        assertFalse(isProtectedSettingsScreen(
            "com.miui.home",
            "com.miui.home.launcher.Launcher",
            listOf("Kosher", "VPN", "נגישות", "אחסון", "הסר התקנה")
        ))
        assertFalse(isSettingsPackage("com.miui.home"))
        assertTrue(isLauncherPackage("com.miui.home"))
        assertTrue(isLauncherPackage("com.google.android.apps.nexuslauncher"))
        // Other MIUI/Xiaomi system apps are not settings by prefix alone.
        assertFalse(isSettingsPackage("com.miui.gallery"))
        assertFalse(isSettingsPackage("com.xiaomi.market"))
        // Real MIUI security screens stay guarded.
        assertTrue(isSettingsPackage("com.miui.securitycenter"))
    }

    @Test fun searchQueryExtraction() {
        assertEquals("פורנו", extractSearchQuery(
            "https://www.google.com/search?q=%D7%A4%D7%95%D7%A8%D7%A0%D7%95"))
        assertEquals("bikini beach", extractSearchQuery(
            "google.com/search?q=bikini+beach&tbm=isch"))
        assertEquals("test query", extractSearchQuery(
            "https://www.bing.com/search?q=test+query"))
        assertEquals("hello", extractSearchQuery(
            "https://duckduckgo.com/?q=hello&ia=images"))
        assertEquals("video term", extractSearchQuery(
            "https://www.youtube.com/results?search_query=video+term"))
        assertEquals("מילות חיפוש", extractSearchQuery("מילות חיפוש"))
        assertNull(extractSearchQuery("https://www.google.com/"))
        assertNull(extractSearchQuery("example.com"))
        assertNull(extractSearchQuery(""))
        assertNull(extractSearchQuery(null))
    }

    @Test fun visualTabDetection() {
        assertTrue(isVisualSearchUrl("google.com/search?q=x&tbm=isch"))
        assertTrue(isVisualSearchUrl("google.com/search?q=x&tbm=vid"))
        assertTrue(isVisualSearchUrl("google.com/search?q=x&udm=2"))
        assertTrue(isVisualSearchUrl("google.com/search?q=x&udm=7"))
        assertTrue(isVisualSearchUrl("duckduckgo.com/?q=x&ia=images"))
        assertTrue(isVisualSearchUrl("duckduckgo.com/?q=x&ia=videos"))
        assertTrue(isVisualSearchUrl("bing.com/images/search?q=x"))
        assertTrue(isVisualSearchUrl("bing.com/videos/search?q=x"))
        assertFalse(isVisualSearchUrl("google.com/search?q=x"))
        assertFalse(isVisualSearchUrl("google.com/search?q=images"))
        assertFalse(isVisualSearchUrl(null))
        assertTrue(isVisualTabLabel("תמונות"))
        assertTrue(isVisualTabLabel("סרטונים"))
        assertTrue(isVisualTabLabel("Images"))
        assertFalse(isVisualTabLabel("הכול"))
        assertFalse(isVisualTabLabel("חדשות"))
    }

    @Test fun wordMatchingBoundariesAndNormalization() {
        val explicit = listOf("sex", "פורנו", "סרטי סקס", "جنس", "porn")
        assertTrue(queryMatchesWords("sex video", explicit))
        assertTrue(queryMatchesWords("SEX", explicit))
        assertFalse(queryMatchesWords("Sussex travel", explicit))
        assertFalse(queryMatchesWords("sextant navigation", explicit))
        assertTrue(queryMatchesWords("הפורנו", explicit)) // Hebrew prefix
        assertTrue(queryMatchesWords("לפורנו", explicit))
        assertTrue(queryMatchesWords("סרטי סקס חדשים", explicit))
        assertTrue(queryMatchesWords("p0rn", explicit)) // leetspeak
        // Arabic with diacritics / letter variants normalizes.
        assertTrue(queryMatchesWords("جِنْس", explicit))
        // Hebrew final-letter normalization.
        assertTrue(queryMatchesWords("סרטי סקס", listOf("סרטי סקס")))
        assertFalse(queryMatchesWords("חדשות היום", explicit))
        assertFalse(queryMatchesWords("", explicit))
    }

    @Test fun searchDecisionLogic() {
        val explicit = listOf("פורנו", "porn")
        val ambiguous = listOf("בגד ים", "bikini", "מסאז")
        // Explicit blocked everywhere.
        assertEquals(SearchDecision.EXPLICIT_WORD, evaluateSearch(
            "פורנו", false, explicit, ambiguous, true, true))
        assertEquals(SearchDecision.EXPLICIT_WORD, evaluateSearch(
            "porn", true, explicit, ambiguous, true, true))
        // Ambiguous allowed in regular search, blocked on images/videos.
        assertEquals(SearchDecision.ALLOWED, evaluateSearch(
            "בגד ים לילדים", false, explicit, ambiguous, true, true))
        assertEquals(SearchDecision.VISUAL_AMBIGUOUS, evaluateSearch(
            "בגד ים", true, explicit, ambiguous, true, true))
        assertEquals(SearchDecision.VISUAL_AMBIGUOUS, evaluateSearch(
            "bikini", true, explicit, ambiguous, true, true))
        // Switches off means allowed.
        assertEquals(SearchDecision.ALLOWED, evaluateSearch(
            "פורנו", false, explicit, ambiguous, false, true))
        assertEquals(SearchDecision.ALLOWED, evaluateSearch(
            "bikini", true, explicit, ambiguous, true, false))
        assertEquals(SearchDecision.ALLOWED, evaluateSearch(
            null, true, explicit, ambiguous, true, true))
    }

    @Test fun extractDomainFromAddressBar() {
        assertEquals("example.com", extractDomainFromAddressBar("https://www.example.com/page"))
        assertEquals("sub.example.co.il", extractDomainFromAddressBar("sub.example.co.il/path"))
        assertNull(extractDomainFromAddressBar("חיפוש כלשהו עם רווחים"))
        assertNull(extractDomainFromAddressBar(""))
        assertNull(extractDomainFromAddressBar(null))
    }
}
