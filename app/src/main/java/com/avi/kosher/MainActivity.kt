package com.avi.kosher

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.app.AppOpsManager
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.net.VpnService
import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.os.Process
import android.provider.Settings
import android.text.InputType
import android.view.View
import android.widget.*

class MainActivity : Activity() {

    private lateinit var root: LinearLayout
    private var pendingStart = false
    /** True while a system screen we opened (VPN approval / settings) is in front. */
    private var expectingSystemScreen = false
    private var showRecoveryForm = false
    private var updateStatus: String? = null
    private var pendingUpdate: UpdateManifest? = null
    private var updateBusy = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val scroll = ScrollView(this)
        root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 48, 48, 48)
        }
        scroll.addView(root)
        setContentView(scroll)
        render()
        // Light update machinery: a daily background check, plus one check
        // on open if the last one was over a day ago. Silent unless a newer
        // version actually exists.
        Updater.scheduleDailyCheck(this)
        if (Prefs.adminExists(this) &&
            isUpdateCheckDue(System.currentTimeMillis(), Prefs.lastUpdateCheckAt(this))
        ) {
            checkForUpdates(manual = false)
        }
    }

    override fun onResume() {
        super.onResume()
        render()
    }

    override fun onStop() {
        super.onStop()
        // Auto-logout: leaving the app ends the admin session, so returning
        // requires logging in again. Rotation and system screens we opened
        // ourselves (VPN approval, permission settings) don't log out.
        if (isChangingConfigurations) return
        if (expectingSystemScreen) {
            expectingSystemScreen = false
            return
        }
        AdminSession.loggedIn = false
    }

    /** Local settings are editable only by a logged-in admin. */
    private fun localEditable() = AdminSession.loggedIn

    private fun openSystemScreen(intent: Intent) {
        expectingSystemScreen = true
        // If the admin opened this system screen, keep the settings-guard
        // allow-window open so the guard does not block the admin's own
        // legitimate change. Non-admin taps do not open the window.
        if (AdminSession.loggedIn) Prefs.openSettingsGuardWindow(this)
        startActivity(intent)
    }

    private fun title(text: String, size: Float = 22f) = TextView(this).apply {
        this.text = text; textSize = size
        setPadding(0, 36, 0, 12)
    }

    private fun label(text: String) = TextView(this).apply {
        this.text = text; textSize = 15f
        setPadding(0, 8, 0, 8)
    }

    private fun render() {
        root.removeAllViews()
        root.addView(ImageView(this).apply {
            setImageResource(R.drawable.logo_kosher)
            layoutParams = LinearLayout.LayoutParams(240, 240).apply {
                gravity = android.view.Gravity.CENTER_HORIZONTAL
                topMargin = 12
            }
            contentDescription = "לוגו Kosher"
        })
        root.addView(title("Kosher — סינון תוכן", 28f))

        if (!Prefs.adminExists(this)) {
            renderCreateAdmin()
            return
        }

        val on = Prefs.isFilterOn(this)
        val actuallyRunning = FilterVpnService.isRunning
        root.addView(label(
            when {
                actuallyRunning -> "מצב הסינון: פעיל ✅ (ה־VPN מחובר, אמור להופיע אייקון מפתח למעלה)"
                on -> "מצב הסינון: הוגדר כפעיל אבל ה־VPN לא מחובר ⚠️ לחץ \"הפעל סינון\" כדי לנסות שוב"
                else -> "מצב הסינון: כבוי ⛔"
            }
        ))
        // Private DNS (DoT) bypasses the local VPN DNS filtering entirely.
        val privateDnsMode = try {
            Settings.Global.getString(contentResolver, "private_dns_mode")
        } catch (e: Exception) { null }
        if (privateDnsMode == "opportunistic" || privateDnsMode == "hostname") {
            root.addView(label(
                "⚠️ \"DNS פרטי\" דולק בטלפון ועוקף את הסינון! כבה אותו: " +
                    "הגדרות ← רשת ואינטרנט ← DNS פרטי ← כבוי."
            ))
        }
        val lastError = Prefs.lastError(this)
        if (lastError.isNotEmpty() && !actuallyRunning) {
            root.addView(label("שגיאה אחרונה: $lastError"))
        }

        if (!actuallyRunning) {
            root.addView(Button(this).apply {
                text = "הפעל סינון"
                setOnClickListener { requestStart() }
            })
        } else {
            root.addView(Button(this).apply {
                text = "כבה סינון (מנהל בלבד)"
                setOnClickListener {
                    if (AdminSession.loggedIn) {
                        FilterVpnService.stop(this@MainActivity)
                        Toast.makeText(this@MainActivity, "הסינון כובה", Toast.LENGTH_SHORT).show()
                        root.postDelayed({ render() }, 600)
                    } else {
                        toastAdminRequired()
                    }
                }
            })
        }

        // Admin login / logout
        if (AdminSession.loggedIn) {
            root.addView(label("מחובר כמנהל: ${Prefs.adminUser(this)}"))
            root.addView(Button(this).apply {
                text = "התנתק"
                setOnClickListener { AdminSession.loggedIn = false; render() }
            })
            renderChangeAdmin()
            renderRecoveryManagement()
            renderUninstallProtection()
            renderSettingsGuard()
        } else {
            renderLogin()
        }

        renderUpdates()
        renderSafeSearch()
        renderSearchWordFilter()
        renderCategories()
        renderDomainList("blacklist", "רשימה שחורה אישית",
            "אתרים שייחסמו תמיד, גם אם אינם בקטגוריה חסומה. לדוגמה: example.com")
        renderDomainList("whitelist", "רשימה לבנה",
            "אתרים שלעולם לא ייחסמו, גם אם הם בקטגוריה חסומה.")
        renderApps()
        renderPermissions()
    }

    private fun toastAdminRequired() {
        Toast.makeText(this, "נדרשת התחברות מנהל", Toast.LENGTH_SHORT).show()
    }

    private fun renderCreateAdmin() {
        root.addView(label("הפעלה ראשונה: צור חשבון מנהל. רק המנהל יוכל לשנות הגדרות או לכבות את הסינון."))
        val user = EditText(this).apply { hint = "שם משתמש" }
        val pass = EditText(this).apply {
            hint = "סיסמה (לפחות 4 תווים)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        val pass2 = EditText(this).apply {
            hint = "אימות סיסמה"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        root.addView(user); root.addView(pass); root.addView(pass2)
        root.addView(Button(this).apply {
            text = "צור חשבון מנהל"
            setOnClickListener {
                val u = user.text.toString().trim()
                val p = pass.text.toString()
                when {
                    u.isEmpty() -> Toast.makeText(this@MainActivity, "הזן שם משתמש", Toast.LENGTH_SHORT).show()
                    p.length < 4 -> Toast.makeText(this@MainActivity, "הסיסמה קצרה מדי", Toast.LENGTH_SHORT).show()
                    p != pass2.text.toString() ->
                        Toast.makeText(this@MainActivity, "הסיסמאות אינן תואמות", Toast.LENGTH_SHORT).show()
                    else -> {
                        Prefs.createAdmin(this@MainActivity, u, p)
                        AdminSession.loggedIn = true
                        Prefs.openSettingsGuardWindow(this@MainActivity)
                        val recovery = Prefs.createRecoveryCode(this@MainActivity)
                        render()
                        showRecoveryCodeDialog(recovery, firstTime = true)
                    }
                }
            }
        })
    }

    private fun renderLogin() {
        root.addView(title("כניסת מנהל"))
        val user = EditText(this).apply { hint = "שם משתמש" }
        val pass = EditText(this).apply {
            hint = "סיסמה"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        root.addView(user); root.addView(pass)
        root.addView(Button(this).apply {
            text = "התחבר"
            setOnClickListener {
                if (Prefs.verifyAdmin(this@MainActivity, user.text.toString().trim(), pass.text.toString())) {
                    AdminSession.loggedIn = true
                    Prefs.openSettingsGuardWindow(this@MainActivity)
                    Toast.makeText(this@MainActivity, "התחברת כמנהל", Toast.LENGTH_SHORT).show()
                    render()
                } else {
                    Toast.makeText(this@MainActivity, "שם משתמש או סיסמה שגויים", Toast.LENGTH_SHORT).show()
                }
            }
        })
        root.addView(label("בלי התחברות אפשר לצפות במצב בלבד."))
        root.addView(Button(this).apply {
            text = "שכחתי סיסמה — שחזור עם קוד שחזור"
            setOnClickListener { showRecoveryForm = !showRecoveryForm; render() }
        })
        if (showRecoveryForm) renderRecoveryForm()
    }

    private fun renderRecoveryForm() {
        root.addView(title("שחזור חשבון מנהל"))
        if (!Prefs.hasRecoveryCode(this)) {
            root.addView(label(
                "לא הוגדר קוד שחזור במכשיר הזה, לכן אי אפשר לשחזר את החשבון בדרך זו. " +
                    "אם אתה זוכר את הסיסמה, התחבר וצור קוד שחזור מממשק המנהל."
            ))
            return
        }
        root.addView(label(
            "הזן את קוד השחזור ששמרת מחוץ לטלפון, ובחר שם משתמש וסיסמה חדשים. " +
                "אחרי שחזור מוצלח יונפק קוד שחזור חדש והישן יתבטל."
        ))
        val code = EditText(this).apply { hint = "קוד שחזור, למשל K7PX-9QMD-2RTA-8WNB-5ZHF" }
        val newUser = EditText(this).apply { hint = "שם משתמש חדש" }
        val newPass = EditText(this).apply {
            hint = "סיסמה חדשה (לפחות 4 תווים)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        val newPass2 = EditText(this).apply {
            hint = "אימות סיסמה חדשה"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        root.addView(code); root.addView(newUser); root.addView(newPass); root.addView(newPass2)
        root.addView(Button(this).apply {
            text = "שחזר חשבון מנהל"
            setOnClickListener {
                val u = newUser.text.toString().trim()
                val np = newPass.text.toString()
                when {
                    !isValidRecoveryFormat(code.text.toString()) ->
                        Toast.makeText(this@MainActivity, "קוד השחזור אינו בפורמט תקין (20 תווים)", Toast.LENGTH_LONG).show()
                    u.isEmpty() ->
                        Toast.makeText(this@MainActivity, "הזן שם משתמש חדש", Toast.LENGTH_SHORT).show()
                    np.length < 4 ->
                        Toast.makeText(this@MainActivity, "הסיסמה החדשה קצרה מדי (לפחות 4 תווים)", Toast.LENGTH_LONG).show()
                    np != newPass2.text.toString() ->
                        Toast.makeText(this@MainActivity, "הסיסמאות החדשות אינן תואמות", Toast.LENGTH_LONG).show()
                    else -> when (val result = Prefs.resetAdminWithRecovery(
                        this@MainActivity, code.text.toString(), u, np
                    )) {
                        is Prefs.RecoveryResult.Success -> {
                            showRecoveryForm = false
                            AdminSession.loggedIn = true
                            Prefs.openSettingsGuardWindow(this@MainActivity)
                            render()
                            showRecoveryCodeDialog(result.newRecoveryCode, firstTime = false)
                        }
                        is Prefs.RecoveryResult.WrongCode ->
                            Toast.makeText(this@MainActivity, "קוד השחזור שגוי", Toast.LENGTH_LONG).show()
                        is Prefs.RecoveryResult.Locked -> {
                            val minutes = (result.remainingMs + 59_999) / 60_000
                            Toast.makeText(
                                this@MainActivity,
                                "יותר מדי ניסיונות שגויים. נסה שוב בעוד כ־$minutes דקות",
                                Toast.LENGTH_LONG
                            ).show()
                        }
                        is Prefs.RecoveryResult.NoCodeSet ->
                            Toast.makeText(this@MainActivity, "לא הוגדר קוד שחזור במכשיר", Toast.LENGTH_LONG).show()
                    }
                }
            }
        })
    }

    /** Show a recovery code exactly once, with copy button and a save-it warning. */
    private fun showRecoveryCodeDialog(code: String, firstTime: Boolean) {
        val codeView = TextView(this).apply {
            text = code
            textSize = 20f
            gravity = android.view.Gravity.CENTER
            setTextIsSelectable(true)
            setPadding(24, 24, 24, 24)
        }
        AlertDialog.Builder(this)
            .setTitle(if (firstTime) "קוד שחזור מנהל" else "קוד שחזור חדש")
            .setMessage(
                "זה קוד השחזור שלך. שמור אותו מחוץ לטלפון — על דף, במחשב או אצל אדם שאתה סומך עליו. " +
                    "הוא לא יוצג שוב. אם תשכח את סיסמת המנהל, רק הקוד הזה יאפשר לשחזר את החשבון, " +
                    "ובמיוחד אם הגנת ההסרה פעילה."
            )
            .setView(codeView)
            .setPositiveButton("שמרתי את הקוד") { d, _ -> d.dismiss() }
            .setNeutralButton("העתק קוד") { _, _ ->
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("recovery", code))
                Toast.makeText(this, "הקוד הועתק. שמור אותו במקום בטוח מחוץ לטלפון", Toast.LENGTH_LONG).show()
            }
            .setCancelable(false)
            .show()
    }

    private fun renderChangeAdmin() {
        root.addView(title("שינוי פרטי מנהל"))
        root.addView(label(
            "אפשר לשנות שם משתמש ו/או סיסמה. נדרשת הסיסמה הנוכחית. " +
                "להשארת הסיסמה כמו שהיא, השאר את שדה הסיסמה החדשה ריק."
        ))
        val newUser = EditText(this).apply {
            hint = "שם משתמש חדש"
            setText(Prefs.adminUser(this@MainActivity))
        }
        val currentPass = EditText(this).apply {
            hint = "סיסמה נוכחית"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        val newPass = EditText(this).apply {
            hint = "סיסמה חדשה (לפחות 4 תווים, ריק = בלי שינוי)"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        val newPass2 = EditText(this).apply {
            hint = "אימות סיסמה חדשה"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        root.addView(newUser); root.addView(currentPass); root.addView(newPass); root.addView(newPass2)
        root.addView(Button(this).apply {
            text = "שמור פרטי מנהל חדשים"
            setOnClickListener {
                if (!AdminSession.loggedIn) { toastAdminRequired(); render(); return@setOnClickListener }
                val u = newUser.text.toString().trim()
                val np = newPass.text.toString()
                val error = validateAdminChange(
                    Prefs.adminUser(this@MainActivity), u, np, newPass2.text.toString()
                )
                when {
                    error != null ->
                        Toast.makeText(this@MainActivity, error, Toast.LENGTH_LONG).show()
                    !Prefs.changeAdmin(
                        this@MainActivity, currentPass.text.toString(), u,
                        np.ifEmpty { null }
                    ) -> Toast.makeText(
                        this@MainActivity, "הסיסמה הנוכחית שגויה, הפרטים לא שונו", Toast.LENGTH_LONG
                    ).show()
                    else -> {
                        Toast.makeText(
                            this@MainActivity,
                            "פרטי המנהל עודכנו. בהתחברות הבאה השתמש בפרטים החדשים",
                            Toast.LENGTH_LONG
                        ).show()
                        render()
                    }
                }
            }
        })
        root.addView(label("שים לב: סגירת האפליקציה או מעבר לאפליקציה אחרת מנתקים את המנהל אוטומטית."))
    }

    private fun renderRecoveryManagement() {
        root.addView(title("קוד שחזור מנהל"))
        if (!Prefs.hasRecoveryCode(this)) {
            root.addView(label(
                "⚠️ עדיין לא יצרת קוד שחזור. אם תשכח את הסיסמה — ובמיוחד עם הגנת הסרה פעילה — " +
                    "עלול להיות קשה מאוד לחזור לשליטה במכשיר. צור קוד עכשיו ושמור אותו מחוץ לטלפון."
            ))
            root.addView(Button(this).apply {
                text = "צור קוד שחזור עכשיו"
                setOnClickListener {
                    if (!AdminSession.loggedIn) { toastAdminRequired(); render(); return@setOnClickListener }
                    showRecoveryCodeDialog(Prefs.createRecoveryCode(this@MainActivity), firstTime = true)
                }
            })
        } else {
            root.addView(label(
                "קוד שחזור מוגדר ✅ הוא נשמר במכשיר כגיבוב בלבד ואי אפשר לראות אותו שוב. " +
                    "חידוש קוד מבטל מיד את הקוד הישן."
            ))
            root.addView(Button(this).apply {
                text = "חדש קוד שחזור (מבטל את הישן)"
                setOnClickListener {
                    if (!AdminSession.loggedIn) { toastAdminRequired(); render(); return@setOnClickListener }
                    AlertDialog.Builder(this@MainActivity)
                        .setTitle("חידוש קוד שחזור")
                        .setMessage("הקוד הישן יפסיק לעבוד מיד. הקוד החדש יוצג פעם אחת בלבד. להמשיך?")
                        .setPositiveButton("חדש קוד") { _, _ ->
                            showRecoveryCodeDialog(
                                Prefs.createRecoveryCode(this@MainActivity), firstTime = false
                            )
                        }
                        .setNegativeButton("ביטול", null)
                        .show()
                }
            })
        }
    }

    private fun renderUninstallProtection() {
        root.addView(title("הגנת הסרה"))
        val active = DeviceAdmin.isActive(this)
        root.addView(label(
            "הגנת הסרה: " + if (active) "פעילה ✅" else "כבויה ⛔"
        ))
        root.addView(label(
            "כשההגנה פעילה, אנדרואיד לא מאפשר להסיר את Kosher עד שמבטלים אותה. " +
                "בכנות: שומר ההגדרות (שירות הנגישות) חוסם את מסכי הביטול בהגדרות המכשיר, " +
                "אבל הזיהוי תלוי ביצרן ובגרסת ההגדרות, ומצב בטוח ואיפוס יצרן עוקפים אותה לגמרי. " +
                "כי האפליקציה מחוץ לחנות, ייתכן שתידרש אישור \"הגדרות מוגבלות\" ו־Play Protect עלול להתריע."
        ))
        if (!active) {
            root.addView(Button(this).apply {
                text = "הפעל הגנת הסרה"
                setOnClickListener {
                    if (!AdminSession.loggedIn) { toastAdminRequired(); render(); return@setOnClickListener }
                    if (!Prefs.hasRecoveryCode(this@MainActivity)) {
                        AlertDialog.Builder(this@MainActivity)
                            .setTitle("אין קוד שחזור ⚠️")
                            .setMessage(
                                "עדיין לא יצרת קוד שחזור. אם תפעיל הגנת הסרה ותשכח את סיסמת המנהל, " +
                                    "עלול להיות קשה מאוד לחזור לשליטה במכשיר. מומלץ ליצור קוד שחזור קודם " +
                                    "ולשמור אותו מחוץ לטלפון."
                            )
                            .setPositiveButton("צור קוד שחזור קודם") { _, _ ->
                                showRecoveryCodeDialog(
                                    Prefs.createRecoveryCode(this@MainActivity), firstTime = true
                                )
                                render()
                            }
                            .setNegativeButton("הפעל בכל זאת") { _, _ -> launchDeviceAdminEnable() }
                            .setNeutralButton("ביטול", null)
                            .show()
                    } else {
                        launchDeviceAdminEnable()
                    }
                }
            })
        } else {
            root.addView(Button(this).apply {
                text = "כבה הגנת הסרה (מנהל בלבד)"
                setOnClickListener {
                    if (!AdminSession.loggedIn) { toastAdminRequired(); render(); return@setOnClickListener }
                    AlertDialog.Builder(this@MainActivity)
                        .setTitle("כיבוי הגנת הסרה")
                        .setMessage("אחרי הכיבוי יהיה אפשר להסיר את Kosher מהמכשיר. להמשיך?")
                        .setPositiveButton("כבה הגנה") { _, _ ->
                            try {
                                DeviceAdmin.disable(this@MainActivity)
                                Toast.makeText(this@MainActivity, "הגנת ההסרה כובתה", Toast.LENGTH_SHORT).show()
                            } catch (e: Exception) {
                                Toast.makeText(this@MainActivity, "כיבוי ההגנה נכשל: ${e.message}", Toast.LENGTH_LONG).show()
                            }
                            render()
                        }
                        .setNegativeButton("ביטול", null)
                        .show()
                }
            })
        }
    }

    private fun launchDeviceAdminEnable() {
        // Short allow-window so our own accessibility guard does not block
        // the system activation screen the admin just asked for.
        Prefs.setAllowDeviceAdminScreen(this, System.currentTimeMillis() + 5 * 60 * 1000L)
        try {
            openSystemScreen(DeviceAdmin.enableIntent(this))
        } catch (e: Exception) {
            Toast.makeText(this, "פתיחת מסך הגנת ההסרה נכשלה: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun renderSettingsGuard() {
        root.addView(title("שומר הגדרות המכשיר"))
        val remainingMs = Prefs.settingsGuardWindowRemainingMs(this)
        root.addView(label(
            "כשהסינון או הגנת ההסרה פעילים, שירות הנגישות חוסם מסכי הגדרות שבהם אפשר " +
                "לבטל את ההגנות: פרטי האפליקציה (הסרה/כיבוי כוח/מחיקת נתונים), VPN, " +
                "שירות הנגישות, גישה לנתוני שימוש, ביטול הגנת הסרה, אופטימיזציית סוללה, " +
                "DNS פרטי והתקנה ממקורות לא ידועים. ניווט רגיל בהגדרות לא נחסם. " +
                "אחרי התחברות כמנהל נפתח חלון של $SETTINGS_GUARD_WINDOW_MINUTES דקות שבו " +
                "אפשר לשנות הגדרות מוגנות."
        ))
        root.addView(label(
            if (remainingMs > 0) {
                val minutes = (remainingMs + 59_999) / 60_000
                "חלון ההגדרות פתוח כרגע: נשארו כ־$minutes דקות ✅"
            } else {
                "חלון ההגדרות סגור כרגע — מסכי הגדרות מוגנים ייחסמו ⛔"
            }
        ))
        root.addView(Button(this).apply {
            text = "פתח חלון הגדרות ($SETTINGS_GUARD_WINDOW_MINUTES דקות)"
            setOnClickListener {
                if (!AdminSession.loggedIn) { toastAdminRequired(); render(); return@setOnClickListener }
                Prefs.openSettingsGuardWindow(this@MainActivity)
                Toast.makeText(
                    this@MainActivity,
                    "חלון ההגדרות נפתח ל־$SETTINGS_GUARD_WINDOW_MINUTES דקות",
                    Toast.LENGTH_LONG
                ).show()
                render()
            }
        })
        root.addView(label(
            "בכנות: הזיהוי תלוי ביצרן ובגרסת ההגדרות, מצב בטוח ואיפוס יצרן עוקפים את השומר, " +
                "וכיבוי שירות הנגישות עצמו מההגדרות הוא נקודת התורפה שהשומר מנסה לכסות — " +
                "לכן חשוב ששירות הנגישות יישאר מופעל."
        ))
    }

    private fun renderSearchWordFilter() {
        root.addView(title("חסימת מילות חיפוש"))
        root.addView(label(
            "מילים מיניות מפורשות בעברית, אנגלית, ערבית, רוסית, צרפתית, ספרדית וגרמנית " +
                "ייחסמו בחיפוש בדפדפן ולא יביאו תוצאות. מילים דו־משמעיות (למשל בגד ים, מסאז', " +
                "דוגמנית) מותרות בחיפוש רגיל, אבל מעבר לתמונות או סרטונים איתן ייחסם. " +
                "זה עובד דרך שירות הנגישות, כי סינון DNS לא רואה את מילות החיפוש בתוך HTTPS — " +
                "לכן חשוב ששירות הנגישות יישאר מופעל."
        ))
        root.addView(Switch(this).apply {
            text = "חסימת מילים מיניות בחיפוש"
            textSize = 17f
            isChecked = Prefs.blockSearchWords(this@MainActivity)
            isEnabled = localEditable()
            setPadding(0, 14, 0, 14)
            setOnCheckedChangeListener { _, checked ->
                if (!AdminSession.loggedIn) { toastAdminRequired(); render(); return@setOnCheckedChangeListener }
                Prefs.setBlockSearchWords(this@MainActivity, checked)
            }
        })
        root.addView(Switch(this).apply {
            text = "חסימת תמונות/סרטונים למילים דו־משמעיות"
            textSize = 17f
            isChecked = Prefs.blockVisualWords(this@MainActivity)
            isEnabled = localEditable()
            setPadding(0, 14, 0, 14)
            setOnCheckedChangeListener { _, checked ->
                if (!AdminSession.loggedIn) { toastAdminRequired(); render(); return@setOnCheckedChangeListener }
                Prefs.setBlockVisualWords(this@MainActivity, checked)
            }
        })
        renderCustomWordList(
            visual = false,
            heading = "מילים חסומות נוספות (אישי)",
            explanation = "מילים או ביטויים שייחסמו תמיד בחיפוש, בנוסף לרשימה המובנית."
        )
        renderCustomWordList(
            visual = true,
            heading = "מילים דו־משמעיות נוספות (אישי)",
            explanation = "מילים שייחסמו רק בתמונות/סרטונים, בנוסף לרשימה המובנית."
        )
    }

    private fun renderCustomWordList(visual: Boolean, heading: String, explanation: String) {
        root.addView(title(heading, 18f))
        root.addView(label(explanation))
        val words = (if (visual) Prefs.customVisualWords(this)
            else Prefs.customBlockedWords(this)).sorted()
        if (words.isEmpty()) root.addView(label("(הרשימה האישית ריקה)"))
        for (w in words) {
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            row.addView(TextView(this).apply {
                text = w; textSize = 16f
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            })
            if (localEditable()) {
                row.addView(Button(this).apply {
                    text = "מחק"
                    setOnClickListener {
                        Prefs.removeCustomWord(this@MainActivity, visual, w)
                        render()
                    }
                })
            }
            root.addView(row)
        }
        if (localEditable()) {
            val input = EditText(this).apply { hint = "הוסף מילה או ביטוי" }
            root.addView(input)
            root.addView(Button(this).apply {
                text = "הוסף לרשימה"
                setOnClickListener {
                    val w = input.text.toString().trim()
                    if (w.isEmpty()) {
                        Toast.makeText(this@MainActivity, "הזן מילה", Toast.LENGTH_SHORT).show()
                    } else {
                        Prefs.addCustomWord(this@MainActivity, visual, w)
                        render()
                    }
                }
            })
        }
    }

    private fun renderUpdates() {
        root.addView(title("עדכוני אפליקציה"))
        root.addView(label(
            "גרסה מותקנת: ${Updater.currentVersionName(this)} " +
                "(${Updater.currentVersionCode(this)}). " +
                "אם תתגלה חולשה בספרייה או ברכיב שהאפליקציה בנויה מהם, תפורסם גרסה מתוקנת " +
                "והאפליקציה תתריע עליה כאן ובהתראה. הבדיקה אוטומטית פעם ביום, ואפשר גם לבדוק ידנית. " +
                "ההתקנה תמיד באישורך דרך מתקין אנדרואיד — אין התקנה שקטה. " +
                "הקובץ מורד רק ב־HTTPS ומאומת בטביעת SHA-256 לפני ההתקנה, " +
                "ואנדרואיד יסרב לעדכון שלא חתום באותו מפתח כמו הגרסה המותקנת."
        ))
        val lastCheck = Prefs.lastUpdateCheckAt(this)
        if (lastCheck > 0) {
            val whenText = java.text.DateFormat.getDateTimeInstance(
                java.text.DateFormat.SHORT, java.text.DateFormat.SHORT
            ).format(java.util.Date(lastCheck))
            root.addView(label("בדיקת עדכון אחרונה: $whenText"))
        }
        updateStatus?.let { root.addView(label(it)) }
        val pending = pendingUpdate
        if (pending != null) {
            val urgent = isBelowMinSupported(pending, Updater.currentVersionCode(this))
            root.addView(label(
                (if (pending.security) "🔒 עדכון אבטחה זמין: " else "גרסה חדשה זמינה: ") +
                    "${pending.versionName} (${pending.versionCode})" +
                    (if (pending.notes.isNotBlank()) "\n${pending.notes}" else "") +
                    (if (urgent) "\n⚠️ הגרסה המותקנת ישנה מהמינימום הנתמך, מומלץ לעדכן מיד." else "")
            ))
            root.addView(Button(this).apply {
                text = if (updateBusy) "מוריד ומאמת…" else "הורד והתקן עדכון"
                isEnabled = !updateBusy
                setOnClickListener { downloadAndInstallUpdate(pending) }
            })
        }
        root.addView(Button(this).apply {
            text = if (updateBusy) "בודק…" else "בדוק עדכונים עכשיו"
            isEnabled = !updateBusy
            setOnClickListener { checkForUpdates(manual = true) }
        })
        if (AdminSession.loggedIn) {
            root.addView(label(
                "כתובת קובץ העדכונים (HTTPS בלבד). המנגנון יתחיל לעבוד כשהקובץ יפורסם " +
                    "בכתובת ברירת המחדל, או הזן כאן כתובת אחרת:"
            ))
            val urlInput = EditText(this).apply {
                hint = "https://…/update.json"
                setText(Prefs.updateManifestUrl(this@MainActivity))
            }
            root.addView(urlInput)
            root.addView(Button(this).apply {
                text = "שמור כתובת עדכונים"
                setOnClickListener {
                    if (!AdminSession.loggedIn) { toastAdminRequired(); render(); return@setOnClickListener }
                    val url = urlInput.text.toString().trim()
                    if (!isHttpsUrl(url)) {
                        Toast.makeText(
                            this@MainActivity,
                            "כתובת לא תקינה: נדרשת כתובת HTTPS מלאה",
                            Toast.LENGTH_LONG
                        ).show()
                    } else {
                        Prefs.setUpdateManifestUrl(this@MainActivity, url)
                        Prefs.setLastUpdateCheckAt(this@MainActivity, 0L)
                        Toast.makeText(this@MainActivity, "כתובת העדכונים נשמרה", Toast.LENGTH_SHORT).show()
                        render()
                    }
                }
            })
        }
    }

    private fun checkForUpdates(manual: Boolean) {
        if (updateBusy) return
        updateBusy = true
        if (manual) {
            updateStatus = "בודק עדכונים…"
            render()
        }
        kotlin.concurrent.thread(name = "update-check-ui", isDaemon = true) {
            val result = Updater.checkForUpdate(this)
            runOnUiThread {
                updateBusy = false
                if (isFinishing || isDestroyed) return@runOnUiThread
                when (result) {
                    is Updater.CheckResult.Available -> {
                        pendingUpdate = result.manifest
                        updateStatus = null
                        render()
                        showUpdateDialog(result.manifest)
                    }
                    is Updater.CheckResult.UpToDate -> {
                        pendingUpdate = null
                        updateStatus = "הגרסה המותקנת היא העדכנית ביותר ✅"
                        if (manual) render()
                    }
                    is Updater.CheckResult.Failed -> {
                        updateStatus = "⚠️ ${result.message}"
                        if (manual) render()
                    }
                }
            }
        }
    }

    private fun showUpdateDialog(manifest: UpdateManifest) {
        val urgent = isBelowMinSupported(manifest, Updater.currentVersionCode(this))
        AlertDialog.Builder(this)
            .setTitle(
                if (manifest.security) "עדכון אבטחה זמין 🔒" else "גרסה חדשה זמינה"
            )
            .setMessage(
                "גרסה ${manifest.versionName} של Kosher מוכנה להתקנה." +
                    (if (manifest.notes.isNotBlank()) "\n\n${manifest.notes}" else "") +
                    (if (urgent) "\n\n⚠️ הגרסה המותקנת ישנה מהמינימום הנתמך." else "") +
                    "\n\nהקובץ יורד ב־HTTPS ויאומת בטביעת SHA-256, וההתקנה תתבצע " +
                    "דרך מתקין אנדרואיד באישורך."
            )
            .setPositiveButton("הורד והתקן") { _, _ -> downloadAndInstallUpdate(manifest) }
            .setNegativeButton("אחר כך", null)
            .show()
    }

    private fun downloadAndInstallUpdate(manifest: UpdateManifest) {
        if (updateBusy) return
        if (!Updater.canInstallPackages(this)) {
            AlertDialog.Builder(this)
                .setTitle("נדרש אישור התקנה")
                .setMessage(
                    "כדי להתקין עדכון, אנדרואיד דורש לאשר ל־Kosher להתקין אפליקציות. " +
                        "אשר במסך הבא וחזור לכאן ללחוץ שוב על \"הורד והתקן עדכון\"."
                )
                .setPositiveButton("פתח הגדרות") { _, _ ->
                    try {
                        openSystemScreen(Updater.unknownSourcesIntent(this))
                    } catch (e: Exception) {
                        Toast.makeText(this, "פתיחת ההגדרות נכשלה", Toast.LENGTH_LONG).show()
                    }
                }
                .setNegativeButton("ביטול", null)
                .show()
            return
        }
        updateBusy = true
        updateStatus = "מוריד את גרסה ${manifest.versionName} ומאמת טביעת SHA-256…"
        render()
        kotlin.concurrent.thread(name = "update-download", isDaemon = true) {
            try {
                val file = Updater.downloadAndVerify(this, manifest)
                runOnUiThread {
                    updateBusy = false
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    updateStatus = "הקובץ אומת ✅ פותח את מתקין אנדרואיד לאישורך…"
                    expectingSystemScreen = true
                    render()
                    try {
                        Updater.installApk(this, file)
                    } catch (e: Exception) {
                        updateStatus = "⚠️ פתיחת המתקין נכשלה: ${e.message}"
                        render()
                    }
                }
            } catch (e: Exception) {
                runOnUiThread {
                    updateBusy = false
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    updateStatus = "⚠️ ${e.message ?: "הורדת העדכון נכשלה"}"
                    render()
                }
            }
        }
    }

    private fun renderSafeSearch() {
        root.addView(title("חיפוש בטוח כפוי"))
        root.addView(label(
            "כשהסינון פעיל, Google, Bing ו־DuckDuckGo יעבדו במצב חיפוש בטוח " +
                "ו־YouTube במצב מוגבל, כך שתוצאות למבוגרים לא יוצגו כבר בשלב החיפוש. " +
                "הערה: זה מסנן את התוצאות במנוע החיפוש עצמו; דף תוצאות שכבר נטען לא ישתנה."
        ))
        root.addView(Switch(this).apply {
            text = "חיפוש בטוח כפוי"
            textSize = 17f
            isChecked = Prefs.safeSearch(this@MainActivity)
            isEnabled = localEditable()
            setPadding(0, 14, 0, 14)
            setOnCheckedChangeListener { _, checked ->
                if (!AdminSession.loggedIn) { toastAdminRequired(); render(); return@setOnCheckedChangeListener }
                Prefs.setSafeSearch(this@MainActivity, checked)
            }
        })
    }

    private fun renderCategories() {
        root.addView(title("קטגוריות לחסימה"))
        val enabled = Prefs.enabledCategories(this)
        for ((key, name) in Categories.all) {
            val sw = Switch(this).apply {
                text = name
                textSize = 17f
                isChecked = enabled.contains(key)
                isEnabled = localEditable()
                setPadding(0, 14, 0, 14)
                setOnCheckedChangeListener { _, checked ->
                    if (!AdminSession.loggedIn) { toastAdminRequired(); render(); return@setOnCheckedChangeListener }
                    Prefs.setCategory(this@MainActivity, key, checked)
                }
            }
            root.addView(sw)
        }
    }

    private fun renderDomainList(key: String, heading: String, explanation: String) {
        root.addView(title(heading))
        root.addView(label(explanation))
        val domains = (if (key == "blacklist") Prefs.blacklist(this) else Prefs.whitelist(this)).sorted()
        if (domains.isEmpty()) root.addView(label("(הרשימה ריקה)"))
        for (d in domains) {
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            row.addView(TextView(this).apply {
                text = d; textSize = 16f
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            })
            if (localEditable()) {
                row.addView(Button(this).apply {
                    text = "מחק"
                    setOnClickListener {
                        Prefs.removeFromList(this@MainActivity, key, d)
                        render()
                    }
                })
            }
            root.addView(row)
        }
        if (localEditable()) {
            val input = EditText(this).apply { hint = "הוסף דומיין, למשל example.com" }
            root.addView(input)
            root.addView(Button(this).apply {
                text = "הוסף לרשימה"
                setOnClickListener {
                    val d = normalizeDomain(input.text.toString())
                    if (d == null) {
                        Toast.makeText(this@MainActivity, "דומיין לא תקין", Toast.LENGTH_SHORT).show()
                    } else {
                        Prefs.addToList(this@MainActivity, key, d)
                        render()
                    }
                }
            })
        }
    }

    private fun renderApps() {
        root.addView(title("אפליקציות חסומות"))
        root.addView(label("אפליקציה חסומה שתיפתח תוחלף במסך חסימה (כשהסינון פעיל)."))
        val blocked = Prefs.blockedApps(this)
        val pm = packageManager
        val launchIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val apps = pm.queryIntentActivities(launchIntent, 0)
            .map { it.activityInfo.packageName }
            .distinct()
            .filter { it != packageName }
            .map { pkg ->
                val appLabel = try {
                    pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
                } catch (e: Exception) { pkg }
                pkg to appLabel
            }
            .sortedBy { it.second }
        // Blocked apps first
        val ordered = apps.sortedByDescending { blocked.contains(it.first) }
        for ((pkg, appLabel) in ordered) {
            val cb = CheckBox(this).apply {
                text = appLabel
                textSize = 16f
                isChecked = blocked.contains(pkg)
                isEnabled = localEditable()
                setPadding(0, 10, 0, 10)
                setOnCheckedChangeListener { _, checked ->
                    if (!AdminSession.loggedIn) { toastAdminRequired(); render(); return@setOnCheckedChangeListener }
                    Prefs.setAppBlocked(this@MainActivity, pkg, checked)
                }
            }
            root.addView(cb)
        }
    }

    private fun renderPermissions() {
        root.addView(title("הרשאות נדרשות"))
        val usageOk = hasUsageAccess()
        root.addView(label("גישה לנתוני שימוש (לחסימת אפליקציות): " + if (usageOk) "מאושרת ✅" else "לא מאושרת ⛔"))
        if (!usageOk) {
            root.addView(Button(this).apply {
                text = "פתח הגדרות גישה לנתוני שימוש"
                setOnClickListener {
                    openSystemScreen(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))
                }
            })
        }
        val overlayOk = Settings.canDrawOverlays(this)
        root.addView(label("הצגה מעל אפליקציות אחרות (למסך החסימה): " + if (overlayOk) "מאושרת ✅" else "לא מאושרת ⛔"))
        if (!overlayOk) {
            root.addView(Button(this).apply {
                text = "פתח הגדרות הצגה מעל אפליקציות"
                setOnClickListener {
                    openSystemScreen(
                        Intent(
                            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                            Uri.parse("package:$packageName")
                        )
                    )
                }
            })
        }
        val a11yOk = isAccessibilityEnabled()
        root.addView(label("שירות נגישות לדף חסימה מעוצב בדפדפן: " + if (a11yOk) "מופעל ✅" else "כבוי ⛔"))
        root.addView(label(
            "עם שירות הנגישות, כניסה לאתר חסום בדפדפן תציג דף \"המכשיר שלך כשר — אתר זה חסום\", " +
                "מילות חיפוש מיניות ייחסמו, ומסכי הגדרות שמבטלים את ההגנות ייחסמו. " +
                "בלעדיו, אתר HTTPS חסום יציג שגיאת דפדפן רגילה (כי תוכן HTTPS מוצפן). " +
                "השירות קורא את שורת הכתובת, שדה החיפוש ומסכי ההגדרות, לא את תוכן העמודים. " +
                "אם האפשרות אפורה, אשר קודם \"הגדרות מוגבלות\" בפרטי האפליקציה (שלוש נקודות ← אפשר הגדרות מוגבלות)."
        ))
        if (!a11yOk) {
            root.addView(Button(this).apply {
                text = "פתח הגדרות נגישות"
                setOnClickListener {
                    openSystemScreen(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
                }
            })
        }
        val batteryOk = BatteryExemption.isExempt(this)
        root.addView(label(
            "פטור מאופטימיזציית סוללה (כדי שהמערכת לא תהרוג את הסינון): " +
                if (batteryOk) "מאושר ✅" else "לא מאושר ⛔"
        ))
        if (!batteryOk) {
            root.addView(Button(this).apply {
                text = "בקש פטור מאופטימיזציית סוללה"
                setOnClickListener {
                    try {
                        openSystemScreen(
                            Intent(
                                Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                                Uri.parse("package:$packageName")
                            )
                        )
                    } catch (e: Exception) {
                        try {
                            openSystemScreen(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                        } catch (e2: Exception) {
                            Toast.makeText(this@MainActivity, "פתיחת הגדרות הסוללה נכשלה", Toast.LENGTH_LONG).show()
                        }
                    }
                }
            })
        }
        if (BatteryExemption.isXiaomiFamily()) {
            root.addView(label(
                "במכשירי שיאומי מומלץ גם לאפשר ל־Kosher \"הפעלה אוטומטית\" ולקבוע לו חיסכון סוללה \"ללא הגבלה\" " +
                    "(הגדרות ← אפליקציות ← Kosher), אחרת הסינון עלול להיעצר ברקע."
            ))
            root.addView(Button(this).apply {
                text = "פתח הגדרות הפעלה אוטומטית (שיאומי)"
                setOnClickListener {
                    val miui = Intent().apply {
                        setClassName(
                            "com.miui.securitycenter",
                            "com.miui.permcenter.autostart.AutoStartManagementActivity"
                        )
                    }
                    try {
                        openSystemScreen(miui)
                    } catch (e: Exception) {
                        try {
                            openSystemScreen(
                                Intent(
                                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                    Uri.parse("package:$packageName")
                                )
                            )
                        } catch (e2: Exception) {
                            Toast.makeText(this@MainActivity, "פתיחת ההגדרות נכשלה", Toast.LENGTH_LONG).show()
                        }
                    }
                }
            })
        }
        root.addView(label(
            "הגנת הסרה (Device Admin): " +
                if (DeviceAdmin.isActive(this)) "פעילה ✅" else "כבויה ⛔ (הפעלה מממשק המנהל)"
        ))
        root.addView(label(
            "חשוב: כדי שהסינון לא ייעקף, כבה \"DNS פרטי\" בהגדרות הטלפון " +
                "(הגדרות ← רשת ואינטרנט ← DNS פרטי ← כבוי), " +
                "ואל תפעיל VPN אחר במקביל."
        ))
    }

    private fun isAccessibilityEnabled(): Boolean {
        val enabled = Settings.Secure.getString(
            contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        ) ?: return false
        return enabled.split(':').any {
            it.equals("$packageName/${BrowserBlockService::class.java.name}", ignoreCase = true) ||
                it.equals("$packageName/.BrowserBlockService", ignoreCase = true)
        }
    }

    private fun hasUsageAccess(): Boolean {
        val appOps = getSystemService(APP_OPS_SERVICE) as AppOpsManager
        val mode = appOps.unsafeCheckOpNoThrow(
            AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), packageName
        )
        return mode == AppOpsManager.MODE_ALLOWED
    }

    private fun requestStart() {
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 101)
        }
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            pendingStart = true
            expectingSystemScreen = true
            @Suppress("DEPRECATION")
            startActivityForResult(prepare, 100)
        } else {
            FilterVpnService.start(this)
            root.postDelayed({ render() }, 1200)
            root.postDelayed({ render() }, 3000)
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 100) {
            if (resultCode == RESULT_OK && pendingStart) {
                FilterVpnService.start(this)
                root.postDelayed({ render() }, 1200)
            root.postDelayed({ render() }, 3000)
            } else {
                Toast.makeText(this, "אישור ה־VPN נדחה, הסינון לא הופעל", Toast.LENGTH_LONG).show()
            }
            pendingStart = false
        }
    }
}
