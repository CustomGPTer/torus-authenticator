// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.torusauthenticator

import android.app.Activity
import android.app.AlertDialog
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.res.Configuration
import android.graphics.Typeface
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import android.provider.Settings
import android.text.InputFilter
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.view.WindowManager
import android.view.inputmethod.InputMethodManager
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import android.widget.ArrayAdapter
import android.widget.BaseAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import java.util.Locale
import java.util.UUID
import java.util.concurrent.Executors
import javax.crypto.AEADBadTagException

class MainActivity : Activity() {
    private enum class Tab(val label: Int, val symbol: String) {
        CODES(R.string.tab_codes, "◉"), GROUPS(R.string.tab_groups, "▤"), BACKUP(R.string.tab_backup, "⇧"), SETTINGS(R.string.settings, "⚙")
    }
    private enum class Picker(val code: Int) { CAMERA(11), IMAGE(12), IMPORT(13), EXPORT(14), FOLDER(15) }
    private data class PickerResult(val kind: Picker, val intent: Intent)
    private data class Tile(
        val account: Account, val value: TextView, val next: TextView, val ring: Ring,
        var factor: ULong? = null, var revealedUntil: Long = 0
    )
    private data class ClipMarker(val id: String, val expiry: Long)
    private data class Transfer(val id: ULong, val size: Int, val parts: MutableMap<Int, Imports.Migration> = linkedMapOf())

    private data class BackupRequest(
        val target: BackupFiles.Destination, val revision: Long, val report: Boolean, val verify: Boolean, val preparationPending: Boolean
    )
    private var nextBackup: BackupRequest? = null
    private var backupRunning = false
    private var preparingBackup = false
    private var verifyAfterPreparation = false
    private var retryDelay = 5_000L
    private val backupRetry = Runnable { retryBackup(report = false, verify = true) }
    @Volatile private var backupOwnerClosed = false
    private var backCallback: Any? = null

    private val main = Handler(Looper.getMainLooper())
    private val operations = Executors.newSingleThreadExecutor()
    private val publishing = Executors.newSingleThreadExecutor()
    private lateinit var store: VaultStore
    private lateinit var backup: BackupFiles
    private lateinit var folders: BackupFolderAccess
    private lateinit var surface: FrameLayout
    private lateinit var palette: Palette
    private lateinit var clipboard: ClipboardManager
    private val prefs by lazy { getSharedPreferences("appearance", Context.MODE_PRIVATE) }
    private var sessionKey: ByteArray? = null
    private var local: LocalVault? = null
    private var tab = Tab.CODES
    private var groupFilter: String? = null
    private var query = ""
    private var resumed = false
    private var splash = true
    private var generation = 0
    private var busy = false
    private var deferredWork: (() -> Unit)? = null
    private var autoPrompt = true
    private var trackedDialog: AlertDialog? = null
    private var recoveryConfirmation: AlertDialog? = null
    private var biometricSignal: CancellationSignal? = null
    private var pendingResult: PickerResult? = null
    private var picker: Picker? = null
    private var exportToken: String? = null
    private var transfer: Transfer? = null
    private var marker: ClipMarker? = null
    private var displayedTiles = mutableListOf<Tile>()
    private var clockNotice: View? = null
    private var backupNotice: Button? = null
    private var codesList: LinearLayout? = null
    private var visibleAccounts = 60
    private var nextClockCheck = 0L
    private var storedSort: Int
        get() = prefs.getInt("sort", 0).coerceIn(0, 2)
        set(value) { prefs.edit().putInt("sort", value).apply() }

    private val ticker = object : Runnable {
        override fun run() {
            if (!resumed) return
            updateCodes()
            clearExpiredClip()
            main.postDelayed(this, 250)
        }
    }
    private val systemEvents = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_SCREEN_OFF) lock()
            else {
                displayedTiles.forEach { it.factor = null }
                updateCodes()
            }
        }
    }

    override fun attachBaseContext(base: Context) {
        super.attachBaseContext(base)
        Str.apply(this)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(false)
        window.setDecorFitsSystemWindows(false)
        store = VaultStore(this)
        backup = BackupFiles(this)
        folders = BackupFolderAccess(this)
        clipboard = getSystemService(ClipboardManager::class.java)
        surface = FrameLayout(this).apply {
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
        }
        surface.setOnApplyWindowInsetsListener { view, insets ->
            val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
            val keyboard = insets.getInsets(WindowInsets.Type.ime())
            view.setPadding(bars.left, bars.top, bars.right, maxOf(bars.bottom, keyboard.bottom))
            insets
        }
        setContentView(surface)
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_TIME_CHANGED)
            addAction(Intent.ACTION_TIMEZONE_CHANGED)
        }
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(systemEvents, filter, RECEIVER_EXPORTED)
        else registerReceiver(systemEvents, filter)
        splash = savedInstanceState == null
        picker = savedInstanceState?.getString("picker")?.let(Picker::valueOf)
        val savedExport = folders.manualExport()
        exportToken = savedExport?.token
        savedExport?.uri?.let { uri -> pendingResult = PickerResult(Picker.EXPORT, Intent().setData(Uri.parse(uri))) }
        operations.execute {
            backup.expireDownloads()
            folders.manualExport()?.let { if (!backup.hasManualDownload(it.token)) folders.finishManual(it.token) }
        }
        render()
        if (splash) main.postDelayed({
            splash = false
            if (resumed) { render(); automaticBiometric() }
        }, 2000)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        picker?.let { outState.putString("picker", it.name) }
        super.onSaveInstanceState(outState)
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        surface.visibility = View.VISIBLE
        deferredWork?.also { deferredWork = null }?.invoke()
        if (!splash && sessionKey == null && !busy) { render(); automaticBiometric() }
        if (pendingResult == null && !busy && picker == null) {
            val savedExport = folders.manualExport()
            if (savedExport?.uri != null) {
                exportToken = savedExport.token
                pendingResult = PickerResult(Picker.EXPORT, Intent().setData(Uri.parse(savedExport.uri)))
            }
        }
        if (sessionKey != null && pendingResult != null) processPending()
        local?.target?.let { target ->
            if (backup.issue(target.id) || backup.retention(target.id) || backup.targetRevision(target.id) < (local?.revision ?: 0))
                main.postDelayed(backupRetry, retryDelay)
        }
        main.removeCallbacks(ticker)
        main.post(ticker)
    }

    override fun onPause() {
        main.removeCallbacks(backupRetry)
        resumed = false
        main.removeCallbacks(ticker)
        surface.visibility = View.INVISIBLE
        super.onPause()
    }

    override fun onStop() {
        super.onStop()
        if (picker != Picker.CAMERA && picker != Picker.IMAGE) transfer = null
        lock()
    }

    override fun onDestroy() {
        backupOwnerClosed = true
        lock()
        unregisterReceiver(systemEvents)
        nextBackup = null
        main.removeCallbacks(ticker)
        operations.shutdown()
        publishing.shutdown()
        super.onDestroy()
    }

    @Deprecated("Platform callback handles system document activities.")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        val kind = Picker.entries.firstOrNull { it.code == requestCode } ?: return
        picker = null
        if (resultCode != RESULT_OK || data == null) {
            if (kind == Picker.CAMERA || kind == Picker.IMAGE) transfer = null
            if (kind == Picker.EXPORT) {
                exportToken?.let { finishExport(it) }
            }
            return
        }
        if (kind == Picker.EXPORT) {
            val uri = data.data
            val token = exportToken
            if (uri == null || token == null || !runCatching { folders.selectManual(token, uri, data.flags) }.getOrDefault(false)) {
                token?.let(::finishExport)
                note(Str.t(R.string.the_selected_folder_could_not_be))
                return
            }
        }
        pendingResult = PickerResult(kind, data)
        if (resumed && sessionKey != null) processPending()
    }

    private fun canReturnToCodes() = local != null && (tab != Tab.CODES || groupFilter != null)

    private fun returnToCodes() {
        tab = Tab.CODES
        groupFilter = null
        render()
    }

    @Deprecated("Used on devices with legacy back navigation.")
    override fun onBackPressed() {
        if (canReturnToCodes()) returnToCodes() else super.onBackPressed()
    }

    private fun updateBackCallback() {
        if (Build.VERSION.SDK_INT < 33) return
        val previous = backCallback as? OnBackInvokedCallback
        if (previous != null && !canReturnToCodes()) {
            onBackInvokedDispatcher.unregisterOnBackInvokedCallback(previous)
            backCallback = null
        } else if (previous == null && canReturnToCodes()) {
            val callback = OnBackInvokedCallback(::returnToCodes)
            onBackInvokedDispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, callback)
            backCallback = callback
        }
    }

    private fun lock() {
        if (sessionKey != null) autoPrompt = true
        generation++
        biometricSignal?.cancel()
        biometricSignal = null
        main.removeCallbacks(backupRetry)
        recoveryConfirmation?.dismiss()
        recoveryConfirmation = null
        trackedDialog?.dismiss()
        trackedDialog = null
        sessionKey?.fill(0)
        sessionKey = null
        local?.target?.key?.fill(0)
        local = null
        query = ""
        groupFilter = null
        displayedTiles.clear()
        codesList?.removeAllViews()
        codesList = null
        clockNotice = null
        backupNotice = null
        deferredWork?.also { deferredWork = null }?.invoke()
        updateBackCallback()
        if (resumed && !isDestroyed) render() else surface.removeAllViews()
    }

    private fun opened(result: Pair<ByteArray, LocalVault>) {
        sessionKey = result.first
        local = result.second
        folders.initialiseAutomatic(result.second.target?.uri)
        backup.initialiseDestination(result.second.target?.id)
        retryDelay = 5_000L
        hideKeyboard()
        render()
        retryBackup(report = false, verify = false)
        processPending()
    }

    @Suppress("DEPRECATION")
    private fun design() {
        val systemDark = resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES
        val theme = prefs.getInt("theme", 2)
        palette = if (splash || theme == 2 || (theme == 0 && systemDark)) Palette.dark else Palette.light
        surface.setBackgroundColor(palette.background)
        if (Build.VERSION.SDK_INT < 35) {
            window.statusBarColor = palette.background
            window.navigationBarColor = if (!splash && local != null) palette.card else palette.background
        }
        window.insetsController?.setSystemBarsAppearance(
            if (palette == Palette.light) WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS else 0,
            WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
        )
    }

    private fun render() {
        if (isDestroyed) return
        updateBackCallback()
        design()
        displayedTiles.clear()
        codesList = null
        clockNotice = null
        backupNotice = null
        surface.removeAllViews()
        if (splash) { splashScreen(); return }
        if (sessionKey == null || local == null) { lockScreen(); return }

        val shell = column().apply { setBackgroundColor(palette.background) }
        surface.addView(shell, FrameLayout.LayoutParams(-1, -1))
        val area = column().apply { setPadding(dp(18), dp(10), dp(18), dp(12)) }
        val scroll = ScrollView(this).apply { isFillViewport = true; clipToPadding = false; addView(area) }
        shell.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        when (tab) {
            Tab.CODES -> codesScreen(area)
            Tab.GROUPS -> groupsScreen(area)
            Tab.BACKUP -> backupScreen(area)
            Tab.SETTINGS -> settingsScreen(area)
        }
        val nav = row().apply {
            background = rounded(palette.card, 0)
            minimumHeight = dp(62)
            gravity = Gravity.CENTER
        }
        for (item in Tab.entries) {
            val control = TextView(this).apply {
                text = item.symbol + "\n" + Str.t(item.label)
                setTextColor(if (tab == item) palette.accent else palette.muted)
                textSize = 13f
                gravity = Gravity.CENTER
                setTypeface(null, if (tab == item) Typeface.BOLD else Typeface.NORMAL)
                minHeight = dp(62)
                isSelected = tab == item
                contentDescription = Str.t(item.label)
                setOnClickListener {
                    if (tab != item) { hideKeyboard(); tab = item; render() }
                }
                isFocusable = true
                fitWord(Str.t(item.label), (resources.displayMetrics.widthPixels - surface.paddingLeft - surface.paddingRight) / Tab.entries.size - dp(2))
            }
            nav.addView(control, LinearLayout.LayoutParams(0, -1, 1f))
        }
        shell.addView(View(this).apply { setBackgroundColor(palette.border) }, LinearLayout.LayoutParams(-1, dp(1)))
        shell.addView(nav, LinearLayout.LayoutParams(-1, -2))
        surface.requestApplyInsets()
    }

    private fun splashScreen() {
        val intro = column().apply { gravity = Gravity.CENTER; setPadding(dp(20), 0, dp(20), 0) }
        val mark = ImageView(this).apply { setImageResource(R.drawable.torus_mark) }
        intro.addView(mark, LinearLayout.LayoutParams(dp(170), dp(170)))
        intro.addView(text("Torus Authenticator", 32, true).apply { gravity = Gravity.CENTER })
        intro.addView(text(Str.t(R.string.privacy_by_design), 16, color = palette.muted).apply { gravity = Gravity.CENTER; setPadding(0, dp(7), 0, 0) })
        surface.addView(intro, FrameLayout.LayoutParams(-1, -1))
        mark.alpha = .35f
        mark.scaleX = .84f
        mark.scaleY = .84f
        mark.rotation = -14f
        mark.animate().alpha(1f).scaleX(1f).scaleY(1f).rotation(0f)
            .setDuration(720).setInterpolator(android.view.animation.DecelerateInterpolator()).start()
    }

    private fun lockScreen() {
        val scroller = ScrollView(this).apply { isFillViewport = true }
        val panel = column().apply { gravity = Gravity.CENTER; setPadding(dp(24), dp(24), dp(24), dp(24)) }
        val card = column().apply { gravity = Gravity.CENTER_HORIZONTAL; setPadding(dp(18), dp(16), dp(18), dp(18)) }
        val mark = ImageView(this).apply { setImageResource(R.drawable.torus_mark) }
        card.addView(mark, LinearLayout.LayoutParams(dp(106), dp(106)))
        val fresh = !store.exists()
        card.addView(text(if (fresh) Str.t(R.string.protect_your_codes) else Str.t(R.string.torus_is_locked), 30, true).apply { gravity = Gravity.CENTER })
        card.addView(text(if (fresh) Str.t(R.string.create_a_pin_with_at_least) else Str.t(R.string.use_your_app_pin_or_enrolled), 15, color = palette.muted)
            .apply { gravity = Gravity.CENTER; setPadding(0, dp(9), 0, dp(16)) })
        val pin = field(Str.t(R.string.app_pin), secret = true, number = true, length = 32)
        card.addView(pin, LinearLayout.LayoutParams(-1, -2))
        val confirmation = if (fresh) field(Str.t(R.string.confirm_pin), secret = true, number = true, length = 32).also {
            card.addView(it, LinearLayout.LayoutParams(-1, -2))
        } else null
        card.addView(button(if (fresh) Str.t(R.string.create_vault) else Str.t(R.string.unlock), true) {
            val value = take(pin)
            val repeat = confirmation?.let(::take)
            if (!validPin(value) || (repeat != null && !value.contentEquals(repeat))) {
                value.fill(' '); repeat?.fill(' ')
                note(if (fresh) Str.t(R.string.enter_the_same_pin_twice_using) else Str.t(R.string.enter_your_app_pin))
            } else {
                repeat?.fill(' ')
                val wait = store.waitSeconds()
                if (wait > 0 && !fresh) {
                    value.fill(' ')
                    note(Str.q(R.plurals.try_again_seconds, wait.toInt(), wait))
                } else work(Str.t(R.string.unlocking_vault), release = { it.first.fill(0); it.second.target?.key?.fill(0) }, action = {
                    try { if (fresh) store.create(value) else store.unlockPin(value) } finally { value.fill(' ') }
                }, success = ::opened, failure = {
                    val seconds = store.waitSeconds()
                    when {
                        seconds > 0 -> Str.q(R.plurals.try_again_seconds, seconds.toInt(), seconds)
                        it is AEADBadTagException -> Str.t(R.string.that_pin_did_not_unlock_the)
                        else -> Str.t(R.string.the_vault_could_not_be_opened)
                    }
                })
            }
        }, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(14) })
        if (!fresh && canUseBiometric() && store.biometricEnabled()) card.addView(button(Str.t(R.string.use_biometric_unlock)) { biometricUnlock() })
        if (!fresh) card.addView(button(Str.t(R.string.forgot_your_pin)) {
            message(Str.t(R.string.recover_on_another_device),
                Str.t(R.string.an_encrypted_torus_backup_can_be))
        })
        if (busy) card.addView(text(Str.t(R.string.working), 14, color = palette.accent))
        panel.addView(card, LinearLayout.LayoutParams(minOf(resources.displayMetrics.widthPixels - dp(48), dp(440)), -2))
        scroller.addView(panel)
        surface.addView(scroller)
    }

    private fun automaticBiometric() {
        if (autoPrompt && !splash && store.exists() && canUseBiometric() && store.biometricEnabled()) {
            autoPrompt = false
            biometricUnlock()
        }
    }

    private fun canUseBiometric(): Boolean = getSystemService(BiometricManager::class.java)
        ?.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

    private fun biometric(title: String, cipher: javax.crypto.Cipher, cancelled: () -> Unit = {}, callback: (javax.crypto.Cipher) -> Unit) {
        biometricSignal?.cancel()
        val signal = CancellationSignal()
        biometricSignal = signal
        val expected = generation
        val prompt = BiometricPrompt.Builder(this).setTitle(title)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButton(Str.t(R.string.cancel), mainExecutor) { _, _ -> signal.cancel() }.build()
        try {
            prompt.authenticate(BiometricPrompt.CryptoObject(cipher), signal, mainExecutor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        if (biometricSignal === signal) biometricSignal = null
                        val authenticatedCipher = result.cryptoObject?.cipher
                        if (generation == expected && authenticatedCipher != null) callback(authenticatedCipher) else cancelled()
                    }
                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        if (biometricSignal === signal) biometricSignal = null
                        cancelled()
                    }
                })
        } catch (_: Exception) {
            if (biometricSignal === signal) biometricSignal = null
            cancelled()
            note(Str.t(R.string.biometric_authentication_is_unavailable))
        }
    }

    private fun biometricUnlock() {
        val prepared = runCatching(store::prepareBiometric).getOrElse {
            note(Str.t(R.string.use_your_pin_biometric_unlock_can))
            return
        }
        biometric(Str.t(R.string.unlock_torus_authenticator), prepared.cipher) { cipher ->
            work(Str.t(R.string.unlocking_vault), release = { it.first.fill(0); it.second.target?.key?.fill(0) },
                action = { store.unlockBiometric(prepared, cipher) }, success = ::opened)
        }
    }

    private fun biometricSetting() {
        reauthenticate(Str.t(R.string.change_biometric_unlock)) {
            if (store.biometricEnabled()) {
                runCatching(store::disableBiometric).onSuccess { render(); note(Str.t(R.string.biometric_unlock_disabled)) }
                    .onFailure { note(Str.t(R.string.could_not_disable_biometric_unlock)) }
            } else if (canUseBiometric()) {
                val setup = runCatching(store::newBiometric).getOrNull()
                if (setup == null) note(Str.t(R.string.biometric_setup_is_unavailable))
                else biometric(Str.t(R.string.enable_biometric_unlock), setup.cipher, { store.discardBiometric(setup.alias) }) { cipher ->
                    val key = sessionKey
                    if (key != null) runCatching { store.finishBiometric(setup.alias, cipher, key) }
                        .onSuccess { render(); note(Str.t(R.string.biometric_unlock_enabled)) }
                        .onFailure { store.discardBiometric(setup.alias); note(Str.t(R.string.could_not_enable_biometric_unlock)) }
                    else store.discardBiometric(setup.alias)
                }
            } else {
                message(Str.t(R.string.strong_biometrics_unavailable), Str.t(R.string.set_up_a_supported_fingerprint_or))
            }
        }
    }

    private fun reauthenticate(title: String, action: () -> Unit) {
        val pin = field(Str.t(R.string.app_pin), secret = true, number = true, length = 32)
        form(title, column().apply { addView(pin) }, Str.t(R.string.confirm)) { dialog ->
            val input = take(pin)
            if (!validPin(input)) { input.fill(' '); note(Str.t(R.string.enter_your_app_pin)); return@form }
            val wait = store.waitSeconds()
            if (wait > 0) { input.fill(' '); note(Str.q(R.plurals.try_again_seconds, wait.toInt(), wait)); return@form }
            dialog.dismiss()
            work(Str.t(R.string.checking_pin), release = { it.first.fill(0); it.second.target?.key?.fill(0) }, action = {
                try { store.unlockPin(input) } finally { input.fill(' ') }
            }, success = {
                it.first.fill(0)
                it.second.target?.key?.fill(0)
                action()
            }, failure = { Str.t(R.string.the_pin_could_not_be_verified) })
        }
    }

    private fun codesScreen(area: LinearLayout) {
        val heading = row()
        val words = column()
        words.addView(text(Str.t(R.string.authenticator), 30, true))
        words.addView(text(Str.t(R.string.login_codes), 14, color = palette.muted))
        heading.addView(words, LinearLayout.LayoutParams(0, -2, 1f))
        heading.addView(button(Str.t(R.string.add), true) { addMenu() })
        area.addView(heading)
        val automaticTime = button(Str.t(R.string.automatic_time_is_off_time_based)) {
            launchSystem(Intent(Settings.ACTION_DATE_SETTINGS))
        }
        clockNotice = automaticTime
        nextClockCheck = 0
        automaticTime.visibility = if (automaticClock()) View.GONE else View.VISIBLE
        area.addView(automaticTime, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(9) })
        val loaded = local ?: return
        if (loaded.data.accounts.isNotEmpty()) {
            val hint = button("") { tab = Tab.BACKUP; render() }
            backupNotice = hint
            area.addView(hint, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(7) })
            refreshBackupNotice()
            val tools = row().apply { setPadding(0, dp(12), 0, dp(8)) }
            val search = field(Str.t(R.string.search_sites_or_accounts), length = 160)
            search.setSingleLine(true)
            search.setText(query)
            search.addTextChangedListener(object : android.text.TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                    query = s?.toString().orEmpty()
                    visibleAccounts = 60
                    populateCodes()
                }
                override fun afterTextChanged(s: android.text.Editable?) = Unit
            })
            tools.addView(search, LinearLayout.LayoutParams(0, -2, 1f))
            tools.addView(button(Str.t(R.string.sort)) { chooseSort() }, LinearLayout.LayoutParams(-2, -2).apply { leftMargin = dp(8) })
            area.addView(tools)
        }
        groupFilter?.let {
            area.addView(button(Str.f(R.string.group, it)) { groupFilter = null; render() })
        }
        codesList = column().also(area::addView)
        populateCodes()
    }

    private fun populateCodes() {
        val list = codesList ?: return
        val data = local?.data ?: return
        list.removeAllViews()
        displayedTiles.clear()
        val matching = data.accounts.filter { account ->
            (groupFilter == null || account.group == groupFilter) &&
                listOf(account.issuer, account.name, account.group).any { it.contains(query.trim(), true) }
        }
        val sorted = when (storedSort) {
            1 -> matching.sortedWith(compareByDescending<Account> { it.favourite }.thenBy { it.name.ifBlank { it.label }.lowercase(Locale.ROOT) })
            2 -> matching.asReversed().sortedByDescending(Account::favourite)
            else -> matching.sortedWith(compareByDescending<Account> { it.favourite }.thenBy { it.label.lowercase(Locale.ROOT) })
        }
        if (sorted.isEmpty()) {
            val empty = card()
            empty.addView(text(if (data.accounts.isEmpty()) Str.t(R.string.add_your_first_account) else Str.t(R.string.no_matching_accounts), 22, true))
            empty.addView(text(if (data.accounts.isEmpty()) Str.t(R.string.scan_the_setup_qr_from_a)
                else Str.t(R.string.try_a_different_account_name_site), 15, color = palette.muted))
            if (data.accounts.isEmpty()) empty.addView(button(Str.t(R.string.set_up_an_account), true, ::addMenu))
            addCard(list, empty)
        }
        sorted.take(visibleAccounts).forEach { addCard(list, tile(it)) }
        if (sorted.size > visibleAccounts) list.addView(button(Str.t(R.string.show_more_accounts)) {
            visibleAccounts += 60
            populateCodes()
        })
        updateCodes()
    }

    private fun tile(account: Account): View {
        val compact = prefs.getBoolean("compact", false)
        val card = card(if (compact) 10 else 12)
        val info = row().apply { gravity = Gravity.CENTER_VERTICAL }
        info.addView(SiteIcons.view(this, account.label), LinearLayout.LayoutParams(dp(42), dp(42)))
        val titles = column().apply { setPadding(dp(9), 0, dp(4), 0) }
        titles.addView(text(account.label, 16, true))
        if (account.issuer.isNotBlank() && account.name.isNotBlank() && !account.name.equals(account.issuer, true))
            titles.addView(text(account.name, 13, color = palette.muted))
        val supporting = when {
            account.kind == Kind.HOTP -> Str.t(R.string.counter_based)
            account.kind == Kind.STEAM -> Str.t(R.string.steam_guard)
            account.group.isNotBlank() -> account.group
            else -> null
        }
        supporting?.let { titles.addView(text(it, 12, color = palette.muted)) }
        info.addView(titles, LinearLayout.LayoutParams(0, -2, 1f))
        info.addView(button(if (account.favourite) "★" else "☆") {
            updateAccount(account.copy(favourite = !account.favourite))
        }.apply { contentDescription = if (account.favourite) Str.t(R.string.remove_from_favourites) else Str.t(R.string.add_to_favourites) })
        info.addView(button("⋯") { accountMenu(account) }.apply { contentDescription = Str.f(R.string.actions_for, account.label) })
        card.addView(info)
        val codeRow = row().apply { gravity = Gravity.CENTER_VERTICAL; setPadding(0, dp(if (compact) 3 else 8), 0, 0) }
        val code = text("••• •••", if (compact) 26 else 33, true, palette.accent).apply {
            typeface = Typeface.MONOSPACE
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(48)
            isFocusable = true
        }
        val ring = Ring(this, palette)
        val next = text("", 13, color = palette.warning)
        val tile = Tile(account, code, next, ring)
        val id = account.id
        code.setOnClickListener {
            val active = local?.data?.accounts?.firstOrNull { it.id == id } ?: return@setOnClickListener
            if (prefs.getBoolean("mask", false) && tile.revealedUntil <= SystemClock.elapsedRealtime()) {
                tile.revealedUntil = SystemClock.elapsedRealtime() + 15_000
                tile.factor = null
                updateCodes()
            } else if (active.kind == Kind.HOTP) hotpMenu(active)
            else copy(Otp.generate(active, Otp.movingFactor(active, System.currentTimeMillis())))
        }
        codeRow.addView(code, LinearLayout.LayoutParams(0, -2, 1f))
        if (account.kind == Kind.HOTP) codeRow.addView(button(Str.t(R.string.copy)) { hotpMenu(account) })
        codeRow.addView(ring, LinearLayout.LayoutParams(dp(46), dp(46)))
        card.addView(codeRow)
        card.addView(next)
        displayedTiles.add(tile)
        return card
    }

    private fun automaticClock(): Boolean = Settings.Global.getInt(contentResolver, Settings.Global.AUTO_TIME, 0) != 0

    private fun refreshBackupNotice() {
        val hint = backupNotice ?: return
        val loaded = local ?: return
        val last = backup.verifiedAt()
        val reminder = when {
            last == 0L -> Str.t(R.string.set_up_your_first_encrypted_backup)
            loaded.target?.let { backup.issue(it.id) } == true || backup.verifiedRevision() < loaded.revision ->
                Str.t(R.string.some_changes_are_waiting_for_backup)
            System.currentTimeMillis() - last >= 30L * 24 * 60 * 60 * 1000 -> Str.t(R.string.your_last_verified_backup_is_over)
            else -> null
        }
        hint.text = reminder.orEmpty()
        hint.visibility = if (reminder == null) View.GONE else View.VISIBLE
    }

    private fun updateCodes() {
        if (local == null) return
        val elapsed = SystemClock.elapsedRealtime()
        if (elapsed >= nextClockCheck) {
            clockNotice?.visibility = if (automaticClock()) View.GONE else View.VISIBLE
            refreshBackupNotice()
            nextClockCheck = elapsed + 2000
        }
        val now = System.currentTimeMillis()
        val masked = prefs.getBoolean("mask", false)
        for (tile in displayedTiles) {
            val account = tile.account
            val hotp = account.kind == Kind.HOTP
            val remaining = if (hotp) 0 else Otp.remaining(now, account.period)
            val factor = Otp.movingFactor(account, now)
            tile.ring.update(remaining, if (hotp) 0 else account.period)
            if (masked && tile.revealedUntil <= elapsed) {
                tile.factor = null
                tile.next.text = ""
                tile.value.text = if (account.digits == 8) "•••• ••••" else if (account.digits == 5) "•••••" else "••• •••"
                tile.value.contentDescription = Str.f(R.string.reveal_code_for, account.label)
                tile.next.visibility = View.GONE
                continue
            }
            if (tile.factor != factor) {
                val current = Otp.generate(account, factor)
                tile.value.text = spaced(current)
                tile.value.contentDescription = Str.f(R.string.code_for_tap_to_copy, account.label, current.toList().joinToString(" "))
                if (!hotp) tile.next.text = Str.f(R.string.next_waits_for_rollover, spaced(Otp.generate(account, factor + 1u)))
                tile.factor = factor
            }
            tile.next.visibility = if (!hotp && remaining <= 5) View.VISIBLE else View.GONE
        }
    }

    private fun spaced(value: String): String = if (value.length == 5) value else value.take(value.length / 2) + " " + value.drop(value.length / 2)

    private fun hotpMenu(account: Account) {
        val current = local?.data?.accounts?.firstOrNull { it.id == account.id } ?: return
        choose(Str.t(R.string.counter_based_code), arrayOf(Str.t(R.string.copy_and_advance), Str.t(R.string.copy_current))) { index ->
            val code = Otp.generate(current, current.counter)
            if (index == 1) copy(code)
            else if (current.counter == ULong.MAX_VALUE) note(Str.t(R.string.the_counter_has_reached_its_maximum))
            else updateAccount(current.copy(counter = current.counter + 1u)) { copy(code) }
        }
    }

    private fun copy(value: String) {
        val id = UUID.randomUUID().toString()
        val clip = ClipData.newPlainText("Torus code", value)
        clip.description.extras = PersistableBundle().apply {
            putBoolean("android.content.extra.IS_SENSITIVE", true)
            putString("uk.jj.torusauthenticator.clip", id)
        }
        val expiry = SystemClock.elapsedRealtime() + 30_000
        clipboard.setPrimaryClip(clip)
        marker = ClipMarker(id, expiry)
        prefs.edit().putString("clipboard-id", id).putLong("clipboard-expiry", expiry).apply()
        main.postDelayed(::clearExpiredClip, 30_000)
        note(Str.t(R.string.copied_clears_after_30_seconds_when))
    }

    private fun clearExpiredClip() {
        val saved = marker ?: prefs.getString("clipboard-id", null)?.let { ClipMarker(it, prefs.getLong("clipboard-expiry", 0)) } ?: return
        val now = SystemClock.elapsedRealtime()
        if (saved.expiry > now && saved.expiry - now <= 30_000) return
        val description = runCatching { clipboard.primaryClipDescription }.getOrNull() ?: return
        if (description.extras?.getString("uk.jj.torusauthenticator.clip") == saved.id)
            clipboard.clearPrimaryClip()
        marker = null
        prefs.edit().remove("clipboard-id").remove("clipboard-expiry").apply()
    }

    private fun chooseSort() {
        choose(Str.t(R.string.sort_codes), arrayOf(Str.t(R.string.service_a_z), Str.t(R.string.account_a_z), Str.t(R.string.newest_first))) { index ->
            storedSort = index
            populateCodes()
        }
    }

    private fun groupsScreen(area: LinearLayout) {
        val loaded = local ?: return
        title(area, Str.t(R.string.tab_groups), Str.t(R.string.organise_accounts_by_work_personal_or))
        area.addView(button(Str.t(R.string.new_group), true) { editGroup(null) })
        area.addView(button(Str.f(R.string.all_codes, loaded.data.accounts.size)) { groupFilter = null; tab = Tab.CODES; render() })
        for (group in loaded.data.groups.sortedBy { it.lowercase(Locale.ROOT) }) {
            val item = card()
            val count = loaded.data.accounts.count { it.group == group }
            item.addView(button(group + "  ·  " + count) { groupFilter = group; tab = Tab.CODES; render() })
            val actions = row()
            actions.addView(button(Str.t(R.string.rename)) { editGroup(group) })
            actions.addView(button(Str.t(R.string.delete)) {
                confirm(Str.t(R.string.delete_this_group), Str.t(R.string.its_accounts_will_stay_in_all), Str.t(R.string.delete_group)) {
                    commit(loaded.data.copy(groups = loaded.data.groups - group,
                        accounts = loaded.data.accounts.map { if (it.group == group) it.copy(group = "") else it })) {
                        if (groupFilter == group) groupFilter = null
                    }
                }
            }, LinearLayout.LayoutParams(-2, -2).apply { leftMargin = dp(7) })
            item.addView(actions)
            addCard(area, item)
        }
    }

    private fun editGroup(old: String?) {
        val input = field(Str.t(R.string.group_name), length = 80).apply { setText(old.orEmpty()) }
        form(if (old == null) Str.t(R.string.new_group_2) else Str.t(R.string.rename_group), column().apply { addView(input) }, Str.t(R.string.save)) { dialog ->
            val loaded = local ?: return@form
            val name = input.text.toString().trim()
            if (name.isBlank() || loaded.data.groups.any { it != old && it.equals(name, true) } ||
                (old == null && loaded.data.groups.size >= 500)) {
                note(Str.t(R.string.use_a_unique_group_name)); return@form
            }
            val names = if (old == null) loaded.data.groups + name else loaded.data.groups.map { if (it == old) name else it }
            val accounts = if (old == null) loaded.data.accounts else loaded.data.accounts.map { if (it.group == old) it.copy(group = name) else it }
            commit(loaded.data.copy(groups = names, accounts = accounts)) {
                if (old != null && groupFilter == old) groupFilter = name
                dialog.dismiss()
            }
        }
    }

    private fun addMenu() {
        choose(Str.t(R.string.add_accounts), arrayOf(Str.t(R.string.scan_qr_with_camera), Str.t(R.string.scan_a_saved_qr_image), Str.t(R.string.enter_a_setup_key), Str.t(R.string.import_an_authenticator_backup))) {
            when (it) {
                0 -> pick(Picker.CAMERA, Intent(this, ScanActivity::class.java))
                1 -> pick(Picker.IMAGE, Intent(Intent.ACTION_OPEN_DOCUMENT).setType("image/*").addCategory(Intent.CATEGORY_OPENABLE))
                2 -> editAccount(null)
                3 -> openImport()
            }
        }
    }

    private fun accountMenu(account: Account) {
        choose(account.label, arrayOf(Str.t(R.string.edit_account), Str.t(R.string.recovery_codes), Str.t(R.string.delete_account))) {
            when (it) {
                0 -> editAccount(account)
                1 -> reauthenticate(Str.t(R.string.unlock_recovery_codes)) { recovery(account.id) }
                2 -> confirm(Str.t(R.string.delete_this_account), Str.t(R.string.its_login_codes_and_recovery_codes), Str.t(R.string.delete_account)) {
                    local?.data?.let { data -> commit(data.copy(accounts = data.accounts.filterNot { it.id == account.id })) }
                }
            }
        }
    }

    private fun editAccount(account: Account?) {
        val data = local?.data ?: return
        val body = column()
        val issuer = field(Str.t(R.string.site_or_service), length = 160).apply { setText(account?.issuer.orEmpty()) }
        val label = field(Str.t(R.string.account_or_email), length = 160).apply { setText(account?.name.orEmpty()) }
        val secret = field(if (account == null) Str.t(R.string.base32_setup_key) else Str.t(R.string.replacement_setup_key_optional), secret = true, length = 600)
        val type = selector(body, null, arrayOf(Str.t(R.string.time_based_totp), Str.t(R.string.counter_based_hotp)), if (account?.kind == Kind.HOTP) 1 else 0, attach = false)
        val hash = selector(body, null, arrayOf("SHA-1", "SHA-256", "SHA-512"), account?.algorithm?.ordinal ?: 0, attach = false)
        val digits = selector(body, null, arrayOf(Str.t(R.string.t_6_digits), Str.t(R.string.t_8_digits)), if (account?.digits == 8) 1 else 0, attach = false)
        val period = selector(body, null, arrayOf(Str.t(R.string.t_30_seconds), Str.t(R.string.t_60_seconds)), if (account?.period == 60) 1 else 0, attach = false)
        val counter = field(Str.t(R.string.hotp_initial_or_current_counter), number = true, length = 20).apply { setText(account?.counter?.toString() ?: "0") }
        val groups = listOf(Str.t(R.string.no_group)) + data.groups
        body.addView(issuer)
        body.addView(label)
        if (account?.kind != Kind.STEAM) {
            body.addView(secret)
            detail(body, Str.t(R.string.code_type), type)
            detail(body, Str.t(R.string.hash_algorithm), hash)
            detail(body, Str.t(R.string.code_length), digits)
            detail(body, Str.t(R.string.totp_period), period)
            body.addView(counter)
            body.addView(text(Str.t(R.string.for_hotp_choose_a_hash_other),
                13, color = palette.muted))
        } else body.addView(text(Str.t(R.string.steam_guard_5_characters_30_seconds), 14, color = palette.muted))
        val group = selector(body, Str.t(R.string.group_2), groups.toTypedArray(), data.groups.indexOf(account?.group) + 1)
        var warnedKey: String? = null
        val weakNotice = text("", 14, color = palette.warning).apply { visibility = View.GONE }
        body.addView(weakNotice)
        form(if (account == null) Str.t(R.string.enter_setup_key) else Str.t(R.string.edit_account), body, Str.t(R.string.save_account)) { dialog ->
            val selectedKind = if (account?.kind == Kind.STEAM) Kind.STEAM else if (type.selectedItemPosition == 1) Kind.HOTP else Kind.TOTP
            val value = runCatching {
                val replacement = secret.text.toString().trim()
                Account(issuer.text.toString().trim(), label.text.toString().trim(),
                    if (replacement.isEmpty() && account != null) account.secret else Base32.normalise(replacement),
                    selectedKind, Algorithm.entries[hash.selectedItemPosition],
                    if (selectedKind == Kind.STEAM) 5 else if (digits.selectedItemPosition == 1) 8 else 6,
                    if (selectedKind == Kind.TOTP && period.selectedItemPosition == 1) 60 else 30,
                    if (selectedKind == Kind.HOTP) counter.text.toString().toULong() else 0u,
                    data.groups.getOrNull(group.selectedItemPosition - 1).orEmpty(),
                    account?.favourite ?: false, account?.recovery.orEmpty(), account?.id ?: UUID.randomUUID().toString())
            }.getOrElse { note(Str.t(R.string.check_the_service_name_setup_key)); return@form }
            if (account == null && data.accounts.any { it.identity == value.identity && it.sameToken(value) }) {
                note(Str.t(R.string.this_account_already_exists)); return@form
            }
            if (secret.text.isNotBlank()) {
                val decoded = Base32.decode(value.secret)
                val weak = decoded.size < 16
                decoded.fill(0)
                if (weak && warnedKey != value.secret) {
                    warnedKey = value.secret
                    weakNotice.text = Str.t(R.string.this_key_is_shorter_than_128)
                    weakNotice.visibility = View.VISIBLE
                    dialog.getButton(AlertDialog.BUTTON_POSITIVE).text = Str.t(R.string.save_short_key)
                    note(Str.t(R.string.short_setup_key_check_the_warning))
                    return@form
                }
            }
            updateAccount(value) { secret.text.clear(); dialog.dismiss() }
        }
    }

    private fun updateAccount(account: Account, redraw: Boolean = true, saved: () -> Unit = {}) {
        val data = local?.data ?: return
        val updated = if (data.accounts.any { it.id == account.id }) data.accounts.map { if (it.id == account.id) account else it }
            else data.accounts + account
        val next = runCatching { data.copy(accounts = updated) }.getOrElse {
            note(Str.t(R.string.the_vault_cannot_accept_another_account)); return
        }
        commit(next, redraw, saved)
    }

    private fun recovery(id: String) {
        val account = local?.data?.accounts?.firstOrNull { it.id == id } ?: return
        val panel = column()
        panel.addView(text(Str.t(R.string.reveal_one_code_at_a_time), 14, color = palette.muted))
        val codes = column()
        panel.addView(codes)
        if (account.recovery.isEmpty()) codes.addView(text(Str.t(R.string.no_recovery_codes_saved), 15))
        val labels = mutableListOf<TextView>()
        for ((index, code) in account.recovery.withIndex()) {
            val line = column().apply { setPadding(0, dp(9), 0, dp(9)) }
            val label = text(if (code.used) Str.t(R.string.used) else "•••• ••••", 17, true)
            labels += label
            line.addView(label)
            val actions = row()
            actions.addView(button(Str.t(R.string.reveal)) {
                labels.forEachIndexed { position, item ->
                    item.text = if (account.recovery[position].used) Str.t(R.string.used) else "•••• ••••"
                }
                label.text = code.code
            })
            actions.addView(button(Str.t(R.string.copy)) {
                if (label.text == code.code) copy(code.code) else note(Str.t(R.string.reveal_the_recovery_code_first))
            })
            actions.addView(button(if (code.used) Str.t(R.string.undo_used) else Str.t(R.string.mark_used)) {
                saveRecovery(id) { values -> values.mapIndexed { item, value ->
                    if (item == index) value.copy(used = !value.used) else value
                } }
            })
            line.addView(actions)
            line.addView(button(Str.t(R.string.edit_or_remove_code)) { manageRecovery(id, index) }
                .apply { contentDescription = Str.f(R.string.edit_or_remove_recovery_code, index + 1) })
            codes.addView(line)
        }
        val add = field(Str.t(R.string.new_recovery_codes_one_per_line), secret = true, length = 16000, multiline = true)
        val replace = CheckBox(this).apply { text = Str.t(R.string.replace_all_existing_codes); setTextColor(palette.ink) }
        panel.addView(add)
        if (account.recovery.isNotEmpty()) panel.addView(replace)
        form(Str.t(R.string.recovery_codes), panel, Str.t(R.string.save_new_codes)) { dialog ->
            val entered = add.text.lineSequence().map(String::trim).filter(String::isNotEmpty).distinct().map(::Recovery).toList()
            val selected = if (replace.isChecked) entered else entered.filterNot { code -> account.recovery.any { it.code == code.code } }
            val count = selected.size + if (replace.isChecked) 0 else account.recovery.size
            if (selected.isEmpty()) { note(Str.t(R.string.enter_at_least_one_new_code)); return@form }
            if (selected.any { it.code.length > 160 } || count > 100) {
                note(Str.t(R.string.save_up_to_100_codes_with)); return@form
            }
            if (replace.isChecked) {
                val confirmation = AlertDialog.Builder(this, dialogStyle())
                    .setTitle(Str.t(R.string.replace_all_recovery_codes))
                    .setMessage(Str.t(R.string.only_the_newly_entered_codes_will))
                    .setNegativeButton(Str.t(R.string.cancel), null)
                    .setPositiveButton(Str.t(R.string.replace_codes)) { _, _ -> saveRecovery(id) { selected } }
                    .create()
                recoveryConfirmation = confirmation
                confirmation.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                confirmation.setOnDismissListener { if (recoveryConfirmation === confirmation) recoveryConfirmation = null }
                confirmation.show()
                confirmation.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            } else updateAccount(account.copy(recovery = account.recovery + selected), false) {
                add.text.clear()
                dialog.dismiss()
                recovery(id)
            }
        }
    }

    private fun saveRecovery(id: String, transform: (List<Recovery>) -> List<Recovery>) {
        val current = local?.data?.accounts?.firstOrNull { it.id == id } ?: return
        updateAccount(current.copy(recovery = transform(current.recovery)), false) {
            trackedDialog?.dismiss()
            recovery(id)
        }
    }

    private fun manageRecovery(id: String, index: Int) {
        val account = local?.data?.accounts?.firstOrNull { it.id == id } ?: return
        choose(Str.f(R.string.manage_recovery_code, index + 1), arrayOf(Str.t(R.string.edit_code), Str.t(R.string.remove_code), Str.t(R.string.back_to_codes))) {
            when (it) {
                0 -> {
                    val input = field(Str.t(R.string.corrected_recovery_code), secret = true, length = 160)
                    form(Str.t(R.string.edit_recovery_code), column().apply { addView(input) }, Str.t(R.string.save_code)) { _ ->
                        val corrected = input.text.toString().trim()
                        if (corrected.isEmpty() || account.recovery.withIndex().any { v ->
                                v.index != index && v.value.code == corrected
                            }) { note(Str.t(R.string.enter_a_nonblank_code_that_is)); return@form }
                        saveRecovery(id) { codes -> codes.mapIndexed { item, code ->
                            if (item == index && corrected != code.code) Recovery(corrected) else code
                        } }
                    }
                }
                1 -> confirm(Str.t(R.string.remove_this_recovery_code), Str.t(R.string.this_removes_only_the_selected_code), Str.t(R.string.remove_code)) {
                    saveRecovery(id) { codes -> codes.filterIndexed { item, _ -> item != index } }
                }
                else -> recovery(id)
            }
        }
    }

    private fun backupScreen(area: LinearLayout) {
        val loaded = local ?: return
        title(area, Str.t(R.string.tab_backup), Str.t(R.string.keep_a_password_protected_copy_for))
        val status = card()
        status.addView(text(Str.t(R.string.backup_status), 18, true))
        val last = backup.verifiedAt()
        val formatted = if (last == 0L) Str.t(R.string.no_backup_verified_yet) else Str.f(R.string.last_verified, Str.date(last))
        status.addView(text(formatted, 15, color = palette.muted))
        loaded.target?.let { target ->
            val stamp = backup.targetVerifiedAt(target.id)
            val targetStatus = if (stamp == 0L) Str.t(R.string.the_current_folder_has_no_verified)
            else Str.f(R.string.current_folder_last_verified, Str.date(stamp))
            status.addView(text(targetStatus, 14, color = palette.muted))
            if (backup.issue(target.id) || backup.targetRevision(target.id) < loaded.revision)
                status.addView(text(Str.t(R.string.automatic_backup_pending_check_the_selected), 14, color = palette.warning))
            if (backup.retention(target.id))
                status.addView(text(Str.t(R.string.some_tracked_copies_could_not_be), 14, color = palette.warning))
            val unverified = backup.unverifiedOutputs(target.id)
            if (unverified.isNotEmpty()) status.addView(text(Str.f(R.string.unverified_files, unverified.joinToString("\n")),
                14, color = palette.warning))
            if (backup.gap(target.id))
                status.addView(text(Str.t(R.string.some_older_changes_were_skipped_during), 14, color = palette.warning))
        }
        addCard(area, status)

        val manual = card()
        manual.addView(text(Str.t(R.string.download_a_copy), 18, true))
        manual.addView(text(Str.t(R.string.save_an_encrypted_torus2fa_file_to),
            14, color = palette.muted))
        manual.addView(button(Str.t(R.string.download_encrypted_backup), true) {
            if (loaded.data.accounts.isEmpty() && loaded.data.groups.isEmpty()) note(Str.t(R.string.add_an_account_or_group_before))
            else prepareDownload()
        })
        addCard(area, manual)

        val auto = card()
        auto.addView(text(Str.t(R.string.automatic_backups), 18, true))
        auto.addView(text(if (loaded.target == null) Str.t(R.string.choose_a_folder_to_save_an)
            else Str.t(R.string.on_tracks_up_to_five_recent), 14, color = palette.muted))
        auto.addView(button(if (loaded.target == null) Str.t(R.string.choose_backup_folder) else Str.t(R.string.change_folder_or_password)) {
            val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION or
                Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION
            pick(Picker.FOLDER, Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).addFlags(flags))
        })
        if (loaded.target != null) {
            auto.addView(button(Str.t(R.string.verify_or_retry_backup)) { retryBackup() })
            auto.addView(button(Str.t(R.string.turn_off_automatic_backups)) {
                confirm(Str.t(R.string.turn_off_automatic_backups_2), Str.t(R.string.existing_files_will_stay_in_the), Str.t(R.string.turn_off)) {
                    changeTarget(null)
                }
            })
        }
        addCard(area, auto)

        val restore = card()
        restore.addView(text(Str.t(R.string.restore_or_import), 18, true))
        restore.addView(text(Str.t(R.string.open_a_torus_aegis_or_2fas), 14, color = palette.muted))
        restore.addView(button(Str.t(R.string.choose_backup_file)) { openImport() })
        addCard(area, restore)
    }

    private fun settingsScreen(area: LinearLayout) {
        title(area, Str.t(R.string.settings), Str.t(R.string.unlock_display_and_app_information))
        val security = card()
        security.addView(text(Str.t(R.string.app_lock), 18, true))
        security.addView(text(Str.t(R.string.locks_when_you_leave_torus_or), 14, color = palette.muted))
        security.addView(button(Str.t(R.string.lock_now)) { lock() })
        security.addView(button(if (store.biometricEnabled()) Str.t(R.string.turn_off_biometric_unlock) else Str.t(R.string.set_up_biometric_unlock)) { biometricSetting() })
        security.addView(button(Str.t(R.string.change_app_pin)) { reauthenticate(Str.t(R.string.confirm_current_app_pin), ::newPin) })
        addCard(area, security)

        val display = card()
        display.addView(text(Str.t(R.string.display), 18, true))
        val themes = arrayOf(Str.t(R.string.follow_system), Str.t(R.string.light), Str.t(R.string.dark))
        display.addView(button(Str.f(R.string.theme, themes[prefs.getInt("theme", 2).coerceIn(themes.indices)])) {
            choose(Str.t(R.string.colour_theme), themes) { value -> prefs.edit().putInt("theme", value).apply(); render() }
        })
        display.addView(button(Str.f(R.string.language_choice, Str.name(Str.language()))) { chooseLanguage() })
        display.addView(toggle(Str.t(R.string.compact_cards), "compact"))
        display.addView(toggle(Str.t(R.string.hide_codes_until_tapped), "mask"))
        addCard(area, display)

        val help = card()
        help.addView(text(Str.t(R.string.help), 18, true))
        help.addView(button(Str.t(R.string.setting_up_your_first_account)) {
            message(Str.t(R.string.setting_up_an_account), Str.t(R.string.open_the_services_two_factor_settings))
        })
        help.addView(button(Str.t(R.string.moving_from_another_authenticator)) {
            message(Str.t(R.string.moving_your_accounts), Str.t(R.string.scan_every_google_authenticator_export_qr))
        })
        help.addView(button(Str.t(R.string.clipboard_and_time)) {
            message(Str.t(R.string.clipboard_and_time), Str.t(R.string.torus_targets_a_30_second_clipboard))
        })
        addCard(area, help)

        val about = card()
        about.addView(text(Str.t(R.string.about), 18, true))
        val version = packageManager.getPackageInfo(packageName, 0).versionName ?: "1.0.7"
        about.addView(text("Torus Authenticator  •  " + version, 16))
        about.addView(text(Str.t(R.string.developed_by_jonathan_jackson), 14, color = palette.muted))
        about.addView(text(Str.t(R.string.torus_authenticator_by_jonathan_jackson_torusapp), 13, color = palette.muted))
        about.addView(text(Str.t(R.string.privacy_by_design), 13, color = palette.accent))
        val page = "https://torusapps.com/torus-authenticator/"
        listOf(
            Str.t(R.string.website) to page,
            Str.t(R.string.check_for_updates) to page,
            Str.t(R.string.more_apps) to "https://torusapps.com/",
            Str.t(R.string.privacy_policy) to page + "privacy/",
            Str.t(R.string.email) to "mailto:hello@torusapps.com",
            Str.t(R.string.open_source_gpl_3_0_view) to "https://github.com/CustomGPTer/torus-authenticator"
        ).forEach { (label, link) ->
            about.addView(button(label) {
                launchSystem(Intent(if (link.startsWith("mailto:")) Intent.ACTION_SENDTO else Intent.ACTION_VIEW, Uri.parse(link)))
            })
        }
        about.addView(button(Str.t(R.string.open_source_licences)) {
            message(Str.t(R.string.open_source_licences), Str.t(R.string.kotlin_standard_library_and_zxing_are))
        })
        addCard(area, about)
    }

    /** Drawn again in place, so changing the language never locks the vault. */
    private fun chooseLanguage() {
        val tags = listOf("") + Str.LANGUAGES.map { it.first }
        choose(Str.t(R.string.language), tags.map(Str::name).toTypedArray()) { index -> Str.choose(tags[index]); render() }
    }

    private fun newPin() {
        val first = field(Str.t(R.string.new_pin_at_least_six_digits), secret = true, number = true, length = 32)
        val second = field(Str.t(R.string.confirm_pin), secret = true, number = true, length = 32)
        form(Str.t(R.string.change_app_pin), column().apply { addView(first); addView(second) }, Str.t(R.string.change_pin)) { dialog ->
            val input = take(first)
            val again = take(second)
            val valid = validPin(input) && input.contentEquals(again)
            again.fill(' ')
            if (!valid) { input.fill(' '); note(Str.t(R.string.enter_the_same_new_pin_twice)); return@form }
            val key = sessionKey?.copyOf()
            if (key == null) { input.fill(' '); return@form }
            dialog.dismiss()
            work(Str.t(R.string.changing_pin), action = {
                try { store.changePin(key, input) } finally { key.fill(0); input.fill(' ') }
            }, success = { note(Str.t(R.string.app_pin_changed)) })
        }
    }

    private fun openImport() = pick(Picker.IMPORT, Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE))

    private fun pick(kind: Picker, intent: Intent) {
        if (busy) { note(Str.t(R.string.finish_the_current_operation_first)); return }
        picker = kind
        runCatching { startActivityForResult(intent, kind.code) }.onFailure {
            picker = null
            note(Str.t(R.string.there_is_no_app_available_for))
        }
    }

    private fun launchSystem(intent: Intent) {
        runCatching { startActivity(intent) }.onFailure { note(Str.t(R.string.no_installed_app_can_open_this)) }
    }

    private fun processPending() {
        val pending = pendingResult ?: return
        if (local == null || busy || !resumed) return
        pendingResult = null
        val uri = pending.intent.data
        when (pending.kind) {
            Picker.CAMERA -> pending.intent.getStringExtra("qr")?.let(::handleQr)
            Picker.IMAGE -> if (uri != null) work(Str.t(R.string.reading_qr_image), action = { QrImages.decode(this, uri) },
                success = ::handleQr, failure = { Str.t(R.string.no_readable_qr_was_found_in) })
            Picker.IMPORT -> if (uri != null) readImport(uri)
            Picker.EXPORT -> if (uri != null) saveDownload(uri)
            Picker.FOLDER -> if (uri != null) setupAutomatic(uri, pending.intent.flags)
        }
    }

    private fun readImport(uri: Uri) {
        work(Str.t(R.string.reading_backup), release = { it.first.fill(0) }, action = {
            val bytes = contentResolver.openInputStream(uri)?.use { readLimited(it) } ?: error(Str.t(R.string.backup_is_unreadable))
            try { bytes to Imports.needsPassword(bytes) } catch (failure: Exception) { bytes.fill(0); throw failure }
        }, success = { (bytes, locked) ->
            if (locked) {
                val input = field(Str.t(R.string.backup_password), secret = true, length = 512)
                var submitted = false
                val passwordDialog = form(Str.t(R.string.open_protected_backup), column().apply { addView(input) }, Str.t(R.string.unlock_backup)) { dialog ->
                    if (input.text.isEmpty()) { note(Str.t(R.string.enter_the_backup_password)); return@form }
                    val password = take(input)
                    submitted = true
                    dialog.dismiss()
                    parseImport(bytes, password)
                }
                passwordDialog.setOnDismissListener {
                    if (trackedDialog === passwordDialog) trackedDialog = null
                    if (!submitted) bytes.fill(0)
                }
            } else parseImport(bytes, CharArray(0))
        }, failure = { Str.t(R.string.choose_a_readable_torus_aegis_or) })
    }

    private fun parseImport(bytes: ByteArray, password: CharArray) {
        work(Str.t(R.string.checking_backup), action = {
            try { Imports.file(bytes, password) } finally { bytes.fill(0); password.fill(' ') }
        }, success = ::reviewImport, failure = {
            val message = it.message.orEmpty()
            if (message.startsWith("This 2FAS backup version is unsupported.") ||
                message.startsWith("This Aegis backup version is unsupported.") ||
                message.startsWith("This Aegis database version is unsupported.") ||
                message == "Invalid version. Use a whole number in the supported range.") Words.show(message)
            else Str.t(R.string.could_not_verify_this_backup_check)
        })
    }

    private fun handleQr(value: String) {
        if (value.startsWith("otpauth-migration:", true)) {
            val part = runCatching { Imports.google(value) }.getOrElse { transfer = null; note(Str.t(R.string.this_google_transfer_qr_could_not)); return }
            val existing = transfer
            if (existing != null && (existing.id != part.id || existing.size != part.size)) {
                confirm(Str.t(R.string.start_a_different_transfer), Str.t(R.string.the_previously_scanned_parts_will_be), Str.t(R.string.start_new_transfer)) {
                    transfer = null
                    acceptPart(part)
                }
            } else acceptPart(part)
        } else {
            val entry = runCatching { Imports.uri(value) }.getOrElse {
                val details = it.message.orEmpty()
                note(if (details == "The QR issuer and label name different services.") Words.show(details)
                    else Str.t(R.string.this_qr_does_not_contain_a))
                return
            }
            transfer = null
            reviewImport(ImportBatch(VaultData(listOf(entry))))
        }
    }

    private fun acceptPart(part: Imports.Migration) {
        val sequence = transfer ?: Transfer(part.id, part.size).also { transfer = it }
        val existing = sequence.parts[part.index]
        if (existing != null && (existing.skipped != part.skipped || existing.notes != part.notes || existing.entries.size != part.entries.size ||
                !existing.entries.zip(part.entries).all { (old, new) -> old.identity == new.identity && old.sameToken(new) && old.counter == new.counter })) {
            transfer = null
            note(Str.t(R.string.two_different_qr_codes_claimed_the))
            return
        }
        sequence.parts[part.index] = part
        if (sequence.parts.values.sumOf { it.entries.size + it.skipped } > 2000) {
            transfer = null
            note(Str.t(R.string.import_up_to_2_000_accounts))
            return
        }
        if (sequence.parts.size == sequence.size) {
            transfer = null
            val parts = sequence.parts.toSortedMap().values
            val accounts = parts.flatMap { it.entries }
            if (accounts.size > 2000) { note(Str.t(R.string.import_up_to_2_000_accounts)); return }
            reviewImport(ImportBatch(VaultData(accounts), parts.sumOf { it.skipped }, parts.flatMap { it.notes }))
        } else {
            choose(Str.f(R.string.scanned_of_qr_codes, sequence.parts.size, sequence.size),
                arrayOf(Str.t(R.string.scan_next_qr_with_the_camera), Str.t(R.string.choose_next_qr_image), Str.t(R.string.cancel_transfer))) {
                when (it) {
                    0 -> pick(Picker.CAMERA, Intent(this, ScanActivity::class.java))
                    1 -> pick(Picker.IMAGE, Intent(Intent.ACTION_OPEN_DOCUMENT).setType("image/*").addCategory(Intent.CATEGORY_OPENABLE))
                    else -> transfer = null
                }
            }
        }
    }

    private fun reviewImport(batch: ImportBatch) {
        val existing = local?.data ?: return
        val review = ImportReview(batch, existing)
        val panel = column()
        val summary = text("", 14, color = palette.muted)
        panel.addView(summary)
        var showNotes = false
        var refreshRows: () -> Unit = {}
        val controls = row()
        if (review.candidates.isNotEmpty()) {
            controls.addView(button(Str.t(R.string.select_all)) {
                review.candidates.forEach { it.selected = true }
                refreshRows()
            }, LinearLayout.LayoutParams(0, -2, 1f))
            controls.addView(button(Str.t(R.string.clear)) {
                review.candidates.forEach { it.selected = false }
                refreshRows()
            }, LinearLayout.LayoutParams(0, -2, 1f).apply { leftMargin = dp(5) })
            panel.addView(controls)
        }
        if (batch.notes.isNotEmpty()) {
            lateinit var details: Button
            details = button(Str.f(R.string.review_import_notes, batch.notes.size)) {
                showNotes = !showNotes
                details.text = if (showNotes) Str.t(R.string.return_to_accounts) else Str.f(R.string.review_import_notes, batch.notes.size)
                refreshRows()
            }
            panel.addView(details)
        }
        val rows = ListView(this).apply {
            dividerHeight = dp(1)
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
        }
        val adapter = object : BaseAdapter() {
            override fun getCount() = if (showNotes) batch.notes.size else review.candidates.size
            override fun getItem(position: Int): Any =
                if (showNotes) batch.notes[position] else review.candidates[position]
            override fun getItemId(position: Int) = position.toLong()
            override fun getViewTypeCount() = 2
            override fun getItemViewType(position: Int) = if (showNotes) 1 else 0
            override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
                if (showNotes) return ((convertView as? TextView) ?: text("", 15)).apply {
                    text = Words.show(batch.notes[position])
                    setPadding(dp(6), dp(10), dp(6), dp(10))
                }
                val choice = review.candidates[position]
                val account = choice.account
                return ((convertView as? CheckBox) ?: CheckBox(this@MainActivity)).apply {
                    setOnCheckedChangeListener(null)
                    setTextColor(palette.ink)
                    minHeight = dp(54)
                    val title = account.label + if (account.issuer.isNotBlank() && account.name.isNotBlank()) " · " + account.name else ""
                    val description = when {
                        choice.conflict -> Str.t(R.string.name_conflict_select_to_keep_a)
                        account.group.isNotBlank() -> account.group
                        else -> ""
                    }
                    text = if (description.isEmpty()) title else "$title\n$description"
                    isChecked = choice.selected
                    setOnCheckedChangeListener { _, selected ->
                        choice.selected = selected
                        summary.text = reviewSummary(review, batch)
                    }
                }
            }
        }
        rows.adapter = adapter
        refreshRows = {
            summary.text = reviewSummary(review, batch)
            adapter.notifyDataSetChanged()
            rows.setSelection(0)
        }
        refreshRows()
        if (review.candidates.isNotEmpty() || batch.notes.isNotEmpty())
            panel.addView(rows, LinearLayout.LayoutParams(-1, 0, 1f).apply { topMargin = dp(8) })
        if (review.candidates.isEmpty() && batch.data.groups.none { group -> existing.groups.none { it.equals(group, true) } } &&
            batch.notes.isEmpty()) {
            message(Str.t(R.string.import_review), reviewSummary(review, batch))
            return
        }
        val label = if (review.freshRestore) Str.t(R.string.restore_backup) else Str.t(R.string.import_selected)
        val dialog = secureDialog(AlertDialog.Builder(this, dialogStyle()).setTitle(Str.t(R.string.review_backup))
            .setView(panel.apply { setPadding(dp(18), dp(10), dp(18), dp(8)) })
            .setNegativeButton(Str.t(R.string.cancel), null).setPositiveButton(label, null).create())
        dialog.window?.setLayout(minOf(resources.displayMetrics.widthPixels - dp(24), dp(560)),
            minOf((resources.displayMetrics.heightPixels * .78).toInt(), dp(640)))
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
            val current = local?.data ?: return@setOnClickListener
            val merged = runCatching { review.merge(current) }.getOrElse {
                note(Str.t(R.string.this_import_would_exceed_the_vault)); return@setOnClickListener
            }
            if (merged == current) { note(Str.t(R.string.select_at_least_one_new_account)); return@setOnClickListener }
            val added = merged.accounts.size - current.accounts.size
            commit(merged) {
                dialog.dismiss()
                note(Str.f(R.string.saved_account_s_and_group_s, added, merged.groups.size - current.groups.size))
            }
        }
    }

    private fun reviewSummary(review: ImportReview, batch: ImportBatch): String {
        val count = review.candidates.count { it.selected }
        return Str.f(R.string.review_summary, count, review.candidates.size, review.duplicates, batch.skipped) +
            if (batch.data.groups.isEmpty()) "" else "\n" + Str.f(R.string.groups_in_backup, batch.data.groups.size)
    }

    private fun prepareDownload() {
        passwordForm(Str.t(R.string.download_encrypted_backup), Str.t(R.string.choose_a_folder_for_a_new), Str.t(R.string.choose_folder)) { input ->
            val loaded = local
            if (loaded == null) { input.fill(' '); return@passwordForm }
            val snapshot = LocalVault(loaded.data, loaded.revision)
            work(Str.t(R.string.encrypting_backup), release = backup::cancelDownload, action = {
                try { backup.prepareDownload(snapshot, input) } finally { input.fill(' ') }
            }, success = { token ->
                exportToken?.let(::finishExport)
                if (!folders.beginManual(token)) {
                    backup.cancelDownload(token)
                    note(Str.t(R.string.the_download_could_not_be_prepared))
                    return@work
                }
                exportToken = token
                pick(Picker.EXPORT, Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION or
                        Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION))
                if (picker == null) finishExport(token)
            })
        }
    }

    private fun finishExport(token: String) {
        if (!folders.finishManual(token)) return
        backup.cancelDownload(token)
        if (exportToken == token) exportToken = null
    }

    private fun saveDownload(uri: Uri) {
        val token = exportToken
        if (token == null) {
            note(Str.t(R.string.this_download_expired_start_a_new))
            return
        }
        work(Str.t(R.string.writing_and_verifying_backup), release = { finishExport(token) },
            action = { backup.saveDownload(uri, token) },
            success = { receipt ->
                finishExport(token)
                tab = Tab.BACKUP
                render()
                note(if (receipt) Str.t(R.string.encrypted_backup_saved_and_verified)
                    else Str.t(R.string.encrypted_backup_saved_and_verified_the))
            }, failure = {
                finishExport(token)
                if (it is BackupFiles.DownloadFailure) Words.show(it.message.orEmpty())
                else Str.t(R.string.the_destination_could_not_be_verified)
            })
    }

    private fun setupAutomatic(uri: Uri, flags: Int) {
        val minimum = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        if (flags and minimum != minimum) { note(Str.t(R.string.choose_a_folder_that_grants_read)); return }
        passwordForm(Str.t(R.string.set_automatic_backup_password), Str.t(R.string.use_this_password_to_restore_any), Str.t(R.string.enable_backups)) { input ->
            work(Str.t(R.string.setting_up_backups), release = { it.key.fill(0) }, action = {
                try {
                    val salt = Crypto.random(16)
                    BackupTarget(uri.toString(), salt, Crypto.derive(input, salt), UUID.randomUUID().toString())
                } finally { input.fill(' ') }
            }, success = ::changeTarget)
        }
    }

    private fun changeTarget(target: BackupTarget?) {
        val loaded = local ?: return
        val currentKey = sessionKey ?: return
        if (busy) return
        val key = currentKey.copyOf()
        val next = loaded.copy(target = target)
        work(Str.t(R.string.changing_automatic_backups), release = { it.target?.key?.fill(0) }, action = {
            try {
                backup.changeDestination(loaded.target?.id, target?.id) {
                    folders.changeAutomatic(target?.uri) { store.save(key, next, loaded) }
                }
                loaded.target?.let { runCatching { backup.discardPending(it.id) } }
                next
            } catch (failure: Exception) {
                target?.key?.fill(0)
                throw failure
            } finally { key.fill(0) }
        }, success = {
            loaded.target?.key?.fill(0)
            local = it
            if (nextBackup?.target?.id != target?.id) nextBackup = null
            main.removeCallbacks(backupRetry)
            retryDelay = 5_000L
            render()
            if (target != null) retryBackup()
        }, failure = {
            if (it is SecurityException) Str.t(R.string.this_provider_did_not_grant_ongoing)
            else Str.t(R.string.could_not_save_the_backup_settings)
        })
    }

    private fun retryBackup(report: Boolean = true, verify: Boolean = true) {
        val current = local ?: return
        val target = current.target ?: return
        val session = sessionKey ?: return
        if (preparingBackup) {
            if (report) verifyAfterPreparation = true
            return
        }
        main.removeCallbacks(backupRetry)
        if (busy) {
            if (report) verifyAfterPreparation = true
            main.postDelayed(backupRetry, 1_000)
            return
        }
        preparingBackup = true
        val announce = report || verifyAfterPreparation
        verifyAfterPreparation = false
        val copy = current.copy(target = target.copy(key = target.key.copyOf()))
        val key = session.copyOf()
        operations.execute {
            val prepared = try {
                runCatching {
                    if (backupOwnerClosed || !backup.isCurrentDestination(target.id)) return@runCatching false
                    store.withCommittedRevision(key, target.id) { revision ->
                        if (revision != copy.revision) return@withCommittedRevision null
                        val migrated = backup.recoverQueue(copy, revision)
                        backup.stage(copy, force = verify || announce)
                        migrated
                    }
                }.getOrDefault(false)
            } finally {
                copy.target?.key?.fill(0)
                key.fill(0)
            }
            main.post {
                preparingBackup = false
                val active = local
                if (!isDestroyed && active?.target != null && active.target.id != target.id && verifyAfterPreparation) {
                    retryBackup()
                } else if (!isDestroyed && active?.target?.id == target.id) {
                    if (verifyAfterPreparation || active.revision != current.revision) {
                        retryBackup(report = announce || verifyAfterPreparation, verify = true)
                    } else if (prepared == null) {
                        lock()
                        if (announce) note(Str.t(R.string.the_vault_changed_in_another_window))
                    } else {
                        if (!prepared && backup.isCurrentDestination(target.id)) backup.flagIssue(target.id)
                        scheduleBackup(showResult = announce, verify = verify || announce, preparationPending = !prepared)
                    }
                }
            }
        }
    }

    private fun scheduleBackup(showResult: Boolean = false, verify: Boolean = false, preparationPending: Boolean = false) {
        val current = local ?: return
        val target = current.target ?: return
        val waiting = nextBackup?.takeIf { it.target.id == target.id }
        nextBackup = BackupRequest(BackupFiles.Destination(target.uri, target.id), current.revision,
            showResult || waiting?.report == true, verify || waiting?.verify == true,
            preparationPending || waiting?.preparationPending == true)
        drainBackupRequests()
    }

    private fun drainBackupRequests() {
        if (backupRunning || isDestroyed) return
        val request = nextBackup ?: return
        nextBackup = null
        if (!backup.isCurrentDestination(request.target.id)) return
        backupRunning = true
        publishing.execute {
            val result = runCatching {
                backup.publish(request.target, request.revision, request.verify) { !backupOwnerClosed }
            }
            val state = result.getOrNull()
            val pending = state == null || state.pending || request.preparationPending
            if (pending && !backupOwnerClosed) backup.flagCurrentIssue(request.target.id)
            main.post {
                backupRunning = false
                if (local?.target?.id == request.target.id && resumed && !isDestroyed) {
                    main.removeCallbacks(backupRetry)
                    if (pending || state?.retention == true) {
                        main.postDelayed(backupRetry, retryDelay)
                        retryDelay = (retryDelay * 2).coerceAtMost(300_000)
                    } else retryDelay = 5_000
                    if (tab == Tab.BACKUP && !busy) render()
                    if (request.report) note(when {
                        pending -> Str.t(R.string.backup_pending_torus_will_retry_automatically)
                        state?.verified == true && state.retention -> Str.t(R.string.backup_verified_some_older_files_still)
                        state?.verified == true -> Str.t(R.string.automatic_backup_verified)
                        else -> Str.t(R.string.no_backup_work_was_pending)
                    })
                }
                drainBackupRequests()
            }
        }
    }

    private fun commit(data: VaultData, redraw: Boolean = true, saved: () -> Unit = {}) {
        val current = local ?: return
        val currentKey = sessionKey ?: return
        if (busy) return
        if (data == current.data) { saved(); if (redraw) render(); return }
        val key = currentKey.copyOf()
        val result = current.copy(data = data, revision = Math.incrementExact(current.revision))
        val target = result.target?.let { it.copy(key = it.key.copyOf()) }
        val snapshot = result.copy(target = target)
        work(Str.t(R.string.saving_vault), action = {
            try {
                var staged = true
                store.save(key, snapshot, current) {
                    if (target != null) runCatching { backup.stage(snapshot, replace = true) }
                        .onFailure { backup.flagIssue(target.id, historical = true); staged = false }
                }
                if (target != null) runCatching { backup.trimQueue(target.id) }
                    .onFailure { backup.flagIssue(target.id); staged = false }
                staged
            } finally {
                key.fill(0)
                target?.key?.fill(0)
            }
        }, success = { staged ->
            local = result
            scheduleBackup(preparationPending = !staged)
            saved()
            if (redraw) render()
        }, failure = {
            lock()
            Str.t(R.string.could_not_verify_the_saved_change)
        })
    }

    private fun passwordForm(title: String, description: String, submit: String, use: (CharArray) -> Unit) {
        val first = field(Str.t(R.string.backup_password), secret = true, length = 512)
        val second = field(Str.t(R.string.confirm_backup_password), secret = true, length = 512)
        val panel = column().apply {
            addView(text(description, 14, color = palette.muted))
            addView(text(Str.t(R.string.use_at_least_12_characters_a), 14, color = palette.muted))
            addView(first)
            addView(second)
        }
        form(title, panel, submit) { dialog ->
            val password = take(first)
            val again = take(second)
            val valid = password.size >= 12 && password.any { !it.isWhitespace() } && password.contentEquals(again)
            again.fill(' ')
            if (!valid) { password.fill(' '); note(Str.t(R.string.enter_the_same_password_twice_using)); return@form }
            dialog.dismiss()
            use(password)
        }
    }

    private fun take(field: EditText): CharArray {
        val input = field.text
        return CharArray(input.length) { input[it] }.also { input.clear() }
    }
    private fun validPin(pin: CharArray) = pin.size in 6..32 && pin.all { it in '0'..'9' }

    private fun <T> work(
        label: String,
        release: (T) -> Unit = {},
        action: () -> T,
        success: (T) -> Unit,
        failure: (Throwable) -> String = { Str.t(R.string.the_operation_could_not_be_completed) }
    ) {
        if (busy) return
        busy = true
        val expected = generation
        val progress = secureDialog(AlertDialog.Builder(this, dialogStyle()).setMessage(label).setCancelable(false).create())
        operations.execute {
            val result = runCatching(action)
            val complete: () -> Unit = {
                busy = false
                progress.dismiss()
                if (expected != generation || isDestroyed) {
                    result.onSuccess(release)
                    if (resumed && !isDestroyed) render()
                } else {
                    result.fold(success) { note(failure(it)) }
                    if (pendingResult != null && local != null) processPending()
                }
            }
            main.post {
                if (expected == generation && !isDestroyed && !resumed) deferredWork = complete
                else complete()
            }
        }
    }

    private fun dialogStyle() = if (palette == Palette.light) android.R.style.Theme_Material_Light_Dialog_Alert else android.R.style.Theme_Material_Dialog_Alert

    private fun secureDialog(dialog: AlertDialog): AlertDialog {
        trackedDialog?.dismiss()
        trackedDialog = dialog
        dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        dialog.setOnDismissListener { if (trackedDialog === dialog) trackedDialog = null }
        dialog.show()
        dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        return dialog
    }

    private fun form(title: String, body: View, submit: String, action: (AlertDialog) -> Unit): AlertDialog {
        val page = ScrollView(this).apply {
            setPadding(dp(18), dp(10), dp(18), dp(8))
            clipToPadding = false
            addView(body)
        }
        val dialog = secureDialog(AlertDialog.Builder(this, dialogStyle()).setTitle(title).setView(page)
            .setNegativeButton(Str.t(R.string.cancel), null).setPositiveButton(submit, null).create())
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener { action(dialog) }
        dialog.window?.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        return dialog
    }

    private fun choose(title: String, labels: Array<String>, action: (Int) -> Unit) {
        secureDialog(AlertDialog.Builder(this, dialogStyle()).setTitle(title).setItems(labels) { _, index -> action(index) }
            .setNegativeButton(Str.t(R.string.cancel), null).create())
    }

    private fun confirm(title: String, body: String, button: String, action: () -> Unit) {
        secureDialog(AlertDialog.Builder(this, dialogStyle()).setTitle(title).setMessage(body).setNegativeButton(Str.t(R.string.cancel), null)
            .setPositiveButton(button) { _, _ -> action() }.create())
    }

    private fun message(title: String, body: String) {
        secureDialog(AlertDialog.Builder(this, dialogStyle()).setTitle(title).setMessage(body).setPositiveButton(Str.t(R.string.done), null).create())
    }

    private fun note(value: String) {
        Toast.makeText(this, value, Toast.LENGTH_LONG).show()
    }

    private fun hideKeyboard() {
        currentFocus?.let { focus ->
            getSystemService(InputMethodManager::class.java).hideSoftInputFromWindow(focus.windowToken, 0)
            focus.clearFocus()
        }
    }

    /** Slightly smaller letters for a tab name too long for its space. The English names always fit, so they never change. */
    private fun TextView.fitWord(word: String, space: Int) {
        val needed = paint.measureText(word)
        if (needed > space) setTextSize(android.util.TypedValue.COMPLEX_UNIT_PX, maxOf(textSize * space / needed, textSize * .7f))
    }

    private fun column() = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
    private fun row() = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }

    private fun card(padding: Int = 15) = column().apply {
        setPadding(dp(padding), dp(padding), dp(padding), dp(padding))
        background = rounded(palette.card, dp(17), palette.border)
    }

    private fun addCard(area: LinearLayout, block: View) {
        area.addView(block, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(9) })
    }

    private fun text(value: String, size: Int, strong: Boolean = false, color: Int = palette.ink) = TextView(this).apply {
        text = value
        textSize = size.toFloat()
        setTextColor(color)
        if (strong) setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL), Typeface.BOLD)
        setLineSpacing(dp(2).toFloat(), 1f)
    }

    private fun title(parent: LinearLayout, heading: String, detail: String) {
        parent.addView(text(heading, 30, true).apply { isAccessibilityHeading = true })
        parent.addView(text(detail, 15, color = palette.muted).apply { setPadding(0, dp(4), 0, dp(10)) })
    }

    private fun button(label: String, primary: Boolean = false, action: () -> Unit): Button = Button(this).apply {
        text = label
        isAllCaps = false
        textSize = 14f
        minWidth = dp(44)
        minimumWidth = dp(44)
        minHeight = dp(48)
        minimumHeight = dp(48)
        setTextColor(if (primary) palette.onAccent else palette.ink)
        setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL))
        val base = rounded(if (primary) palette.accent else palette.raised, dp(11))
        background = android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(0x247496b2), base, null)
        setPadding(dp(if (label.length <= 2 && label.none(Char::isLetter)) 8 else 12), dp(6), dp(if (label.length <= 2 && label.none(Char::isLetter)) 8 else 12), dp(6))
        setOnClickListener { action() }
        layoutParams = LinearLayout.LayoutParams(-2, -2).apply { topMargin = dp(3); bottomMargin = dp(3) }
        if (!Str.english()) keepWordsWhole()
    }

    /** Longer languages only: letters a little smaller when a squeezed button would split a word across two lines. */
    private fun Button.keepWordsWhole() = addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
        val lines = layout ?: return@addOnLayoutChangeListener
        val split = (0 until lines.lineCount - 1).any { line ->
            val end = lines.getLineEnd(line)
            end in 1 until text.length && inWord(text[end - 1]) && inWord(text[end])
        }
        if (split && textSize > 10 * resources.displayMetrics.scaledDensity)
            post { setTextSize(android.util.TypedValue.COMPLEX_UNIT_PX, textSize * .93f) }
    }

    private fun inWord(letter: Char) = !Character.isIdeographic(letter.code) &&
        (letter.isLetterOrDigit() || Character.getType(letter) == Character.NON_SPACING_MARK.toInt() || Character.getType(letter) == Character.COMBINING_SPACING_MARK.toInt())

    private fun field(hint: String, secret: Boolean = false, number: Boolean = false, length: Int,
        multiline: Boolean = false): EditText = EditText(this).apply {
        this.hint = hint
        isSaveEnabled = false
        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO
        textSize = 15f
        setTextColor(palette.ink)
        setHintTextColor(palette.muted)
        setSingleLine(!multiline)
        inputType = when {
            number && secret -> InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
            number -> InputType.TYPE_CLASS_NUMBER
            secret && !multiline -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            multiline -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            else -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        }
        if (secret && multiline) transformationMethod = android.text.method.PasswordTransformationMethod.getInstance()
        if (secret) imeOptions = imeOptions or android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
        filters = arrayOf(InputFilter.LengthFilter(length))
        background = rounded(palette.raised, dp(10), palette.border)
        minimumHeight = dp(52)
        setPadding(dp(12), dp(8), dp(12), dp(8))
        layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(7); bottomMargin = dp(3) }
    }

    private fun detail(parent: LinearLayout, caption: String, view: View) {
        parent.addView(text(caption, 14, true).apply { setPadding(0, dp(9), 0, 0) })
        parent.addView(view, LinearLayout.LayoutParams(-1, dp(48)))
    }

    private fun selector(parent: LinearLayout, label: String?, entries: Array<String>, selected: Int, attach: Boolean = true): Spinner {
        val selection = Spinner(this).apply {
            contentDescription = label
            adapter = object : ArrayAdapter<String>(this@MainActivity, android.R.layout.simple_spinner_item, entries) {
                override fun getView(position: Int, view: View?, parent: android.view.ViewGroup): View =
                    text(getItem(position).orEmpty(), 15).apply { gravity = Gravity.CENTER_VERTICAL; setPadding(dp(9), 0, dp(9), 0) }

                override fun getDropDownView(position: Int, view: View?, parent: android.view.ViewGroup): View =
                    text(getItem(position).orEmpty(), 15).apply {
                        minHeight = dp(48); gravity = Gravity.CENTER_VERTICAL
                        setPadding(dp(9), 0, dp(9), 0); setBackgroundColor(palette.card)
                    }
            }
            setSelection(selected.coerceIn(entries.indices))
        }
        if (attach && label != null) detail(parent, label, selection)
        return selection
    }

    private fun toggle(label: String, option: String): CheckBox = CheckBox(this).apply {
        text = label
        isChecked = prefs.getBoolean(option, false)
        setTextColor(palette.ink)
        minHeight = dp(48)
        setOnCheckedChangeListener { _, checked -> prefs.edit().putBoolean(option, checked).apply() }
    }
}
