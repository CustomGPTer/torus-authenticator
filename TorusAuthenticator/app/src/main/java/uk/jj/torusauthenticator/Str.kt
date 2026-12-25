// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.torusauthenticator

import android.app.Activity
import android.content.Context
import android.content.res.Configuration
import android.os.LocaleList
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

/** On-screen text, read from res/values/strings.xml in the phone's language or the one chosen in the app. */
internal object Str {
    private const val PREFS = "appearance"
    private const val KEY = "app_language"
    @Volatile private lateinit var app: Context
    @Volatile private var fixed: Pair<String, Context>? = null

    /** Languages the app has text for, in the order shown, with each name in its own language. Keep res/xml/locales_config.xml in step. */
    val LANGUAGES = listOf("en" to "English", "zh-CN" to "简体中文", "de" to "Deutsch", "es" to "Español", "fr" to "Français",
        "pt-BR" to "Português (Brasil)", "ru" to "Русский", "hi" to "हिन्दी")

    fun t(id: Int): String = context().getString(id)

    fun f(id: Int, vararg args: Any): String = context().getString(id, *args)

    /** Counted text, with the right plural form for the language. */
    fun q(id: Int, count: Int, vararg args: Any): String = context().resources.getQuantityString(id, count, *args)

    /** The in-app choice: "" follows the phone (and Android's App languages); a tag from LANGUAGES fixes the language. */
    fun language(): String = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY, "").orEmpty()
        .takeIf { tag -> LANGUAGES.any { it.first == tag } }.orEmpty()

    fun choose(tag: String) { app.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY, tag).commit() }

    /** The name shown in Settings, written in its own language. */
    fun name(tag: String): String = LANGUAGES.firstOrNull { it.first == tag }?.second ?: t(R.string.language_automatic)

    fun english() = t(R.string.language_code) == "en"

    /** A date and time as the language writes it. In English the phone's own month names are kept. */
    fun date(millis: Long): String {
        val phone = Locale.getDefault(Locale.Category.FORMAT)
        val locale = if (!english()) Locale.forLanguageTag(t(R.string.language_code)) else if (phone.language == "en") phone else Locale.UK
        return DateTimeFormatter.ofPattern(t(R.string.date_pattern), locale).withZone(ZoneId.systemDefault()).format(Instant.ofEpochMilli(millis))
    }

    /** Call from attachBaseContext so a screen and its dialogs use the chosen language. */
    fun apply(activity: Activity) {
        app = activity.applicationContext
        val tag = language()
        if (tag.isNotEmpty()) activity.applyOverrideConfiguration(only(tag))
    }

    private fun only(tag: String) = Configuration().apply { setLocales(LocaleList.forLanguageTags(tag)) }

    /** The app's context in the language being shown. */
    private fun context(): Context {
        val tag = language()
        if (tag.isEmpty()) return app
        fixed?.let { if (it.first == tag) return it.second }
        return app.createConfigurationContext(only(tag)).also { fixed = tag to it }
    }
}
