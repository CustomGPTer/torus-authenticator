// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.torusauthenticator

import android.content.Context
import android.content.Intent
import android.net.Uri
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import org.json.JSONObject

internal class BackupFolderAccess(context: Context) {
    data class ManualExport(val token: String, val uri: String?)
    private data class Automatic(val uri: String?)
    private class State { var automatic: Automatic? = null }

    private val resolver = context.contentResolver
    private val prefs = context.getSharedPreferences("manual-export", Context.MODE_PRIVATE)
    private val state = states.computeIfAbsent(context.noBackupFilesDir.absoluteFile) { State() }

    companion object {
        private const val READ = Intent.FLAG_GRANT_READ_URI_PERMISSION
        private const val WRITE = Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        const val READ_WRITE = READ or WRITE
        private val states = ConcurrentHashMap<File, State>()
    }

    fun initialiseAutomatic(uri: String?) = synchronized(state) {
        if (state.automatic == null) state.automatic = Automatic(uri)
        releaseUnused()
    }

    fun manualExport(): ManualExport? = synchronized(state) {
        prefs.getString("token", null)?.let { ManualExport(it, prefs.getString("uri", null)) }
    }

    fun beginManual(token: String): Boolean = synchronized(state) {
        val previous = prefs.getString("token", null)
        if (previous == token) return@synchronized true
        if (previous != null && !finishManual(previous)) return@synchronized false
        prefs.edit().putString("token", token).remove("uri").remove("flags").commit()
    }

    fun selectManual(token: String, uri: Uri, flags: Int): Boolean = synchronized(state) {
        if (prefs.getString("token", null) != token) return@synchronized false
        val savedUri = prefs.getString("uri", null)
        if (savedUri != null && savedUri != uri.toString()) return@synchronized false
        val acquired = (flags and READ_WRITE) and held(uri).inv()
        // A provider can grant access for the current picker session without persistence.
        val persisted = acquired != 0 && runCatching { resolver.takePersistableUriPermission(uri, acquired) }.isSuccess
        val owned = prefs.getInt("flags", 0) or (if (persisted) acquired else 0)
        val recorded = prefs.edit().putString("uri", uri.toString()).putInt("flags", owned).commit()
        if (!recorded && persisted) queueRelease(uri.toString(), acquired)
        recorded
    }

    fun finishManual(token: String): Boolean = synchronized(state) {
        if (prefs.getString("token", null) != token) return@synchronized true
        val pending = deferred()
        val uri = prefs.getString("uri", null)
        val owned = prefs.getInt("flags", 0)
        if (uri != null && owned != 0) pending.put(uri, pending.optInt(uri) or owned)
        val saved = prefs.edit().remove("token").remove("uri").remove("flags")
            .putString("deferred-releases", pending.toString()).commit()
        if (saved) releaseUnused()
        saved
    }

    fun changeAutomatic(nextUri: String?, save: () -> Unit) = synchronized(state) {
        val previous = checkNotNull(state.automatic).uri
        val uri = nextUri?.let(Uri::parse)
        val newlyGranted = if (uri == null) 0 else READ_WRITE and held(uri).inv()
        if (uri != null && newlyGranted != 0) resolver.takePersistableUriPermission(uri, newlyGranted)
        try { save() }
        catch (failure: Exception) {
            if (nextUri != null && previous != nextUri) queueRelease(nextUri, newlyGranted)
            throw failure
        }
        state.automatic = Automatic(nextUri)
        if (previous != null && previous != nextUri) queueRelease(previous, READ_WRITE)
        else releaseUnused()
    }

    private fun held(uri: Uri): Int {
        val current = resolver.persistedUriPermissions.firstOrNull { it.uri == uri }
        return (if (current?.isReadPermission == true) READ else 0) or
            (if (current?.isWritePermission == true) WRITE else 0)
    }

    private fun deferred() = JSONObject(prefs.getString("deferred-releases", "{}") ?: "{}")

    private fun queueRelease(uri: String, flags: Int) {
        if (flags == 0) return
        val pending = deferred()
        pending.put(uri, pending.optInt(uri) or flags)
        if (prefs.edit().putString("deferred-releases", pending.toString()).commit()) releaseUnused()
    }

    private fun releaseUnused() {
        // A recreated process must read the vault before it can release a shared folder grant.
        val automatic = state.automatic ?: return
        val pending = deferred()
        if (pending.length() == 0) return
        val manualUri = prefs.getString("uri", null)
        var owned = prefs.getInt("flags", 0)
        val names = pending.keys()
        while (names.hasNext()) {
            val name = names.next()
            val flags = pending.getInt(name)
            when (name) {
                automatic.uri -> names.remove()
                manualUri -> { owned = owned or flags; names.remove() }
                else -> {
                    val released = runCatching {
                        val uri = Uri.parse(name)
                        val existing = flags and held(uri)
                        if (existing != 0) resolver.releasePersistableUriPermission(uri, existing)
                    }.isSuccess
                    if (released) names.remove()
                }
            }
        }
        prefs.edit().putInt("flags", owned).putString("deferred-releases", pending.toString()).commit()
    }
}
