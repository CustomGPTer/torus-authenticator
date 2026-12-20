// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package android.content

import android.net.Uri
import java.io.File
import java.io.InputStream
import java.io.OutputStream

class Intent {
    companion object {
        const val FLAG_GRANT_READ_URI_PERMISSION = 1
        const val FLAG_GRANT_WRITE_URI_PERMISSION = 2
    }
}

data class UriPermission(val uri: Uri, val isReadPermission: Boolean, val isWritePermission: Boolean)

class Cursor(private val rows: List<List<String>>) : AutoCloseable {
    private var position = -1
    fun moveToFirst(): Boolean { position = 0; return position in rows.indices }
    fun moveToNext(): Boolean { position++; return position in rows.indices }
    fun getString(column: Int): String = rows[position][column]
    override fun close() = Unit
}

abstract class ContentResolver {
    private val grants = mutableMapOf<Uri, Int>()
    val persistedUriPermissions: List<UriPermission>
        get() = grants.map { (uri, flags) -> UriPermission(uri, flags and 1 != 0, flags and 2 != 0) }
    fun takePersistableUriPermission(uri: Uri, flags: Int) { grants[uri] = (grants[uri] ?: 0) or flags }
    fun releasePersistableUriPermission(uri: Uri, flags: Int) {
        val remaining = (grants[uri] ?: 0) and flags.inv()
        if (remaining == 0) grants.remove(uri) else grants[uri] = remaining
    }
    abstract fun openInputStream(uri: Uri): InputStream?
    abstract fun openOutputStream(uri: Uri, mode: String): OutputStream?
    abstract fun create(uri: Uri, name: String): Uri?
    abstract fun delete(uri: Uri): Boolean
    abstract fun query(uri: Uri, columns: Array<String>, selection: String?, args: Array<String>?, order: String?): Cursor?
}

class Context(val noBackupFilesDir: File, val contentResolver: ContentResolver) {
    private val prefs = mutableMapOf<String, SharedPreferences>()
    fun getSharedPreferences(name: String, mode: Int) = prefs.getOrPut(name) { SharedPreferences() }
    companion object { const val MODE_PRIVATE = 0 }
}

class SharedPreferences {
    private val values = mutableMapOf<String, Any>()
    var failNext = false
    fun getInt(key: String, fallback: Int) = values[key] as? Int ?: fallback
    fun getLong(key: String, fallback: Long) = values[key] as? Long ?: fallback
    fun getBoolean(key: String, fallback: Boolean) = values[key] as? Boolean ?: fallback
    fun getString(key: String, fallback: String?) = values[key] as? String ?: fallback
    fun edit() = Editor()
    inner class Editor {
        private val changes = mutableMapOf<String, Any>()
        private val removals = mutableSetOf<String>()
        private var clear = false
        fun putInt(key: String, value: Int) = apply { changes[key] = value }
        fun putLong(key: String, value: Long) = apply { changes[key] = value }
        fun putBoolean(key: String, value: Boolean) = apply { changes[key] = value }
        fun putString(key: String, value: String) = apply { changes[key] = value }
        fun remove(key: String) = apply { removals.add(key) }
        fun clear() = apply { clear = true }
        fun commit(): Boolean {
            if (failNext) { failNext = false; return false }
            if (clear) values.clear()
            removals.forEach(values::remove)
            values.putAll(changes)
            return true
        }
    }
}
