// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package android.provider

import android.content.ContentResolver
import android.content.Context
import android.net.Uri

object DocumentsContract {
    object Document {
        const val COLUMN_DOCUMENT_ID = "id"
        const val COLUMN_DISPLAY_NAME = "name"
    }
    fun getTreeDocumentId(uri: Uri): String = "root"
    fun isTreeUri(uri: Uri): Boolean = "/tree/" in uri.toString()
    fun isDocumentUri(context: Context, uri: Uri): Boolean = "/document/" in uri.toString()
    fun buildDocumentUriUsingTree(tree: Uri, id: String) = Uri.parse("$tree/document/$id")
    fun buildChildDocumentsUriUsingTree(tree: Uri, id: String) = Uri.parse("$tree/children")
    fun createDocument(resolver: ContentResolver, parent: Uri, type: String, name: String) = resolver.create(parent, name)
    fun deleteDocument(resolver: ContentResolver, uri: Uri) = resolver.delete(uri)
}

object OpenableColumns {
    const val DISPLAY_NAME = "name"
}

object Settings {
    object Global {
        const val BOOT_COUNT = "boot_count"
        fun getInt(resolver: ContentResolver, name: String, fallback: Int) = fallback
    }
}
