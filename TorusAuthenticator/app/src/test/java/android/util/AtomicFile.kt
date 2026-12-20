// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package android.util

import java.io.File
import java.io.FileOutputStream

class AtomicFile(val baseFile: File) {
    private val staged = File(baseFile.path + ".new")
    fun openRead() = baseFile.inputStream()
    fun startWrite() = staged.outputStream()
    fun finishWrite(output: FileOutputStream) {
        output.close()
        if (failRename) { failRename = false; return }
        check(staged.renameTo(baseFile))
    }
    fun failWrite(output: FileOutputStream) { output.close(); staged.delete() }
    fun delete() { staged.delete(); baseFile.delete() }
    companion object { var failRename = false }
}
