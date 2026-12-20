// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.torusauthenticator

import android.content.ContentResolver
import android.content.Context
import android.content.Cursor
import android.net.Uri
import android.util.AtomicFile
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.io.FileNotFoundException
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class BackupRegressionTests {
    private class Provider : ContentResolver() {
        data class Entry(var name: String, var bytes: ByteArray = byteArrayOf())
        val files = mutableMapOf<String, Entry>()
        val omitted = mutableSetOf<String>()
        val emptyMetadata = mutableSetOf<String>()
        val unavailable = mutableSetOf<String>()
        var writes = 0
        var throwAfterClose = false
        var denyReadAfterWrite = false
        var beforeList: () -> Unit = {}
        var afterOpenRead: (String) -> Unit = {}
        var beforeWrite: (String) -> Unit = {}
        var truncate = false
        var failWrite = false
        var pathBasedIds = false
        var renameOnCreate: (String) -> String = { it }
        var delayMetadata = false
        var deletions = 0
        private var nextId = 0

        private fun id(uri: Uri) = uri.toString().substringAfterLast('/')
        override fun openInputStream(uri: Uri): java.io.InputStream? {
            val id = id(uri)
            if (id in unavailable) throw FileNotFoundException("Temporarily unavailable")
            val stream = files[id]?.bytes?.inputStream()
            afterOpenRead(id)
            return stream
        }
        override fun openOutputStream(uri: Uri, mode: String): ByteArrayOutputStream? {
            val id = id(uri)
            beforeWrite(id)
            if (failWrite) throw IOException("Provider temporarily unavailable.")
            val entry = files[id] ?: return null
            writes++
            return object : ByteArrayOutputStream() {
                override fun close() {
                    entry.bytes = if (truncate) toByteArray().copyOf(count / 2) else toByteArray()
                    if (denyReadAfterWrite) unavailable += id
                    if (throwAfterClose) throw IOException("Close failed after saving output")
                }
            }
        }

        override fun create(uri: Uri, name: String): Uri {
            val label = renameOnCreate(name)
            val id = if (pathBasedIds) label else (++nextId).toString()
            check(id !in files) { "A document at this path already exists." }
            files[id] = Entry(label)
            return Uri.parse("content://fixture/tree/root/document/$id")
        }

        override fun delete(uri: Uri): Boolean {
            deletions++
            return files.remove(id(uri)) != null
        }

        override fun query(uri: Uri, columns: Array<String>, selection: String?, args: Array<String>?, order: String?): Cursor {
            val documents = if (id(uri) == "children") {
                beforeList()
                files.filterKeys { it !in omitted }
            } else files.filterKeys { it == id(uri) && it !in emptyMetadata && !delayMetadata }
            return Cursor(documents.map { (id, entry) -> columns.map { if (it == "id") id else entry.name } })
        }
    }

    private class Fixture(directory: File) {
        val root = Uri.parse("content://fixture/tree/root")
        val provider = Provider()
        val context = Context(directory, provider)
        val folders = BackupFolderAccess(context)
        var now = 1_800_000_000_000L
        val backup = BackupFiles(context) { now }
        val target = BackupTarget(root.toString(), ByteArray(16) { 7 }, ByteArray(32) { 12 }, "59ac1f06-2418-491f-af90-10b8bda3f10a")
        val destination = BackupFiles.Destination(target.uri, target.id)
        val queue = File(directory, "encrypted-pending")
        val manual = File(directory, "portable-export-pending")
        init { backup.initialiseDestination(target.id) }

        fun local(revision: Long) = LocalVault(
            VaultData(listOf(Account("Example", "Fixture", "JBSWY3DPEHPK3PXP", kind = Kind.HOTP, counter = revision.toULong(),
                id = "d591a4f5-e6cb-4c95-a128-e9646862ab3b"))),
            revision, target
        )
        fun publish(revision: Long, verify: Boolean = false, active: () -> Boolean = { true }) =
            backup.publish(destination, revision, verify, active)

        fun stageAndPublish(revision: Long) {
            backup.stage(local(revision))
            assertTrue(publish(revision).verified)
        }
    }

    private fun fixture(test: (Fixture) -> Unit) {
        val directory = Files.createTempDirectory("torus-provider-test").toFile()
        try { test(Fixture(directory)) }
        finally { AtomicFile.failRename = false; directory.deleteRecursively() }
    }

    @Test
    fun legacySnapshotSurvivesAtomicMigrationFailure() = fixture { f ->
        val original = f.local(1)
        val legacy = File(f.queue, f.target.id + ".00000000000000000001")
        val bytes = PortableBackup.encode(original.data, f.target.key, f.target.salt)
        legacy.writeBytes(bytes)
        AtomicFile.failRename = true
        assertFalse(f.backup.recoverQueue(f.local(2), 2))
        assertTrue(legacy.readBytes().contentEquals(bytes))
        assertTrue(f.backup.recoverQueue(f.local(2), 2))
        assertFalse(legacy.exists())
        assertTrue(f.publish(2).verified)
        assertEquals(original.data, PortableBackup.validated(f.provider.files.values.single().bytes, f.target.key))
    }

    @Test
    fun switchingDuringListingPreventedFromCreatingAnOldFile() = fixture { f ->
        var active = true
        f.backup.stage(f.local(1))
        f.provider.beforeList = { f.backup.changeDestination(f.target.id, null) { active = false } }
        assertFalse(f.publish(1) { active }.verified)
        assertTrue(f.provider.files.isEmpty())
        assertTrue(f.queue.listFiles().orEmpty().any { it.name.endsWith(".queue") })
    }

    @Test
    fun partialListingDoesNotForgetAReadableTrackedFile() = fixture { f ->
        (1L..5).forEach(f::stageAndPublish)
        f.provider.omitted.add("1")
        f.stageAndPublish(6)
        assertEquals((1..6).map(Int::toString), f.provider.files.keys.toList())
        f.provider.omitted.clear()
        f.stageAndPublish(7)
        assertEquals(7, f.provider.files.size)
        assertEquals(0, f.provider.deletions)
        assertFalse(f.backup.retention(f.target.id))
    }

    @Test
    fun oneRetryRegeneratesACorruptCurrentSnapshot() = fixture { f ->
        f.backup.stage(f.local(1))
        f.queue.listFiles()!!.single().writeBytes(byteArrayOf(1, 2, 3))
        f.backup.stage(f.local(1), force = true)
        assertTrue(f.publish(1, verify = true).verified)
        assertEquals(f.local(1).data, PortableBackup.validated(f.provider.files.values.single().bytes, f.target.key))
    }

    @Test
    fun truncatedNewDownloadIsIdentifiedAndItsContentsAreLeftToTheUser() = fixture { f ->
        f.provider.truncate = true
        val token = f.backup.prepareDownload(f.local(1), "test backup passphrase".toCharArray())
        val retained = assertThrows(BackupFiles.DownloadFailure::class.java) { f.backup.saveDownload(f.root, token) }
        assertTrue(retained.message.orEmpty().contains(f.provider.files.values.single().name))
        assertEquals(-1L, f.backup.verifiedRevision())
        assertEquals(0, f.provider.deletions)
    }

    @Test
    fun verifiedDownloadSurvivesReceiptFailureAndResumesAfterRecreation() = fixture { f ->
        val password = "test backup passphrase".toCharArray()
        val token = f.backup.prepareDownload(f.local(1), password)
        val reopened = BackupFiles(f.context) { f.now }
        f.context.getSharedPreferences("backup-status", Context.MODE_PRIVATE).failNext = true
        assertFalse(reopened.saveDownload(f.root, token))
        assertEquals(f.local(1).data, PortableBackup.read(f.provider.files.values.single().bytes, password))
        f.provider.failWrite = true
        assertTrue(BackupFiles(f.context) { f.now }.saveDownload(f.root, token))
        assertEquals(1, f.provider.writes)
    }

    @Test
    fun deletedVerifiedBackupCanBeReplaced() = fixture { f ->
        f.stageAndPublish(1)
        f.provider.files.clear()
        f.backup.stage(f.local(1), force = true)
        assertTrue(f.publish(1, verify = true).verified)
        assertEquals(1, f.provider.files.size)
    }

    @Test
    fun providerOutagePreservesQueueUntilItCanBeRetried() = fixture { f ->
        f.backup.stage(f.local(1))
        f.provider.failWrite = true
        assertTrue(f.publish(1).pending)
        assertEquals(1, f.queue.listFiles()!!.count { it.name.endsWith(".queue") })
        f.provider.failWrite = false
        assertTrue(f.publish(1, verify = true).verified)
    }

    @Test
    fun corruptStagingCannotBeVerifiedAfterRecreation() = fixture { f ->
        val token = f.backup.prepareDownload(f.local(1), "synthetic portable password".toCharArray())
        RandomAccessFile(f.manual, "rw").use { file ->
            file.seek(file.length() - 33)
            val byte = file.readUnsignedByte()
            file.seek(file.length() - 33)
            file.write(byte xor 1)
        }
        assertThrows(BackupFiles.DownloadFailure::class.java) {
            BackupFiles(f.context) { f.now }.saveDownload(f.root, token)
        }
        assertEquals(0, f.provider.writes)
        assertEquals(-1L, f.backup.verifiedRevision())
        assertTrue(f.provider.files.isEmpty())
    }

    @Test
    fun resumedExportPreservesUnrelatedValidBackupAtSameUri() = fixture { f ->
        val pass = "synthetic portable password".toCharArray()
        val salt = ByteArray(16) { 4 }
        val unrelated = PortableBackup.encode(f.local(1).data, Crypto.derive(pass, salt), salt)
        val token = f.backup.prepareDownload(f.local(2), pass)
        val destination = f.provider.create(f.root, "other-copy.torus2fa")
        f.provider.files.values.single().bytes = unrelated
        assertThrows(BackupFiles.DownloadFailure::class.java) {
            BackupFiles(f.context) { f.now }.saveDownload(destination, token)
        }
        assertTrue(f.provider.files.values.single().bytes.contentEquals(unrelated))
        assertEquals(0, f.provider.writes)
        assertEquals(-1L, f.backup.verifiedRevision())
    }

    @Test
    fun resumedDownloadNeverWritesToThePreviousUriEvenIfChangedAfterRead() = fixture { f ->
        val pass = "synthetic portable password".toCharArray()
        val token = f.backup.prepareDownload(f.local(1), pass)
        f.provider.truncate = true
        assertThrows(BackupFiles.DownloadFailure::class.java) { f.backup.saveDownload(f.root, token) }
        val salt = ByteArray(16) { 4 }
        val unrelated = PortableBackup.encode(f.local(9).data, Crypto.derive(pass, salt), salt)
        val previous = f.provider.files.getValue("1")
        previous.bytes = byteArrayOf()
        f.provider.truncate = false
        f.provider.afterOpenRead = { if (it == "1") previous.bytes = unrelated }
        assertTrue(BackupFiles(f.context) { f.now }.saveDownload(f.root, token))
        assertEquals(f.local(9).data, PortableBackup.read(previous.bytes, pass))
        assertEquals(f.local(1).data, PortableBackup.read(f.provider.files.getValue("2").bytes, pass))
        assertTrue(previous.name != f.provider.files.getValue("2").name)
        assertEquals(2, f.provider.writes)
    }

    @Test
    fun stalledManualProviderDoesNotBlockStagingCleanup() = fixture { f ->
        val token = f.backup.prepareDownload(f.local(1), "test backup passphrase".toCharArray())
        val started = CountDownLatch(1)
        val resume = CountDownLatch(1)
        val workers = Executors.newFixedThreadPool(2)
        try {
            f.provider.beforeWrite = {
                started.countDown()
                check(resume.await(10, TimeUnit.SECONDS))
            }
            val download = workers.submit<Boolean> { f.backup.saveDownload(f.root, token) }
            assertTrue(started.await(3, TimeUnit.SECONDS))
            workers.submit { BackupFiles(f.context) { f.now }.expireDownloads() }.get(3, TimeUnit.SECONDS)
            assertFalse(download.isDone)
            resume.countDown()
            assertTrue(download.get(3, TimeUnit.SECONDS))
        } finally {
            resume.countDown()
            workers.shutdownNow()
        }
    }

    @Test
    fun staleWindowCannotPruneCommittedSameFolderSnapshots() = fixture { f ->
        for (revision in 1L..3L) f.backup.stage(f.local(revision))
        f.backup.stage(f.local(4), replace = true)
        val stale = BackupFiles(f.context) { f.now }
        assertFalse(stale.recoverQueue(f.local(1), 3))
        assertEquals(4, f.queue.listFiles()!!.size)
        assertTrue(f.backup.recoverQueue(f.local(3), 3))
        assertEquals(3, f.queue.listFiles()!!.size)
        assertTrue(f.publish(3, verify = true).verified)
        assertEquals((1L..3L).map { f.local(it).data }, f.provider.files.values.map { PortableBackup.validated(it.bytes, f.target.key) })
        assertFalse(f.backup.gap(f.target.id))
    }

    @Test
    fun automaticRetryReplacesRemovedPendingDocument() = fixture { f ->
        f.provider.denyReadAfterWrite = true
        f.backup.stage(f.local(1))
        assertTrue(f.publish(1).pending)
        f.provider.files.remove("1")
        f.provider.denyReadAfterWrite = false
        assertTrue(f.publish(1, verify = true).verified)
        assertEquals(setOf("2"), f.provider.files.keys)
        assertEquals(f.local(1).data, PortableBackup.validated(f.provider.files.getValue("2").bytes, f.target.key))
        assertFalse(f.backup.issue(f.target.id))
    }

    @Test
    fun automaticRetryPreservesRepurposedDocumentAndBackfillsTheRevision() = fixture { f ->
        f.provider.denyReadAfterWrite = true
        f.backup.stage(f.local(1))
        assertTrue(f.publish(1).pending)
        val unrelated = PortableBackup.encode(f.local(8).data, f.target.key, f.target.salt)
        f.provider.files.getValue("1").bytes = unrelated
        f.provider.unavailable.clear()
        f.provider.denyReadAfterWrite = false
        f.backup.stage(f.local(2))
        val result = f.publish(2, verify = true)
        assertTrue(result.verified)
        assertFalse(result.pending)
        assertFalse(result.retention)
        assertTrue(f.provider.files.getValue("1").bytes.contentEquals(unrelated))
        assertEquals(f.local(1).data, PortableBackup.validated(f.provider.files.getValue("2").bytes, f.target.key))
        assertEquals(f.local(2).data, PortableBackup.validated(f.provider.files.getValue("3").bytes, f.target.key))
    }

    @Test
    fun verificationPreservesBackupRenamedDuringTheRead() = fixture { f ->
        (1L..5L).forEach(f::stageAndPublish)
        var reads = 0
        val original = f.provider.files.getValue("1")
        f.provider.afterOpenRead = { if (it == "1" && ++reads == 1) original.name = "keep-this-copy.torus2fa" }
        f.stageAndPublish(6)
        assertEquals(1, reads)
        assertEquals("keep-this-copy.torus2fa", f.provider.files.getValue("1").name)
        assertEquals(f.local(1).data, PortableBackup.validated(original.bytes, f.target.key))
    }

    @Test
    fun retentionTracksDocumentThroughTemporaryLossOfAllThreeProviderResponses() = fixture { f ->
        (1L..5).forEach(f::stageAndPublish)
        f.provider.omitted += "1"
        f.provider.emptyMetadata += "1"
        f.provider.unavailable += "1"
        f.stageAndPublish(6)
        assertTrue(f.backup.retention(f.target.id))
        assertEquals(6, f.provider.files.size)
        f.provider.omitted.clear()
        f.provider.emptyMetadata.clear()
        f.provider.unavailable.clear()
        f.stageAndPublish(7)
        assertEquals((1..7).map(Int::toString).toSet(), f.provider.files.keys)
        assertFalse(f.backup.retention(f.target.id))
    }

    @Test
    fun retentionRetiresConfirmedAbsenceOnlyAfterSeparatedObservations() = fixture { f ->
        (1L..5).forEach(f::stageAndPublish)
        f.provider.files.remove("1")
        assertTrue(f.publish(5, verify = true).retention)
        f.now += 60_000
        assertTrue(f.publish(5, verify = true).retention)
        f.now += 24 * 60 * 60 * 1000L
        assertFalse(f.publish(5, verify = true).retention)
    }

    @Test
    fun renamedBackupIsPreservedOutsideFiveManagedCopies() = fixture { f ->
        (1L..5).forEach(f::stageAndPublish)
        val old = f.provider.files.getValue("1").apply { name = "Keep-long-term.torus2fa" }.bytes.copyOf()
        f.stageAndPublish(6)
        f.stageAndPublish(7)
        assertEquals(7, f.provider.files.size)
        assertEquals("Keep-long-term.torus2fa", f.provider.files.getValue("1").name)
        assertTrue(f.provider.files.getValue("1").bytes.contentEquals(old))
        assertTrue(f.provider.files.containsKey("2"))
        assertFalse(f.backup.retention(f.target.id))
    }

    @Test
    fun automaticCloseErrorKeepsAndVerifiesTheCompleteFile() = fixture { f ->
        f.provider.throwAfterClose = true
        f.stageAndPublish(1)
        assertEquals(1L, f.backup.targetRevision(f.target.id))
        assertEquals(f.local(1).data, PortableBackup.validated(f.provider.files.values.single().bytes, f.target.key))
        assertEquals(1, f.provider.writes)
        assertTrue(f.queue.listFiles().orEmpty().isEmpty())
    }

    @Test
    fun unreadableAfterAutomaticWriteReusesTheSameDocumentOnceReadable() = fixture { f ->
        f.provider.denyReadAfterWrite = true
        f.backup.stage(f.local(1))
        assertTrue(f.publish(1).pending)
        assertEquals(1, f.provider.files.size)
        assertEquals(-1L, f.backup.targetRevision(f.target.id))
        assertTrue(f.publish(1).pending)
        assertEquals(1, f.provider.writes)
        f.provider.unavailable.clear()
        f.provider.denyReadAfterWrite = false
        val reopened = BackupFiles(f.context) { f.now }
        assertTrue(reopened.publish(f.destination, 1, true) { true }.verified)
        assertEquals(1, f.provider.writes)
        assertEquals(1, f.provider.files.size)
    }

    @Test
    fun aDeletedPathBasedIdIsReplacedOnTheFirstRetry() = fixture { f ->
        f.provider.pathBasedIds = true
        f.provider.denyReadAfterWrite = true
        f.backup.stage(f.local(1))
        assertTrue(f.publish(1).pending)
        val old = f.provider.files.keys.single()
        f.provider.files.remove(old)
        f.provider.denyReadAfterWrite = false
        val retry = f.publish(1, verify = true)
        assertTrue(retry.verified)
        assertFalse(retry.pending)
        assertFalse(f.provider.files.containsKey(old))
        assertEquals(f.local(1).data, PortableBackup.validated(f.provider.files.values.single().bytes, f.target.key))
        assertTrue(f.backup.unverifiedOutputs(f.target.id).isEmpty())
    }

    @Test
    fun failedManualReadbackPreservesTheNewContentsAtTheSameUri() = fixture { f ->
        val pass = "synthetic portable password".toCharArray()
        val salt = ByteArray(16) { 4 }
        val replacement = PortableBackup.encode(f.local(9).data, Crypto.derive(pass, salt), salt)
        f.provider.truncate = true
        f.provider.afterOpenRead = { f.provider.files[it]?.bytes = replacement }
        val token = f.backup.prepareDownload(f.local(1), pass)
        val failure = assertThrows(BackupFiles.DownloadFailure::class.java) { f.backup.saveDownload(f.root, token) }
        val retained = f.provider.files.values.single()
        assertEquals(f.local(9).data, PortableBackup.read(retained.bytes, pass))
        assertTrue(failure.message.orEmpty().contains(retained.name))
        assertEquals(0, f.provider.deletions)
        assertEquals(-1L, f.backup.verifiedRevision())
    }

    @Test
    fun failedAutomaticReadbackPreservesAndNamesTheUnverifiedFile() = fixture { f ->
        val replacement = PortableBackup.encode(f.local(9).data, f.target.key, f.target.salt)
        f.provider.truncate = true
        f.provider.afterOpenRead = { f.provider.files[it]?.bytes = replacement }
        f.backup.stage(f.local(1))
        assertTrue(f.publish(1).pending)
        val retained = f.provider.files.values.single()
        assertEquals(f.local(9).data, PortableBackup.validated(retained.bytes, f.target.key))
        assertEquals(listOf(retained.name), BackupFiles(f.context).unverifiedOutputs(f.target.id))
        f.provider.truncate = false
        f.provider.afterOpenRead = {}
        assertTrue(f.publish(1, verify = true).verified)
        assertEquals(f.local(9).data, PortableBackup.validated(retained.bytes, f.target.key))
        assertEquals(0, f.provider.deletions)
    }

    @Test
    fun verificationPrunesOnlyLedgerRecordsAndPreservesASameNameReplacement() = fixture { f ->
        (1L..5L).forEach(f::stageAndPublish)
        val replaced = f.provider.files.getValue("1")
        val substitute = PortableBackup.encode(f.local(9).data, f.target.key, f.target.salt)
        f.provider.afterOpenRead = { if (it == "1") replaced.bytes = substitute }
        f.stageAndPublish(6)
        f.stageAndPublish(7)
        assertEquals(7, f.provider.files.size)
        assertEquals(0, f.provider.deletions)
        assertEquals(f.local(9).data, PortableBackup.validated(f.provider.files.getValue("1").bytes, f.target.key))
        val ledger = f.context.getSharedPreferences("backup-status", 0).getString("documents.${f.target.id}", "[]")
        assertEquals(5, org.json.JSONArray(ledger).length())
    }

    @Test
    fun manualDownloadSucceedsWithDelayedMetadataAndProviderAdjustedNames() = fixture { f ->
        val pass = "synthetic portable password".toCharArray()
        f.provider.delayMetadata = true
        f.provider.renameOnCreate = { "Encrypted-$it" }
        val token = f.backup.prepareDownload(f.local(1), pass)
        assertTrue(f.backup.saveDownload(f.root, token))
        val file = f.provider.files.values.single()
        assertTrue(file.name.startsWith("Encrypted-"))
        assertEquals(f.local(1).data, PortableBackup.read(file.bytes, pass))
        assertEquals(1, f.provider.writes)
        assertTrue(BackupFiles(f.context) { f.now }.saveDownload(f.root, token))
        assertEquals(1, f.provider.files.size)
    }

    @Test
    fun autoEnabledAfterManualSelectionKeepsTheSharedFolderGrant() = fixture { f ->
        val permissions = BackupFolderAccess.READ_WRITE
        f.folders.initialiseAutomatic(null)
        assertTrue(f.folders.beginManual("download"))
        assertTrue(f.folders.selectManual("download", f.root, permissions))
        val other = BackupFolderAccess(f.context)
        other.changeAutomatic(f.root.toString()) {}
        assertTrue(f.folders.finishManual("download"))
        assertEquals(f.root, f.provider.persistedUriPermissions.single().uri)
        other.changeAutomatic(null) {}
        assertTrue(f.provider.persistedUriPermissions.isEmpty())
    }

    @Test
    fun manualExportKeepsTheGrantAfterAutomaticBackupMovesToAnotherFolder() = fixture { f ->
        f.folders.initialiseAutomatic(null)
        f.folders.changeAutomatic(f.root.toString()) {}
        assertTrue(f.folders.beginManual("download"))
        assertTrue(f.folders.selectManual("download", f.root, BackupFolderAccess.READ_WRITE))
        val next = Uri.parse("content://fixture/tree/next")
        BackupFolderAccess(f.context).changeAutomatic(next.toString()) {}
        assertEquals(setOf(f.root, next), f.provider.persistedUriPermissions.map { it.uri }.toSet())
        assertTrue(f.folders.finishManual("download"))
        assertEquals(next, f.provider.persistedUriPermissions.single().uri)
    }

    @Test
    fun aCancelledExportBeforeVaultUnlockCannotRevokeAnAutomaticFolderGrant() = fixture { f ->
        assertTrue(f.folders.beginManual("download"))
        assertTrue(f.folders.selectManual("download", f.root, BackupFolderAccess.READ_WRITE))
        assertTrue(f.folders.finishManual("download"))
        assertEquals(f.root, f.provider.persistedUriPermissions.single().uri)
        BackupFolderAccess(f.context).initialiseAutomatic(f.root.toString())
        assertEquals(f.root, f.provider.persistedUriPermissions.single().uri)
    }

    @Test
    fun rolledBackAutomaticSettingsLeaveTheManualGrantForItsOwner() = fixture { f ->
        f.folders.initialiseAutomatic(null)
        assertTrue(f.folders.beginManual("download"))
        assertTrue(f.folders.selectManual("download", f.root, BackupFolderAccess.READ_WRITE))
        assertThrows(IllegalStateException::class.java) {
            BackupFolderAccess(f.context).changeAutomatic(f.root.toString()) { error("Failed vault commit") }
        }
        assertEquals(1, f.provider.persistedUriPermissions.size)
        assertTrue(f.folders.finishManual("download"))
        assertTrue(f.provider.persistedUriPermissions.isEmpty())
    }

    @Test
    fun changingDestinationInAnotherOwnerFencesOldPublisherAndLateInitialisation() = fixture { f ->
        val second = BackupFiles(f.context) { f.now }
        val newId = "9a330438-bf9e-48ba-8c30-d3098c7e3e1c"
        f.backup.stage(f.local(1))
        f.provider.beforeList = {
            second.changeDestination(f.target.id, newId) {}
            f.backup.initialiseDestination(f.target.id)
        }
        assertFalse(f.publish(1).verified)
        assertTrue(f.provider.files.isEmpty())
        assertTrue(second.isCurrentDestination(newId))
        assertFalse(f.backup.isCurrentDestination(f.target.id))
        assertThrows(IllegalStateException::class.java) {
            f.backup.changeDestination(f.target.id, null) { error("A stale owner attempted to save") }
        }
    }
}
