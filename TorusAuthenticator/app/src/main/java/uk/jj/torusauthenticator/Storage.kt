// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.torusauthenticator

import android.content.Context
import android.net.Uri
import android.os.SystemClock
import android.provider.OpenableColumns
import android.provider.DocumentsContract
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.io.InputStream
import java.security.KeyStore
import java.security.MessageDigest
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONObject

internal data class BackupTarget(val uri: String, val salt: ByteArray, val key: ByteArray, val id: String) {
    fun json(): JSONObject = JSONObject().put("uri", uri).put("salt", Crypto.b64(salt))
        .put("key", Crypto.b64(key)).put("id", id)
}

internal data class LocalVault(val data: VaultData, val revision: Long = 0, val target: BackupTarget? = null) {
    fun bytes(): ByteArray = Crypto.bytes(JSONObject().put("vault", data.json()).put("revision", revision)
        .put("target", target?.json() ?: JSONObject.NULL))
    companion object {
        fun read(bytes: ByteArray): LocalVault {
            val file = Crypto.json(bytes)
            val target = file.optJSONObject("target")?.let {
                val key = Crypto.unb64(it.getString("key"))
                val salt = Crypto.unb64(it.getString("salt"))
                val uri = it.getString("uri")
                val id = it.getString("id")
                require(key.size == 32 && salt.size == 16 && UUID.fromString(id).toString() == id)
                require(Uri.parse(uri).scheme == "content")
                BackupTarget(uri, salt, key, id)
            }
            val revision = file.getLong("revision").also { require(it >= 0) }
            return LocalVault(VaultData.fromJson(file.getJSONObject("vault")), revision, target)
        }
    }
}

internal class VaultStore(private val context: Context) {
    private val state = AtomicFile(File(context.noBackupFilesDir, "vault"))
    private val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val guard = context.getSharedPreferences("attempts", Context.MODE_PRIVATE)
    private val pinAlias = "torus.authenticator.pin.v1"

    companion object { private val stateLock = Any() }

    fun exists(): Boolean = synchronized(stateLock) { atomicExists(state) }
    private fun read(): JSONObject = synchronized(stateLock) {
        state.openRead().use { Crypto.json(readLimited(it, Crypto.MAX_FILE * 2)) }
    }

    fun create(pin: CharArray): Pair<ByteArray, LocalVault> = synchronized(stateLock) {
        require(!exists())
        val key = Crypto.random(32)
        val local = LocalVault(VaultData())
        try {
            val salt = Crypto.random(16)
            val wrapping = pinKey(pin, salt, true)
            try {
                val root = JSONObject().put("format", 1).put("salt", Crypto.b64(salt))
                    .put("pin", Crypto.b64(Crypto.seal(wrapping, key, "vault-pin")))
                write(root.put("body", sealedBody(key, local)))
            } finally { wrapping.fill(0) }
            key to local
        } catch (failure: Exception) {
            key.fill(0)
            throw failure
        }
    }

    private fun pinKey(pin: CharArray, salt: ByteArray, create: Boolean): ByteArray {
        require(pin.size in 6..32 && pin.all { it in '0'..'9' } && salt.size == 16)
        val pepper = keys.getKey(pinAlias, null) as? SecretKey ?: if (create) {
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore").run {
                init(KeyGenParameterSpec.Builder(pinAlias, KeyProperties.PURPOSE_SIGN).setKeySize(256)
                    .setDigests(KeyProperties.DIGEST_SHA256).build())
                generateKey()
            }
        } else error("The Android Keystore key is unavailable.")
        val stretched = Crypto.derive(pin, salt, memory = 32_768, passes = 3, lanes = 2)
        return try {
            Mac.getInstance("HmacSHA256").run { init(pepper); doFinal(stretched) }
        } finally { stretched.fill(0) }
    }

    private fun boot(): Int = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1)

    fun waitSeconds(): Long {
        val remaining = if (boot() >= 0 && boot() == guard.getInt("boot", -2))
            guard.getLong("elapsed", 0) - SystemClock.elapsedRealtime()
        else guard.getLong("wall", 0) - System.currentTimeMillis()
        return ((remaining.coerceIn(0, 300_000) + 999) / 1000)
    }

    fun unlockPin(pin: CharArray): Pair<ByteArray, LocalVault> = synchronized(stateLock) {
        check(waitSeconds() == 0L)
        val root = read()
        require(root.getInt("format") == 1)
        val wrapping = pinKey(pin, Crypto.unb64(root.getString("salt")), false)
        val key = try { Crypto.open(wrapping, Crypto.unb64(root.getString("pin")), "vault-pin") }
        catch (wrong: javax.crypto.AEADBadTagException) {
            val failures = (guard.getInt("count", 0) + 1).coerceAtMost(20)
            val delay = if (failures < 3) 0L else (5000L shl (failures - 3).coerceAtMost(6)).coerceAtMost(300_000L)
            guard.edit().putInt("count", failures).putInt("boot", boot())
                .putLong("elapsed", SystemClock.elapsedRealtime() + delay)
                .putLong("wall", System.currentTimeMillis() + delay).commit()
            throw wrong
        } finally { wrapping.fill(0) }
        unlockBody(root, key)
    }

    private fun unlockBody(root: JSONObject, key: ByteArray): Pair<ByteArray, LocalVault> {
        return try {
            val local = readBody(root, key)
            guard.edit().clear().commit()
            key to local
        } catch (failure: Exception) {
            key.fill(0)
            throw failure
        }
    }

    fun save(key: ByteArray, data: LocalVault, previous: LocalVault, beforeWrite: () -> Unit = {}) = synchronized(stateLock) {
        val root = read()
        val onDisk = readBody(root, key)
        val matches = onDisk.revision == previous.revision && onDisk.target?.id == previous.target?.id
        onDisk.target?.key?.fill(0)
        check(matches) { "Another window changed the vault." }
        beforeWrite()
        write(root.put("body", sealedBody(key, data)))
    }

    fun <T> withCommittedRevision(key: ByteArray, targetId: String, action: (Long?) -> T): T = synchronized(stateLock) {
        val current = readBody(read(), key)
        try { action(current.revision.takeIf { current.target?.id == targetId }) }
        finally { current.target?.key?.fill(0) }
    }

    private fun readBody(root: JSONObject, key: ByteArray): LocalVault {
        val plain = Crypto.open(key, Crypto.unb64(root.getString("body")), "vault-body")
        return try { LocalVault.read(plain) } finally { plain.fill(0) }
    }

    fun changePin(key: ByteArray, pin: CharArray) = synchronized(stateLock) {
        val salt = Crypto.random(16)
        val wrapping = pinKey(pin, salt, false)
        try {
            write(read().put("salt", Crypto.b64(salt)).put("pin", Crypto.b64(Crypto.seal(wrapping, key, "vault-pin"))))
        } finally { wrapping.fill(0) }
    }

    private fun sealedBody(key: ByteArray, data: LocalVault): String {
        val plain = data.bytes()
        return try {
            require(plain.size <= Crypto.MAX_FILE)
            Crypto.b64(Crypto.seal(key, plain, "vault-body"))
        } finally { plain.fill(0) }
    }

    private fun write(root: JSONObject) {
        val bytes = Crypto.bytes(root)
        atomicWriteVerified(state, bytes)
    }

    data class BiometricSetup(val alias: String, val cipher: Cipher)
    data class BiometricAttempt(val cipher: Cipher, val encrypted: ByteArray)

    @Synchronized
    fun biometricEnabled(): Boolean = runCatching { read().has("biometric") }.getOrDefault(false)

    @Synchronized
    fun newBiometric(): BiometricSetup {
        val alias = "torus.authenticator.biometric." + UUID.randomUUID()
        val key = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true).build())
            generateKey()
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        return BiometricSetup(alias, cipher)
    }

    fun finishBiometric(alias: String, cipher: Cipher, key: ByteArray) = synchronized(stateLock) {
        val root = read()
        val older = root.optJSONObject("biometric")?.optString("alias")
        write(root.put("biometric", JSONObject().put("alias", alias).put("iv", Crypto.b64(cipher.iv))
            .put("key", Crypto.b64(cipher.doFinal(key)))))
        older?.let(::discardBiometric)
    }

    @Synchronized
    fun discardBiometric(alias: String) {
        runCatching { keys.deleteEntry(alias) }
    }

    fun disableBiometric() = synchronized(stateLock) {
        val root = read()
        val old = root.optJSONObject("biometric")?.getString("alias")
        root.remove("biometric")
        write(root)
        old?.let(::discardBiometric)
    }

    @Synchronized
    fun prepareBiometric(): BiometricAttempt {
        val setting = read().getJSONObject("biometric")
        val key = keys.getKey(setting.getString("alias"), null) as? SecretKey
            ?: error("Biometric enrolment changed.")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, Crypto.unb64(setting.getString("iv"))))
        return BiometricAttempt(cipher, Crypto.unb64(setting.getString("key")))
    }

    @Synchronized
    fun unlockBiometric(attempt: BiometricAttempt, cipher: Cipher): Pair<ByteArray, LocalVault> =
        unlockBody(read(), cipher.doFinal(attempt.encrypted))
}

internal fun readLimited(stream: InputStream, limit: Int = Crypto.MAX_FILE): ByteArray {
    val out = ByteArrayOutputStream()
    val buffer = ByteArray(8192)
    var input = stream.read(buffer)
    while (input >= 0) {
        require(input <= limit - out.size()) { "The file is too large." }
        out.write(buffer, 0, input)
        input = stream.read(buffer)
    }
    return out.toByteArray()
}

private fun atomicExists(file: AtomicFile): Boolean = try {
    file.openRead().use { true }
} catch (_: FileNotFoundException) {
    file.baseFile.exists()
}

private fun atomicWriteVerified(file: AtomicFile, bytes: ByteArray) {
    val stream = file.startWrite()
    try {
        stream.write(bytes)
        stream.fd.sync()
    } catch (failure: Exception) {
        file.failWrite(stream)
        throw failure
    }
    file.finishWrite(stream)
    val committed = file.openRead().use { hashStream(it, bytes.size) }
    check(MessageDigest.isEqual(MessageDigest.getInstance("SHA-256").digest(bytes), committed)) { "The local write could not be verified." }
}

private fun hashStream(stream: InputStream, maximum: Int = Crypto.MAX_FILE): ByteArray {
    val sum = MessageDigest.getInstance("SHA-256")
    val chunk = ByteArray(8192)
    var total = 0
    while (true) {
        val count = stream.read(chunk)
        if (count < 0) return sum.digest()
        require(count <= maximum - total) { "The document exceeds the expected size." }
        if (count == 0) {
            val single = stream.read()
            if (single < 0) return sum.digest()
            require(total < maximum)
            sum.update(single.toByte())
            total++
        } else {
            sum.update(chunk, 0, count)
            total += count
        }
    }
}

internal class BackupFiles(private val context: Context, private val nowMillis: () -> Long = System::currentTimeMillis) {
    data class Destination(val uri: String, val id: String)
    data class Publication(val verified: Boolean, val pending: Boolean, val retention: Boolean, val gap: Boolean)
    private data class Document(
        val revision: Long, val uri: String, val digest: String, val name: String,
        val pending: Boolean = false, val protected: Boolean = false,
        val missingSince: Long = 0, val lastMiss: Long = 0, val misses: Int = 0,
        val unverifiedOutput: Boolean = false
    )
    private data class Snapshot(val revision: Long, val payload: ByteArray, val digest: String)
    private data class Selection(val id: String?)
    private data class Metadata(val present: Boolean, val name: String? = null)
    private enum class Contents { COMPLETE, DIFFERENT, UNREADABLE }
    class DownloadFailure(message: String) : IllegalStateException(message)

    private val resolver = context.contentResolver
    private val prefs = context.getSharedPreferences("backup-status", Context.MODE_PRIVATE)
    private val manualAttempts = context.getSharedPreferences("portable-export-attempt", Context.MODE_PRIVATE)
    private val directory = File(context.noBackupFilesDir, "encrypted-pending").apply { mkdirs() }
    private val manual = AtomicFile(File(context.noBackupFilesDir, "portable-export-pending"))
    private val time = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss-SSS").withZone(ZoneOffset.UTC)
    private val fileStem = "Torus-Authenticator"
    private val selection = selections.computeIfAbsent(context.noBackupFilesDir.absoluteFile) { AtomicReference<Selection?>() }

    companion object {
        private const val QUEUE_LIMIT = 8
        private const val QUEUE_BYTES = 64L * 1024 * 1024
        private const val MANUAL_LIFETIME = 60L * 60 * 1000
        private const val MANUAL_FORMAT = 0x544D4232
        private const val MISSING_INTERVAL = 60_000L
        private const val MISSING_CONFIRMATION = 24L * 60 * 60 * 1000
        private val selections = ConcurrentHashMap<File, AtomicReference<Selection?>>()
        private val queueLock = Any()
        private val providerLock = Any()
        private val destinationLock = Any()
        private val receiptLock = Any()
        private val manualLock = Any()
        private val manualTransferLock = Any()
    }

    fun verifiedAt(): Long = prefs.getLong("verifiedAt", 0)
    fun verifiedRevision(): Long = prefs.getLong("verifiedRevision", -1)
    fun targetRevision(id: String): Long = prefs.getLong("target." + id, -1)
    fun targetVerifiedAt(id: String): Long = prefs.getLong("date." + id, 0)
    fun issue(id: String): Boolean = prefs.getBoolean("issue." + id, false)
    fun gap(id: String): Boolean = prefs.getBoolean("gap." + id, false)
    fun retention(id: String): Boolean = prefs.getBoolean("retention." + id, false)
    fun unverifiedOutputs(id: String): List<String> = documents(id).asReversed().asSequence()
        .filter { it.unverifiedOutput }.map { it.name }.distinct().take(8).toList()
    private fun filename(): String = "$fileStem-${time.format(Instant.now())}-${UUID.randomUUID()}.torus2fa"

    private fun receipt(revision: Long, id: String? = null): Boolean = synchronized(receiptLock) {
        val now = nowMillis()
        val edit = prefs.edit().putLong("verifiedAt", now)
            .putLong("verifiedRevision", maxOf(revision, verifiedRevision()))
        if (id != null) edit.putLong("target." + id, maxOf(revision, targetRevision(id))).putLong("date." + id, now)
        edit.commit()
    }

    private fun digest(value: ByteArray) = Crypto.b64(MessageDigest.getInstance("SHA-256").digest(value))

    fun initialiseDestination(id: String?) {
        selection.compareAndSet(null, Selection(id))
    }

    fun isCurrentDestination(id: String): Boolean = selection.get()?.id == id

    fun changeDestination(previous: String?, next: String?, save: () -> Unit) = synchronized(destinationLock) {
        check(selection.get() == Selection(previous)) { "The backup destination changed in another window." }
        save()
        selection.set(Selection(next))
    }

    private fun contents(uri: Uri, payload: ByteArray): Contents = runCatching {
        resolver.openInputStream(uri)?.use { stream ->
            val chunk = ByteArray(8192)
            var offset = 0
            while (true) {
                val length = stream.read(chunk)
                if (length == -1) break
                if (length == 0) {
                    val byte = stream.read()
                    if (byte == -1) break
                    if (offset >= payload.size || byte != (payload[offset++].toInt() and 255))
                        return@use Contents.DIFFERENT
                    continue
                }
                if (length > payload.size - offset) return@use Contents.DIFFERENT
                for (i in 0 until length)
                    if (chunk[i] != payload[offset + i]) return@use Contents.DIFFERENT
                offset += length
            }
            if (offset == payload.size) Contents.COMPLETE else Contents.DIFFERENT
        } ?: Contents.UNREADABLE
    }.getOrDefault(Contents.UNREADABLE)

    private fun writeAndCheck(uri: Uri, payload: ByteArray): Contents {
        // Read back even when the provider throws during write or close.
        runCatching { resolver.openOutputStream(uri, "wt")?.use { it.write(payload) } }
        return contents(uri, payload)
    }

    fun prepareDownload(local: LocalVault, password: CharArray): String {
        val salt = Crypto.random(16)
        val key = Crypto.derive(password, salt)
        return try {
            val payload = PortableBackup.encode(local.data, key, salt)
            check(PortableBackup.validated(payload, key) == local.data)
            val token = UUID.randomUUID().toString()
            val buffer = ByteArrayOutputStream()
            DataOutputStream(buffer).use {
                it.writeInt(MANUAL_FORMAT)
                it.writeUTF(token)
                it.writeLong(nowMillis())
                it.writeLong(local.revision)
                it.write(payload)
                it.write(MessageDigest.getInstance("SHA-256").digest(buffer.toByteArray()))
            }
            synchronized(manualLock) {
                check(manualAttempts.edit().clear().commit())
                atomicWriteVerified(manual, buffer.toByteArray())
            }
            token
        } finally { key.fill(0) }
    }

    private fun manualBlob(token: String): Pair<Long, ByteArray> {
        val envelope = runCatching { manual.openRead().use { readLimited(it, Crypto.MAX_FILE + 128) } }
            .getOrNull()?.takeIf { it.size > 32 }
            ?: throw DownloadFailure("This download expired or its saved data is unreadable. Start a new download.")
        val data = envelope.copyOfRange(0, envelope.size - 32)
        if (!MessageDigest.isEqual(MessageDigest.getInstance("SHA-256").digest(data),
                envelope.copyOfRange(data.size, envelope.size)))
            throw DownloadFailure("The staged backup failed its integrity check. The selected file was left unchanged. Start a new download.")
        return DataInputStream(data.inputStream()).use {
            check(it.readInt() == MANUAL_FORMAT && it.readUTF() == token) { "Start a new download from this version of Torus." }
            check(nowMillis() - it.readLong() in 0..MANUAL_LIFETIME) { "This download expired. Start a new download." }
            val revision = it.readLong()
            val payload = readLimited(it)
            check(revision >= 0 && PortableBackup.isTorus(payload)) { "The staged backup is incomplete. Start a new download." }
            revision to payload
        }
    }

    private fun currentManualToken(): String? = runCatching {
        DataInputStream(manual.openRead()).use { if (it.readInt() == MANUAL_FORMAT) it.readUTF() else null }
    }.getOrNull()

    fun hasManualDownload(token: String): Boolean = synchronized(manualLock) { currentManualToken() == token }

    fun cancelDownload(token: String) = synchronized(manualLock) {
        if (currentManualToken() == token) {
            manual.delete()
            manualAttempts.edit().clear().commit()
        }
    }

    fun expireDownloads() = synchronized(manualLock) {
        if (atomicExists(manual)) {
            val fresh = runCatching {
                DataInputStream(manual.openRead()).use {
                    if (it.readInt() != MANUAL_FORMAT) return@use false
                    it.readUTF()
                    nowMillis() - it.readLong() in 0..MANUAL_LIFETIME
                }
            }.getOrDefault(false)
            if (!fresh) {
                manual.delete()
                manualAttempts.edit().clear().commit()
            }
        }
    }

    fun saveDownload(tree: Uri, token: String): Boolean = synchronized(manualTransferLock) {
        if (!DocumentsContract.isTreeUri(tree) || DocumentsContract.isDocumentUri(context, tree))
            throw DownloadFailure("Choose a folder to save a new encrypted backup. Any earlier selected file was left unchanged.")
        val (revision, payload) = synchronized(manualLock) { manualBlob(token) }
        val previous = synchronized(manualLock) {
            if (manualAttempts.getString("token", null) == token && manualAttempts.getString("tree", null) == tree.toString())
                manualAttempts.getString("uri", null)?.let(Uri::parse) else null
        }
        // A recorded document is only read. Resuming by truncating it could overwrite a different file.
        if (previous != null) {
            val observed = contents(previous, payload)
            if (observed == Contents.COMPLETE) return@synchronized runCatching { receipt(revision) }.getOrDefault(false)
            if (observed == Contents.UNREADABLE && metadata(previous)?.present != false) {
                val savedName = synchronized(manualLock) { manualAttempts.getString("name", null) }
                val name = outputName(previous, savedName ?: "earlier backup")
                throw DownloadFailure("Torus could not verify “$name”. Check the file before relying on it, or download a fresh copy.")
            }
        }

        val name = filename()
        val treeId = DocumentsContract.getTreeDocumentId(tree)
        val existing = runCatching { children(tree, treeId).map { it.second }.toSet() }.getOrElse {
            throw DownloadFailure("The selected folder could not be checked. Try again or choose a different folder.")
        }
        val folder = DocumentsContract.buildDocumentUriUsingTree(tree, treeId)
        val uri = DocumentsContract.createDocument(resolver, folder, "application/octet-stream", name)
            ?: throw DownloadFailure("The selected folder could not create a backup file. Choose a different folder.")
        if (uri == previous || uri in existing)
            throw DownloadFailure("The provider returned an existing file. Torus left it as it was. Choose a different folder.")
        synchronized(manualLock) {
            if (currentManualToken() != token || !manualAttempts.edit().putString("token", token)
                    .putString("tree", tree.toString()).putString("uri", uri.toString()).putString("name", name).commit())
                throw DownloadFailure("Torus could not continue saving “$name”. Check the folder before trying again.")
        }
        if (writeAndCheck(uri, payload) != Contents.COMPLETE) {
            val actualName = outputName(uri, name)
            synchronized(manualLock) {
                if (currentManualToken() == token) manualAttempts.edit().putString("name", actualName).commit()
            }
            throw DownloadFailure("Torus could not verify “$actualName”. Check the file before relying on it, or download a fresh copy.")
        }
        runCatching { receipt(revision) }.getOrDefault(false)
    }

    private fun metadata(uri: Uri): Metadata? = runCatching {
        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
            if (it.moveToNext()) Metadata(true, it.getString(0)?.takeIf(String::isNotBlank)) else Metadata(false)
        }
    }.getOrNull()

    private fun outputName(uri: Uri, fallback: String): String {
        repeat(3) { metadata(uri)?.name?.let { return it.take(180) } }
        return fallback
    }

    private fun queueFile(id: String, revision: Long) =
        File(directory, id + "." + revision.toString().padStart(20, '0') + ".queue")

    private fun queueRevision(file: File) = file.name.split('.').getOrNull(1)?.toLongOrNull()
    private fun queue(id: String, suffix: String) = directory.listFiles().orEmpty()
        .filter { it.name.startsWith(id + ".") && it.name.endsWith(suffix) && queueRevision(it) != null }

    private fun pendingEnvelope(payload: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(payload) + payload

    private fun readSnapshot(file: File): Snapshot {
        val revision = requireNotNull(queueRevision(file))
        val envelope = AtomicFile(file).openRead().use { readLimited(it, Crypto.MAX_FILE + 32) }
        require(envelope.size > 32)
        val payload = envelope.copyOfRange(32, envelope.size)
        require(PortableBackup.isTorus(payload))
        val checksum = digest(payload)
        check(checksum == Crypto.b64(envelope.copyOf(32)))
        return Snapshot(revision, payload, checksum)
    }

    fun stage(local: LocalVault, replace: Boolean = false, force: Boolean = false) = synchronized(queueLock) {
        val target = local.target ?: return@synchronized
        check(isCurrentDestination(target.id)) { "The backup destination changed." }
        val file = queueFile(target.id, local.revision)
        if (!force && targetRevision(target.id) >= local.revision) return@synchronized
        if (!replace && atomicExists(AtomicFile(file))) {
            if (!force || runCatching { readSnapshot(file) }.isSuccess) return@synchronized
        }
        val payload = PortableBackup.encode(local.data, target.key, target.salt)
        atomicWriteVerified(AtomicFile(file), pendingEnvelope(payload))
        if (!replace) trimQueue(target.id)
    }

    fun trimQueue(id: String) = synchronized(queueLock) {
        val files = queue(id, ".queue").sortedByDescending(::queueRevision)
        var bytes = 0L
        var trimmed = false
        files.forEachIndexed { index, file ->
            bytes += file.length()
            if (index >= QUEUE_LIMIT || bytes > QUEUE_BYTES) {
                AtomicFile(file).delete()
                trimmed = true
            }
        }
        if (trimmed) prefs.edit().putBoolean("gap." + id, true).commit()
    }

    // The production caller holds the vault transaction while supplying its committed revision.
    fun recoverQueue(local: LocalVault, committedRevision: Long?): Boolean = synchronized(queueLock) {
        val target = local.target ?: return@synchronized true
        if (committedRevision != local.revision || !isCurrentDestination(target.id)) return@synchronized false
        var complete = true
        for (legacy in directory.listFiles().orEmpty().filter {
            it.name.startsWith(target.id + ".") && it.name.substringAfter('.').length == 20
        }) {
            val revision = queueRevision(legacy) ?: continue
            val replacement = queueFile(target.id, revision)
            if (revision > local.revision) {
                AtomicFile(legacy).delete()
                continue
            }
            val authenticated = runCatching {
                val payload = AtomicFile(legacy).openRead().use { readLimited(it) }
                PortableBackup.validated(payload, target.key)
                payload
            }
            val payload = authenticated.getOrNull()
            if (payload == null) {
                if (authenticated.exceptionOrNull() is javax.crypto.AEADBadTagException ||
                    authenticated.exceptionOrNull() is IllegalArgumentException) {
                    prefs.edit().putBoolean("gap." + target.id, true).commit()
                    AtomicFile(legacy).delete()
                } else complete = false
                continue
            }
            val staged = runCatching {
                if (!replacement.exists() || runCatching { readSnapshot(replacement) }.isFailure)
                    atomicWriteVerified(AtomicFile(replacement), pendingEnvelope(payload))
            }
            if (staged.isSuccess) AtomicFile(legacy).delete() else complete = false
        }
        queue(target.id, ".queue").filter { (queueRevision(it) ?: Long.MAX_VALUE) > local.revision }
            .forEach { AtomicFile(it).delete() }
        trimQueue(target.id)
        complete
    }

    private fun automaticName(id: String, revision: Long) =
        "$fileStem-auto-" + id.take(12) + "-" + revision.toString().padStart(20, '0') + ".torus2fa"

    private fun newAutomaticName(name: String) = name.removeSuffix(".torus2fa") + "-${UUID.randomUUID()}.torus2fa"

    private fun documents(id: String): MutableList<Document> {
        val entries = org.json.JSONArray(prefs.getString("documents." + id, "[]") ?: "[]")
        return MutableList(entries.length()) {
            val value = entries.getJSONObject(it)
            val revision = value.getLong("revision")
            Document(revision, value.getString("uri"), value.getString("digest"),
                value.optString("name", automaticName(id, revision)), value.optBoolean("pending"),
                value.optBoolean("protected"), value.optLong("missingSince"),
                value.optLong("lastMiss"), value.optInt("misses"), value.optBoolean("unverifiedOutput"))
        }
    }

    private fun record(id: String, docs: List<Document>): Boolean = prefs.edit().putString("documents." + id,
        org.json.JSONArray(docs.map {
            JSONObject().put("revision", it.revision).put("uri", it.uri).put("digest", it.digest)
                .put("name", it.name).put("pending", it.pending).put("protected", it.protected)
                .put("missingSince", it.missingSince).put("lastMiss", it.lastMiss).put("misses", it.misses)
                .put("unverifiedOutput", it.unverifiedOutput)
        }).toString()).commit()

    private fun documentDigest(uri: Uri): String? = runCatching {
        resolver.openInputStream(uri)?.use { Crypto.b64(hashStream(it)) }
    }.getOrNull()

    private fun upsert(docs: MutableList<Document>, document: Document) {
        val index = docs.indexOfFirst { it.uri == document.uri }
        if (index < 0) docs.add(document) else docs[index] = document
    }

    private fun writtenDocument(
        target: Destination, tree: Uri, treeId: String, snapshot: Snapshot,
        docs: MutableList<Document>, active: () -> Boolean
    ): Document {
        val name = automaticName(target.id, snapshot.revision)
        for (document in docs.filter { it.revision == snapshot.revision && !it.protected }) {
            val uri = Uri.parse(document.uri)
            val info = metadata(uri)
            if (info?.name != null && info.name != document.name) {
                upsert(docs, document.copy(pending = false, protected = true))
                continue
            }
            if (!document.pending) {
                val observed = documentDigest(uri)
                if (observed == document.digest) return document
                check(observed != null || info?.present == false) { "A tracked backup is temporarily unreadable." }
                if (observed != null) upsert(docs, document.copy(protected = true))
                continue
            }
            if (document.digest != snapshot.digest) {
                upsert(docs, document.copy(pending = false, protected = true))
                continue
            }
            val observed = contents(uri, snapshot.payload)
            if (observed == Contents.COMPLETE) return document.copy(pending = false, unverifiedOutput = false)
            if (observed == Contents.UNREADABLE) {
                check(info?.present == false && children(tree, treeId).none { it.second == uri }) {
                    "The pending backup is temporarily unreadable."
                }
            }
            upsert(docs, document.copy(pending = false, protected = true,
                unverifiedOutput = observed != Contents.UNREADABLE))
        }

        // A write may have completed before its ledger entry was committed in an older app version.
        val existing = children(tree, treeId)
        val known = existing.firstOrNull { (filename, uri) ->
            (filename == name || filename.startsWith(name.removeSuffix(".torus2fa") + "-")) &&
                docs.none { it.uri == uri.toString() && it.protected } &&
                documentDigest(uri) == snapshot.digest
        }
        if (known != null) return Document(snapshot.revision, known.second.toString(), snapshot.digest, known.first)

        return synchronized(destinationLock) {
            check(active()) { "The backup destination changed." }
            val folder = DocumentsContract.buildDocumentUriUsingTree(tree, treeId)
            val filename = newAutomaticName(name)
            val uri = DocumentsContract.createDocument(resolver, folder, "application/octet-stream", filename)
                ?: error("The provider could not create the backup file.")
            check(docs.none { it.uri == uri.toString() } && existing.none { it.second == uri }) {
                "The provider reused an existing backup document."
            }
            val document = Document(snapshot.revision, uri.toString(), snapshot.digest, filename, pending = true)
            upsert(docs, document)
            check(record(target.id, docs)) { "The pending backup could not be recorded." }
            completeAutomatic(target.id, document, snapshot.payload, docs)
        }
    }

    private fun completeAutomatic(id: String, document: Document, payload: ByteArray, docs: MutableList<Document>): Document {
        val uri = Uri.parse(document.uri)
        val after = writeAndCheck(uri, payload)
        val named = document.copy(name = outputName(uri, document.name))
        if (after == Contents.COMPLETE) return named.copy(pending = false)
        upsert(docs, named.copy(unverifiedOutput = true))
        check(record(id, docs)) { "The unverified backup could not be recorded." }
        error("The provider has not returned a verified backup for “${named.name}”.")
    }

    private data class RetentionCheck(val current: Boolean, val attention: Boolean)

    private fun retainVerified(
        tree: Uri, treeId: String, docs: MutableList<Document>, through: Long
    ): RetentionCheck {
        val listed = runCatching { children(tree, treeId).map { it.second.toString() }.toSet() }.getOrNull()
        val valid = mutableListOf<Document>()
        var attention = listed == null
        val now = nowMillis()
        val iterator = docs.listIterator()
        while (iterator.hasNext()) {
            var doc = iterator.next()
            if (doc.protected) {
                if (!doc.unverifiedOutput || (listed != null && doc.uri !in listed &&
                        metadata(Uri.parse(doc.uri))?.present == false)) iterator.remove()
                continue
            }
            val uri = Uri.parse(doc.uri)
            val observed = documentDigest(uri)
            val info = metadata(uri)
            if (!doc.pending && observed != null && observed != doc.digest) {
                iterator.remove()
                continue
            }
            if (info?.name != null && info.name != doc.name) {
                if (!doc.pending || observed != doc.digest) {
                    iterator.set(doc.copy(pending = false, protected = true))
                    continue
                }
                doc = doc.copy(name = info.name)
                iterator.set(doc)
            }
            val seen = info?.present == true || observed != null || listed?.contains(doc.uri) == true
            if (seen && doc.misses > 0) {
                doc = doc.copy(missingSince = 0, lastMiss = 0, misses = 0)
                iterator.set(doc)
            } else if (!seen && info?.present == false && listed != null) {
                val first = if (doc.misses == 0 || now < doc.lastMiss) now else doc.missingSince
                val misses = when {
                    doc.misses == 0 || now < doc.lastMiss -> 1
                    now - doc.lastMiss >= MISSING_INTERVAL -> doc.misses + 1
                    else -> doc.misses
                }
                if (misses >= 3 && now - first >= MISSING_CONFIRMATION) {
                    iterator.remove()
                    continue
                }
                iterator.set(doc.copy(missingSince = first, lastMiss = if (misses != doc.misses) now else doc.lastMiss, misses = misses))
            }
            if (observed == doc.digest && (info?.name == doc.name || info?.name == null)) {
                if (doc.pending || doc.unverifiedOutput) {
                    doc = doc.copy(pending = false, unverifiedOutput = false)
                    iterator.set(doc)
                }
                valid += doc
            } else attention = true
        }

        // SAF cannot condition deletion on the bytes or document version just verified.
        // Keep provider files and expire only old local verification records.
        docs.removeAll(valid.sortedByDescending(Document::revision).drop(5).toSet())
        val oldWarnings = docs.asReversed().filter { it.protected && it.unverifiedOutput }.drop(8)
        docs.removeAll(oldWarnings.toSet())
        return RetentionCheck(valid.any { it.revision == through }, attention)
    }

    fun publish(target: Destination, through: Long, checkLatest: Boolean, ownerActive: () -> Boolean): Publication =
        synchronized(providerLock) {
            val active = { ownerActive() && isCurrentDestination(target.id) }
            if (!active()) return@synchronized Publication(false, true, false, gap(target.id))
            val tree = Uri.parse(target.uri)
            val treeId = DocumentsContract.getTreeDocumentId(tree)
            val docs = documents(target.id)
            var isVerified = false
            var needsRetry = false
            var retentionFailed = false
            val pending = synchronized(queueLock) {
                queue(target.id, ".queue").filter { (queueRevision(it) ?: Long.MAX_VALUE) <= through }.sortedBy(::queueRevision)
            }
            for (file in pending) {
                if (!active()) break
                val snapshot = synchronized(queueLock) snapshotLock@{
                    if (!file.exists()) return@snapshotLock null
                    runCatching { readSnapshot(file) }.getOrElse {
                        prefs.edit().putBoolean("gap." + target.id, true).commit()
                        AtomicFile(file).delete()
                        null
                    }
                } ?: continue
                val outcome = runCatching {
                    val document = writtenDocument(target, tree, treeId, snapshot, docs, active)
                    synchronized(destinationLock) {
                        check(active()) { "The backup destination changed." }
                        upsert(docs, document)
                        check(record(target.id, docs) && receipt(snapshot.revision, target.id))
                        synchronized(queueLock) { AtomicFile(file).delete() }
                    }
                }
                if (outcome.isSuccess) isVerified = true else needsRetry = true
            }
            if (active() && (isVerified || checkLatest || retention(target.id) || docs.any { it.pending })) {
                val result = retainVerified(tree, treeId, docs, through)
                retentionFailed = result.attention
                synchronized(destinationLock) {
                    if (active() && !record(target.id, docs)) retentionFailed = true
                    if (checkLatest) {
                        isVerified = active() && result.current && receipt(through, target.id)
                        if (!isVerified) needsRetry = true
                    }
                }
            }
            synchronized(destinationLock) {
                needsRetry = needsRetry || targetRevision(target.id) < through
                if (active()) prefs.edit().putBoolean("issue." + target.id, needsRetry)
                    .putBoolean("retention." + target.id, retentionFailed).commit()
            }
            Publication(isVerified, needsRetry, retentionFailed, gap(target.id))
        }

    fun flagCurrentIssue(id: String) = synchronized(destinationLock) {
        if (isCurrentDestination(id)) flagIssue(id)
    }

    fun flagIssue(id: String, historical: Boolean = false) {
        val edit = prefs.edit().putBoolean("issue." + id, true)
        if (historical) edit.putBoolean("gap." + id, true)
        edit.commit()
    }

    fun discardPending(id: String) = synchronized(queueLock) {
        directory.listFiles().orEmpty().filter { it.name.startsWith(id + ".") }.forEach { AtomicFile(it).delete() }
    }

    private fun children(tree: Uri, treeId: String): List<Pair<String, Uri>> {
        val childUri = DocumentsContract.buildChildDocumentsUriUsingTree(tree, treeId)
        val columns = arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME, DocumentsContract.Document.COLUMN_DOCUMENT_ID)
        val cursor = resolver.query(childUri, columns, null, null, null)
            ?: error("The backup folder cannot be read.")
        return cursor.use {
            buildList {
                while (it.moveToNext()) add(it.getString(0) to DocumentsContract.buildDocumentUriUsingTree(tree, it.getString(1)))
            }
        }
    }
}
