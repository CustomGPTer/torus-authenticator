// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.torusauthenticator

import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.UUID
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import org.bouncycastle.crypto.generators.SCrypt
import org.json.JSONArray
import org.json.JSONObject

internal data class ImportBatch(
    val data: VaultData,
    val skipped: Int = 0,
    val notes: List<String> = emptyList(),
    val native: Boolean = false
)

private class ImportEntryError(message: String) : IllegalArgumentException(message)

private fun JSONObject.optionalText(key: String): String? =
    if (isNull(key)) null else optString(key).trim().takeIf(String::isNotEmpty)

internal class ImportReview(
    private val imported: ImportBatch,
    existing: VaultData
) {
    data class Candidate(val account: Account, val conflict: Boolean, var selected: Boolean)
    val freshRestore = imported.native && existing.accounts.isEmpty() && existing.groups.isEmpty()
    val candidates = mutableListOf<Candidate>()
    var duplicates = 0
        private set

    init {
        val known = existing.accounts.groupBy(Account::identity).mapValuesTo(mutableMapOf()) { it.value.toMutableList() }
        for (entry in imported.data.accounts) {
            val matches = known[entry.identity].orEmpty()
            val duplicate = if (imported.native) matches.any { it == entry }
            else matches.any { it.sameToken(entry) && it.counter == entry.counter &&
                it.recovery == entry.recovery && it.group == entry.group && it.favourite == entry.favourite }
            if (!freshRestore && duplicate) {
                duplicates++
                continue
            }
            val conflict = !freshRestore && matches.isNotEmpty()
            candidates += Candidate(entry, conflict, !conflict)
            if (!freshRestore) known.getOrPut(entry.identity) { mutableListOf() }.add(entry)
        }
    }

    fun merge(existing: VaultData): VaultData {
        if (freshRestore) return VaultData(candidates.filter { it.selected }.map { it.account }, imported.data.groups)
        val groups = existing.groups.toMutableList()
        for (name in imported.data.groups) if (groups.none { it.equals(name, true) }) groups += name
        val ids = existing.accounts.mapTo(mutableSetOf(), Account::id)
        val accounts = candidates.asSequence().filter { it.selected }.map { choice ->
            val entry = choice.account
            val group = groups.firstOrNull { it.equals(entry.group, true) }.orEmpty()
            val id = if (ids.add(entry.id)) entry.id else generateSequence { UUID.randomUUID().toString() }.first(ids::add)
            entry.copy(group = group, id = id)
        }.toList()
        return VaultData(existing.accounts + accounts, groups)
    }
}

internal object Imports {
    fun needsPassword(bytes: ByteArray): Boolean {
        if (PortableBackup.isTorus(bytes)) return true
        val root = Crypto.json(bytes)
        return root.opt("db") is String || !root.isNull("servicesEncrypted")
    }

    fun file(bytes: ByteArray, password: CharArray): ImportBatch {
        if (PortableBackup.isTorus(bytes)) return ImportBatch(PortableBackup.read(bytes, password), native = true)
        val root = Crypto.json(bytes)
        return when {
            root.has("db") -> aegis(root, password)
            root.has("services") || root.has("servicesEncrypted") -> twoFas(root, password)
            else -> error("Choose a Torus, Aegis or 2FAS backup.")
        }
    }

    private fun parseEntries(entries: JSONArray, groupNames: List<String>,
        parse: (JSONObject, MutableList<String>) -> Account): ImportBatch {
        require(entries.length() <= 2000 && groupNames.size <= 500)
        val accounts = mutableListOf<Account>()
        val notes = mutableListOf<String>()
        var skipped = 0
        repeat(entries.length()) { index ->
            val localNotes = mutableListOf<String>()
            try {
                val account = parse(entries.getJSONObject(index), localNotes)
                accounts += account
                localNotes.forEach { notes += "Entry ${index + 1}, ${account.label} · $it" }
            } catch (failure: Exception) {
                skipped++
                val entry = entries.optJSONObject(index)
                val label = (entry?.optionalText("name") ?: entry?.optionalText("issuer"))?.take(100)
                val details = (failure as? ImportEntryError)?.message ?: "Invalid setup key or account data."
                notes += "Entry ${index + 1}${label?.let { ", $it" }.orEmpty()} · Skipped. $details"
            }
        }
        return ImportBatch(VaultData(accounts, groupNames), skipped, notes)
    }

    private fun openAegis(root: JSONObject, password: CharArray): JSONObject {
        val header = root.getJSONObject("header")
        val slots = header.getJSONArray("slots")
        require(slots.length() <= 8)
        val passBytes = StandardCharsets.UTF_8.encode(java.nio.CharBuffer.wrap(password))
        val pass = ByteArray(passBytes.remaining()).also { passBytes.get(it) }
        if (passBytes.hasArray()) passBytes.array().fill(0)
        try {
            repeat(slots.length()) { index ->
                val slot = slots.getJSONObject(index)
                if (slot.importInteger("type", -1) != 1) return@repeat
                val n = slot.importInteger("n", 0)
                val r = slot.importInteger("r", 0)
                val p = slot.importInteger("p", 0)
                require(n in 1024..131072 && n and (n - 1) == 0 && r in 1..16 && p in 1..4)
                require(n.toLong() * r * 128 <= 64L * 1024 * 1024 && n.toLong() * r * p <= 1_048_576)
                val salt = hex(slot.getString("salt")).also { require(it.size in 16..64) }
                val derived = SCrypt.generate(pass, salt, n, r, p, 32)
                val master = try {
                    aegisOpen(derived, hex(slot.getString("key")), slot.getJSONObject("key_params"))
                } catch (_: AEADBadTagException) {
                    return@repeat
                } finally { derived.fill(0) }
                try {
                    val plain = aegisOpen(master, Crypto.unb64(root.getString("db")), header.getJSONObject("params"))
                    return try { Crypto.json(plain) } finally { plain.fill(0) }
                } finally { master.fill(0) }
            }
        } finally { pass.fill(0) }
        error("The Aegis password was incorrect or the backup has no password slot.")
    }

    private fun aegisOpen(key: ByteArray, data: ByteArray, params: JSONObject): ByteArray =
        Crypto.aes(key, Cipher.DECRYPT_MODE, hex(params.getString("nonce")),
            data + hex(params.getString("tag")).also { require(it.size == 16) })

    private fun hex(value: String): ByteArray {
        require(value.length % 2 == 0)
        return ByteArray(value.length / 2) { index -> value.substring(index * 2, index * 2 + 2).toInt(16).toByte() }
    }

    private fun JSONObject.importInteger(field: String, fallback: Int): Int {
        if (isNull(field)) return fallback
        val text = when (val value = get(field)) {
            is Number -> value.toString()
            is String -> value.trim()
            else -> ""
        }
        return text.toIntOrNull() ?: throw ImportEntryError("Invalid $field. Use a whole number in the supported range.")
    }

    private fun aegis(root: JSONObject, password: CharArray): ImportBatch {
        require(root.importInteger("version", 0) == 1) { "This Aegis backup version is unsupported." }
        val db = root.optJSONObject("db") ?: openAegis(root, password)
        require(db.importInteger("version", 0) in 1..3) { "This Aegis database version is unsupported." }
        val map = linkedMapOf<String, String>()
        val rawGroups = db.optJSONArray("groups") ?: JSONArray()
        require(rawGroups.length() <= 500)
        repeat(rawGroups.length()) { index ->
            val group = rawGroups.getJSONObject(index)
            addGroup(map, group.getString("uuid"), group.getString("name"))
        }
        return parseEntries(db.getJSONArray("entries"), map.values.distinct()) { entry, notes ->
            val info = entry.getJSONObject("info")
            val kind = readKind(entry.optionalText("type") ?: "TOTP")
            val groups = entry.optJSONArray("groups")
            val group = if (groups != null && groups.length() > 0) map[groups.optString(0)].orEmpty()
                else map[entry.optString("group")].orEmpty()
            if (groups != null && groups.length() > 1) notes += "Used the first group. Torus allows one group per account."
            account(entry.optionalText("issuer").orEmpty(), entry.optionalText("name").orEmpty(), info.getString("secret"),
                kind, info.optionalText("algo") ?: "SHA1", info.importInteger("digits", if (kind == Kind.STEAM) 5 else 6),
                info.importInteger("period", 30), info.optionalText("counter") ?: "0", group, entry.optBoolean("favorite"), notes)
        }
    }

    private fun twoFas(root: JSONObject, password: CharArray): ImportBatch {
        val version = root.optionalText("schemaVersion")
        require(version == null || version.toIntOrNull()?.let { it in 1..4 } == true) { "This 2FAS backup version is unsupported. Export a 2FAS schema 4 backup." }
        val map = linkedMapOf<String, String>()
        val groups = root.optJSONArray("groups") ?: JSONArray()
        require(groups.length() <= 500)
        repeat(groups.length()) { index ->
            val group = groups.getJSONObject(index)
            addGroup(map, group.optString("id", group.optString("groupId")), group.optString("name"))
        }
        val entries = if (!root.isNull("servicesEncrypted")) {
            val fields = root.getString("servicesEncrypted").split(':')
            require(fields.size == 3)
            val key = Crypto.pbkdf2(password, Crypto.unb64(fields[1]).also { require(it.size in 16..512) }, 10000)
            try {
                val plain = Crypto.aes(key, Cipher.DECRYPT_MODE, Crypto.unb64(fields[2]), Crypto.unb64(fields[0]))
                try { JSONArray(String(plain, StandardCharsets.UTF_8)) } finally { plain.fill(0) }
            } finally { key.fill(0) }
        } else root.getJSONArray("services")
        return parseEntries(entries, map.values.distinct()) { entry, notes ->
            val info = entry.optJSONObject("otp") ?: JSONObject()
            val issuer = info.optionalText("issuer") ?: entry.optionalText("name").orEmpty()
            val algorithm = info.optionalText("algorithm") ?: "SHA1"
            val token = readKind(info.optionalText("tokenType") ?: "TOTP")
            val kind = if (token == Kind.TOTP && algorithm.equals("STEAM", true)) Kind.STEAM else token
            account(issuer, info.optionalText("account").orEmpty(), entry.getString("secret"), kind,
                algorithm, info.importInteger("digits", if (kind == Kind.STEAM) 5 else 6),
                info.importInteger("period", 30), info.optionalText("counter") ?: "0",
                map[entry.optionalText("groupId")].orEmpty(), false, notes)
        }
    }

    private fun readKind(value: String): Kind = when (value.uppercase(java.util.Locale.ROOT)) {
        "TOTP" -> Kind.TOTP
        "HOTP" -> Kind.HOTP
        "STEAM" -> Kind.STEAM
        else -> throw ImportEntryError("Unsupported authenticator type.")
    }

    private fun addGroup(groups: MutableMap<String, String>, id: String, name: String) {
        val clean = name.trim()
        if (id.isNotBlank() && clean.isNotBlank() && clean.length <= 80) {
            groups[id] = groups.values.firstOrNull { it.equals(clean, true) } ?: clean
        }
    }

    private fun account(issuer: String, name: String, secret: String, kind: Kind, algorithm: String,
        digits: Int, period: Int, counter: String, group: String = "", favourite: Boolean = false,
        notes: MutableList<String>? = null): Account {
        if (kind == Kind.STEAM && (digits != 5 || period != 30 ||
                !algorithm.replace("-", "").equals("SHA1", true) && !algorithm.equals("STEAM", true))) {
            notes?.add("Normalised Steam Guard to 5 characters, 30 seconds and SHA-1.")
        }
        if (kind != Kind.STEAM && digits !in setOf(6, 8))
            throw ImportEntryError("Code length $digits is unsupported. Torus accepts 6 or 8 digits.")
        if (kind == Kind.TOTP && period !in setOf(30, 60))
            throw ImportEntryError("TOTP period $period seconds is unsupported. Torus accepts 30 or 60 seconds.")
        val hash = if (kind == Kind.STEAM) Algorithm.SHA1 else runCatching { Algorithm.read(algorithm) }
            .getOrElse { throw ImportEntryError("Unsupported hash algorithm.") }
        val factor = if (kind == Kind.HOTP) counter.toULongOrNull()
            ?: throw ImportEntryError("Invalid HOTP counter.") else 0u
        return Account(issuer.trim(), name.trim(), Base32.normalise(secret), kind, hash,
            if (kind == Kind.STEAM) 5 else digits, if (kind == Kind.TOTP) period else 30, factor, group, favourite)
    }

    fun uri(value: String): Account {
        require(value.length <= 16384)
        val uri = URI(value.trim())
        require("otpauth".equals(uri.scheme, true) && uri.rawUserInfo == null && uri.port == -1 && uri.rawFragment == null)
        val options = query(uri.rawQuery)
        val label = decode(uri.rawPath.orEmpty().removePrefix("/")).trim()
        val prefix = if (':' in label) label.substringBefore(':').trim() else ""
        val explicit = options["issuer"]?.trim().orEmpty()
        require(prefix.isEmpty() || explicit.isEmpty() || prefix == explicit) { "The QR issuer and label name different services." }
        val issuer = explicit.ifEmpty { prefix }
        val name = if (':' in label) label.substringAfter(':').trim() else label
        val kind = when {
            uri.host.equals("hotp", true) -> Kind.HOTP
            uri.host.equals("steam", true) -> Kind.STEAM
            uri.host.equals("totp", true) ->
                if (options["encoder"].equals("steam", true) || options["algorithm"].equals("steam", true)) Kind.STEAM else Kind.TOTP
            else -> error("The QR code has an unsupported token type.")
        }
        return account(issuer, name, options.getValue("secret"), kind, options["algorithm"] ?: "SHA1",
            options["digits"]?.toInt() ?: 6, options["period"]?.toInt() ?: 30,
            if (kind == Kind.HOTP) options.getValue("counter") else "0")
    }

    private fun decode(value: String): String = URLDecoder.decode(value.replace("+", "%2B"), "UTF-8")

    private fun query(raw: String?): Map<String, String> {
        require(!raw.isNullOrEmpty())
        val options = linkedMapOf<String, String>()
        for (part in raw.split('&')) {
            val key = decode(part.substringBefore('=')).lowercase()
            require(key.isNotEmpty() && '=' in part && key !in options)
            options[key] = decode(part.substringAfter('='))
        }
        return options
    }

    data class Migration(val size: Int, val index: Int, val id: ULong, val entries: List<Account>, val skipped: Int,
        val notes: List<String> = emptyList())

    fun google(value: String): Migration {
        require(value.length <= 48000)
        val uri = URI(value.trim())
        require(uri.scheme.equals("otpauth-migration", true) && uri.host.equals("offline", true))
        val data = query(uri.rawQuery).getValue("data").replace(' ', '+')
        val payload = runCatching { Base64.getDecoder().decode(data) }.getOrElse { Base64.getUrlDecoder().decode(data) }
        val messages = mutableListOf<ByteArray>()
        var version = 0
        var size = 1
        var index = 0
        var id = 0uL
        Proto(payload).fields { field, kind, reader ->
            when (field) {
                1 -> messages.add(reader.bytes(kind))
                2 -> version = reader.int32(kind)
                3 -> size = reader.int32(kind)
                4 -> index = reader.int32(kind)
                5 -> id = reader.integer(kind)
                else -> reader.skip(kind)
            }
        }
        require(version in 0..1 && size in 1..200 && index in 0 until size && messages.size <= 2000)
        val notes = mutableListOf<String>()
        val entries = messages.mapIndexedNotNull { entryIndex, message ->
            try { googleEntry(message) }
            catch (failure: Exception) {
                val details = (failure as? ImportEntryError)?.message ?: "Invalid account data."
                notes += "QR ${index + 1}, entry ${entryIndex + 1} · Skipped. $details"
                null
            }
        }
        return Migration(size, index, id, entries, messages.size - entries.size, notes)
    }

    private fun googleEntry(bytes: ByteArray): Account {
        var secret = ""
        var label = ""
        var issuer = ""
        var algorithm = 1
        var digits = 1
        var type = 2
        var counter = 0uL
        Proto(bytes).fields { field, kind, reader ->
            when (field) {
                1 -> secret = Base32.encode(reader.bytes(kind))
                2 -> label = reader.bytes(kind).toString(StandardCharsets.UTF_8)
                3 -> issuer = reader.bytes(kind).toString(StandardCharsets.UTF_8)
                4 -> algorithm = reader.int32(kind)
                5 -> digits = reader.int32(kind)
                6 -> type = reader.int32(kind)
                7 -> counter = reader.integer(kind)
                else -> reader.skip(kind)
            }
        }
        val hash = when (algorithm) { 0, 1 -> "SHA1"; 2 -> "SHA256"; 3 -> "SHA512"; else -> throw ImportEntryError("Unsupported hash algorithm.") }
        val format = when (digits) { 0, 1 -> 6; 2 -> 8; else -> throw ImportEntryError("Unsupported code length.") }
        val kind = when (type) { 1 -> Kind.HOTP; 0, 2 -> Kind.TOTP; else -> throw ImportEntryError("Unsupported authenticator type.") }
        val actualIssuer = issuer.ifBlank { if (':' in label) label.substringBefore(':') else "" }
        val name = if (label.substringBefore(':').equals(actualIssuer, true) && ':' in label) label.substringAfter(':') else label
        return account(actualIssuer, name, secret, kind, hash, format, 30, counter.toString())
    }

    private class Proto(private val data: ByteArray) {
        private var position = 0
        fun fields(visit: (Int, Int, Proto) -> Unit) {
            while (position < data.size) {
                val tag = varint()
                require(tag shr 3 in 1uL..536_870_911uL)
                val field = (tag shr 3).toInt()
                visit(field, (tag and 7u).toInt(), this)
            }
        }
        fun integer(kind: Int): ULong {
            require(kind == 0)
            return varint()
        }
        fun int32(kind: Int): Int {
            val number = integer(kind)
            if (number > Int.MAX_VALUE.toULong()) throw ImportEntryError("A Google transfer number exceeds its valid range.")
            return number.toInt()
        }

        fun bytes(kind: Int): ByteArray {
            require(kind == 2)
            val length = varint()
            require(length <= (data.size - position).toULong())
            val end = position + length.toInt()
            return data.copyOfRange(position, end).also { position = end }
        }
        fun skip(kind: Int) {
            when (kind) {
                0 -> varint()
                1 -> advance(8)
                2 -> bytes(kind)
                5 -> advance(4)
                else -> error("Unsupported QR encoding.")
            }
        }
        private fun advance(count: Int) {
            require(count <= data.size - position)
            position += count
        }
        private fun varint(): ULong {
            var value = 0uL
            for (shift in 0..63 step 7) {
                require(position < data.size)
                val byte = data[position++].toInt() and 255
                require(shift != 63 || byte <= 1)
                value = value or ((byte and 127).toULong() shl shift)
                if (byte < 128) return value
            }
            error("Malformed QR.")
        }
    }
}
