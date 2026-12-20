// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.torusauthenticator

import java.io.ByteArrayOutputStream
import java.net.URLEncoder
import java.util.Base64
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import org.bouncycastle.crypto.generators.SCrypt
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Test

class CoreTests {
    private val sample = "12345678901234567890"
    private val testToken = Account("Example", "test@example.org", Base32.encode(sample.toByteArray()))

    @Test
    fun aegisRejectsOutOfRangeFractionalAndMissingSchemaVersions() {
        val otp = JSONObject().put("secret", testToken.secret).put("digits", 6).put("period", 30)
        val entry = JSONObject().put("name", "Example").put("type", "totp").put("info", otp)
        val db = JSONObject().put("version", 3).put("entries", JSONArray().put(entry))
        val outer = JSONObject().put("version", 1).put("db", db)
        val invalid = listOf(4_294_967_297L, 1.5, JSONObject.NULL, -1)
        for (version in invalid) {
            outer.put("version", version)
            assertThrows(IllegalArgumentException::class.java) { Imports.file(Crypto.bytes(outer), charArrayOf()) }
        }
        outer.put("version", 1)
        for (version in invalid + 4_294_967_299L) {
            db.put("version", version)
            assertThrows(IllegalArgumentException::class.java) { Imports.file(Crypto.bytes(outer), charArrayOf()) }
        }
        db.put("version", 3)
        assertEquals(1, Imports.file(Crypto.bytes(outer), charArrayOf()).data.accounts.size)
    }

    @Test
    fun malformedForeignNumericSettingsAreSkippedWithoutWrapping() {
        val otp = JSONObject().put("digits", 4_294_967_302L).put("period", 30)
        val twoFas = JSONObject().put("schemaVersion", 4).put("services", JSONArray().put(
            JSONObject().put("name", "Example").put("secret", testToken.secret).put("otp", otp)))
        val malformed = Imports.file(Crypto.bytes(twoFas), charArrayOf())
        assertEquals(1, malformed.skipped)
        assertTrue(malformed.notes.single().contains("digits"))
        otp.put("digits", 6).put("period", 30.5)
        val aegisEntry = JSONObject().put("name", "Example").put("type", "totp")
            .put("info", otp.put("secret", testToken.secret))
        val aegis = JSONObject().put("version", 1).put("db", JSONObject().put("version", 3)
            .put("entries", JSONArray().put(aegisEntry)))
        val decimal = Imports.file(Crypto.bytes(aegis), charArrayOf())
        assertEquals(1, decimal.skipped)
        assertTrue(decimal.notes.single().contains("period"))
    }

    @Test
    fun rfc4226Counters() {
        val account = testToken.copy(kind = Kind.HOTP)
        val expected = listOf("755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489")
        expected.forEachIndexed { index, code -> assertEquals(code, Otp.generate(account, index.toULong())) }
    }

    @Test
    fun rfc6238AlgorithmsAndYear2603() {
        val times = listOf(59L, 1111111109L, 1111111111L, 1234567890L, 2000000000L, 20000000000L)
        val expected = listOf(
            listOf("94287082", "07081804", "14050471", "89005924", "69279037", "65353130"),
            listOf("46119246", "68084774", "67062674", "91819424", "90698825", "77737706"),
            listOf("90693936", "25091201", "99943326", "93441116", "38618901", "47863826")
        )
        val lengths = listOf(20, 32, 64)
        Algorithm.entries.forEachIndexed { index, algorithm ->
            val ascii = sample.repeat(4).take(lengths[index])
            val token = testToken.copy(secret = Base32.encode(ascii.toByteArray()), algorithm = algorithm, digits = 8)
            times.forEachIndexed { offset, second ->
                val factor = Otp.movingFactor(token, second * 1000)
                assertEquals(expected[index][offset], Otp.generate(token, factor))
            }
        }
    }

    @Test
    fun countdownRollsAtExactBoundaryAndSupportsMinutePeriods() {
        val token = testToken.copy(period = 60)
        assertEquals(1, Otp.remaining(59999, token.period))
        assertEquals(60, Otp.remaining(60000, token.period))
        assertEquals(0uL, Otp.movingFactor(token, 59999))
        assertEquals(1uL, Otp.movingFactor(token, 60000))
    }

    @Test
    fun steamVector() {
        val token = testToken.copy(kind = Kind.STEAM, digits = 5)
        assertEquals("PV9M4", Otp.generate(token, 1u))
    }

    @Test
    fun hotpUsesAllCounterBits() {
        val token = testToken.copy(kind = Kind.HOTP, counter = ULong.MAX_VALUE)
        assertEquals(ULong.MAX_VALUE, Otp.movingFactor(token, 60000))
        assertNotEquals(Otp.generate(token, 0u), Otp.generate(token, token.counter))
        assertEquals(ULong.MAX_VALUE, Account.fromJson(token.json()).counter)
    }

    @Test
    fun rfc4648Base32AndMalformedInput() {
        assertEquals("MZXW6YTBOI", Base32.encode("foobar".toByteArray()))
        assertEquals("MZXW6YTBOI", Base32.normalise("mzxw-6ytb oi======"))
        assertThrows(IllegalArgumentException::class.java) { Base32.decode("MZ") }
        assertThrows(IllegalArgumentException::class.java) { Base32.decode("MZXW6YTBOI==") }
    }

    @Test
    fun standardUriPreservesIssuerAccountAndSettings() {
        val entry = Imports.uri("otpauth://hotp/Example:User%2Btag%40example.org?issuer=Example&secret=JBSWY3DPEHPK3PXP&counter=42&algorithm=SHA-256&digits=8")
        assertEquals("User+tag@example.org", entry.name)
        assertEquals("Example", entry.issuer)
        assertEquals(Kind.HOTP, entry.kind)
        assertEquals(42uL, entry.counter)
        assertEquals(8, entry.digits)
        assertEquals(Algorithm.SHA256, entry.algorithm)
        assertThrows(NoSuchElementException::class.java) { Imports.uri("otpauth://hotp/Example?secret=JBSWY3DPEHPK3PXP") }
        assertThrows(IllegalArgumentException::class.java) { Imports.uri("otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&secret=MY") }
    }

    @Test
    fun googleExportPreservesMultipartDetailsAndParameters() {
        val entry = ByteArrayOutputStream().apply {
            field(1, sample.toByteArray())
            field(2, "Example:test@example.org".toByteArray())
            field(3, "Example".toByteArray())
            number(4, 2u)
            number(5, 2u)
            number(6, 1u)
            number(7, 999u)
        }.toByteArray()
        val bytes = ByteArrayOutputStream().apply {
            field(1, entry)
            number(2, 1u)
            number(3, 2u)
            number(4, 1u)
            number(5, 4200u)
        }.toByteArray()
        val encoded = URLEncoder.encode(Base64.getEncoder().encodeToString(bytes), "UTF-8")
        val transfer = Imports.google("otpauth-migration://offline?data=" + encoded)
        assertEquals(2, transfer.size)
        assertEquals(1, transfer.index)
        assertEquals(4200uL, transfer.id)
        assertEquals(0, transfer.skipped)
        val actual = transfer.entries.single()
        assertEquals("test@example.org", actual.name)
        assertEquals(999uL, actual.counter)
        assertEquals(Algorithm.SHA256, actual.algorithm)
        assertEquals(8, actual.digits)
    }

    @Test
    fun plaintextAegisPreservesGroupsAndReportsUnsupportedEntries() {
        val db = aegisDb()
        db.getJSONArray("entries").put(JSONObject().put("type", "motp"))
        val payload = Crypto.bytes(JSONObject().put("version", 1).put("db", db))
        assertFalse(Imports.needsPassword(payload))
        val result = Imports.file(payload, CharArray(0))
        assertEquals(1, result.skipped)
        assertEquals(listOf("Work"), result.data.groups)
        assertEquals("Work", result.data.accounts.single().group)
        assertEquals(true, result.data.accounts.single().favourite)
        assertEquals(60, result.data.accounts.single().period)
    }

    @Test
    fun encryptedAegisOpensPasswordSlotAndAuthenticatesBody() {
        val salt = ByteArray(32) { it.toByte() }
        val master = ByteArray(32) { 17 }
        val pass = "synthetic password"
        val derived = SCrypt.generate(pass.toByteArray(), salt, 32768, 8, 1, 32)
        val slotIv = ByteArray(12) { 42 }
        val dbIv = ByteArray(12) { 24 }
        val slot = Crypto.aes(derived, Cipher.ENCRYPT_MODE, slotIv, master)
        val db = Crypto.aes(master, Cipher.ENCRYPT_MODE, dbIv, Crypto.bytes(aegisDb()))
        val header = JSONObject().put("params", aegisParams(dbIv, db)).put("slots",
            JSONArray().put(JSONObject().put("type", 1).put("n", 32768).put("r", 8).put("p", 1).put("salt", hex(salt))
                .put("key", hex(slot.copyOfRange(0, slot.size - 16))).put("key_params", aegisParams(slotIv, slot))))
        val root = JSONObject().put("version", 1).put("header", header)
            .put("db", Crypto.b64(db.copyOfRange(0, db.size - 16)))
        val bytes = Crypto.bytes(root)
        assertTrue(Imports.needsPassword(bytes))
        val result = Imports.file(bytes, pass.toCharArray())
        assertEquals("test@example.org", result.data.accounts.single().name)
        assertThrows(IllegalStateException::class.java) { Imports.file(bytes, "wrong password".toCharArray()) }

        val params = header.getJSONArray("slots").getJSONObject(0)
        for ((field, valid) in mapOf("type" to 1, "n" to 32768, "r" to 8, "p" to 1)) {
            for (bad in listOf(4_294_967_296L + valid, -4_294_967_296L + valid, valid + 0.5)) {
                params.put(field, bad)
                assertThrows("$field=$bad", IllegalArgumentException::class.java) {
                    Imports.file(Crypto.bytes(root), pass.toCharArray())
                }
            }
            params.put(field, valid)
        }
        val reopened = Imports.file(Crypto.bytes(root), pass.toCharArray())
        assertEquals(result.data.groups, reopened.data.groups)
        assertEquals(result.data.accounts.single(), reopened.data.accounts.single().copy(id = result.data.accounts.single().id))
    }

    @Test
    fun twoFasPlainAndEncryptedPreserveOtpParameters() {
        val otp = JSONObject().put("issuer", "Example").put("account", "test@example.org").put("tokenType", "TOTP")
            .put("algorithm", "SHA512").put("digits", 8).put("period", 60)
        val services = JSONArray().put(JSONObject().put("name", "Example").put("secret", testToken.secret).put("otp", otp))
        val plain = Crypto.bytes(JSONObject().put("schemaVersion", 4).put("services", services))
        val password = "synthetic 2FAS password".toCharArray()
        val salt = ByteArray(256) { it.toByte() }
        val iv = ByteArray(12) { 22 }
        val key = Crypto.pbkdf2(password, salt, 10_000)
        val wrapped = Crypto.aes(key, Cipher.ENCRYPT_MODE, iv, services.toString().toByteArray())
        val encrypted = Crypto.bytes(JSONObject().put("schemaVersion", 4)
            .put("servicesEncrypted", listOf(wrapped, salt, iv).joinToString(":", transform = Crypto::b64)))
        val plainAccount = Imports.file(plain, CharArray(0)).data.accounts.single()
        val encryptedAccount = Imports.file(encrypted, password).data.accounts.single()
        assertTrue(Imports.needsPassword(encrypted))
        assertTrue(plainAccount.sameToken(encryptedAccount))
        assertEquals(60, encryptedAccount.period)
        assertEquals(Algorithm.SHA512, encryptedAccount.algorithm)
        assertThrows(AEADBadTagException::class.java) { Imports.file(encrypted, "unrelated password".toCharArray()) }
    }

    @Test
    fun backupPreservesUnicodeAccountsGroupsCountersAndRecoveryCodes() {
        val account = testToken.copy(name = "例 • λ", group = "Personal", favourite = true,
            kind = Kind.HOTP, counter = 9u, recovery = listOf(Recovery("3013-2024"), Recovery("0000-3001", true)))
        val source = VaultData(listOf(account), listOf("Personal", "Spare"))
        val password = "study meadow sunrise".toCharArray()
        val salt = ByteArray(16) { it.toByte() }
        val key = Crypto.derive(password, salt)
        val encrypted = PortableBackup.encode(source, key, salt)
        val second = PortableBackup.encode(source, key, salt)
        assertTrue(PortableBackup.isTorus(encrypted))
        assertFalse(encrypted.contentEquals(second))
        assertFalse(String(encrypted).contains("3013-2024"))
        assertEquals(source, PortableBackup.read(encrypted, password))
        encrypted[35] = (encrypted[35].toInt() xor 1).toByte()
        assertThrows(AEADBadTagException::class.java) { PortableBackup.validated(encrypted, key) }
        assertThrows(AEADBadTagException::class.java) { PortableBackup.read(second, "another password".toCharArray()) }
        assertThrows(AEADBadTagException::class.java) { PortableBackup.validated(second.copyOf(second.size - 1), key) }
    }

    @Test
    fun freshTorusRestorePreservesDistinctRecordsAndUnusedGroups() {
        val first = testToken.copy(group = "Work", recovery = listOf(Recovery("7011", true)))
        val second = first.copy(id = "04ae7839-4cef-4b31-9170-243614dbd86a", favourite = true, group = "Other")
        val third = second.copy(id = "cea747e1-ee44-4e40-aeb5-8490fae41f2d", secret = "MY")
        val source = VaultData(listOf(first, second, third), listOf("Work", "Other", "Empty"))
        val review = ImportReview(ImportBatch(source, native = true), VaultData())
        assertTrue(review.freshRestore)
        assertTrue(review.candidates.all { it.selected })
        assertEquals(0, review.duplicates)
        assertEquals(source, review.merge(VaultData()))
        val groupsOnly = source.copy(accounts = emptyList())
        assertEquals(groupsOnly, ImportReview(ImportBatch(groupsOnly, native = true), VaultData()).merge(VaultData()))
    }

    @Test
    fun torusMergeKeepsExistingRecordsAndRequiresSelectionForConflicts() {
        val base = VaultData(listOf(testToken), listOf("Work"))
        val changed = testToken.copy(favourite = true, group = "Other")
        val duplicate = ImportReview(ImportBatch(base, native = true), base)
        assertEquals(1, duplicate.duplicates)
        val review = ImportReview(ImportBatch(VaultData(listOf(changed), listOf("Other")), native = true), base)
        val candidate = review.candidates.single()
        assertTrue(candidate.conflict)
        assertFalse(candidate.selected)
        candidate.selected = true
        val merged = review.merge(base)
        assertEquals(2, merged.accounts.map(Account::id).toSet().size)
        assertEquals(testToken, merged.accounts.first())
        assertEquals(changed, merged.accounts.last().copy(id = changed.id))
    }

    @Test
    fun twoFasHandlesExplicitNullAndRejectsUnknownVersions() {
        val otp = JSONObject().put("issuer", JSONObject.NULL).put("account", JSONObject.NULL)
            .put("algorithm", JSONObject.NULL).put("tokenType", JSONObject.NULL)
            .put("period", JSONObject.NULL).put("digits", JSONObject.NULL)
        val services = JSONArray().put(JSONObject().put("name", "Example").put("secret", testToken.secret).put("otp", otp))
        val root = JSONObject().put("schemaVersion", 4).put("services", services).put("servicesEncrypted", JSONObject.NULL)
        val batch = Imports.file(Crypto.bytes(root), CharArray(0))
        assertFalse(Imports.needsPassword(Crypto.bytes(root)))
        assertEquals(0, batch.skipped)
        val token = batch.data.accounts.single()
        assertEquals(testToken.copy(name = "", id = token.id), token)
        val rejected = assertThrows(IllegalArgumentException::class.java) {
            Imports.file(Crypto.bytes(root.put("schemaVersion", 77)), CharArray(0))
        }
        assertTrue(rejected.message.orEmpty().contains("schema 4"))
    }

    @Test
    fun migrationReportsUnsupportedPeriodsAndSteamNormalisation() {
        val db = aegisDb()
        val entries = db.getJSONArray("entries")
        val wrongPeriod = JSONObject(entries.getJSONObject(0).toString())
        wrongPeriod.getJSONObject("info").put("period", 50)
        entries.put(wrongPeriod)
        val steam = JSONObject(wrongPeriod.toString()).put("type", "steam")
        entries.put(steam)
        val batch = Imports.file(Crypto.bytes(JSONObject().put("version", 1).put("db", db)), CharArray(0))
        assertEquals(1, batch.skipped)
        assertEquals(5, batch.data.accounts.last().digits)
        assertTrue(batch.notes.any { it.contains("50 seconds") && it.contains("Skipped") })
        assertTrue(batch.notes.any { it.contains("Normalised Steam Guard") })
    }

    @Test
    fun qrConflictingIssuersAndOutOfRangeGoogleNumbersAreRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            Imports.uri("otpauth://totp/First:Person?issuer=Second&secret=JBSWY3DPEHPK3PXP")
        }
        fun migration(payload: ByteArray): Imports.Migration = Imports.google("otpauth-migration://offline?data=" +
            URLEncoder.encode(Base64.getEncoder().encodeToString(payload), "UTF-8"))
        val invalidVersion = ByteArrayOutputStream().apply { number(2, 4_294_967_297uL) }.toByteArray()
        assertThrows(IllegalArgumentException::class.java) { migration(invalidVersion) }
        val invalidIndex = ByteArrayOutputStream().apply { number(4, 4_294_967_296uL) }.toByteArray()
        assertThrows(IllegalArgumentException::class.java) { migration(invalidIndex) }
        val invalidAlgorithm = ByteArrayOutputStream().apply {
            field(1, sample.toByteArray())
            field(2, "Example".toByteArray())
            number(4, 4_294_967_297uL)
        }.toByteArray()
        val report = migration(ByteArrayOutputStream().apply { field(1, invalidAlgorithm) }.toByteArray())
        assertEquals(1, report.skipped)
        assertTrue(report.entries.isEmpty())
    }

    private fun aegisDb(): JSONObject {
        val id = "cd7a7126-bcf7-4359-b8e3-019cc87ca34d"
        val info = JSONObject().put("secret", testToken.secret).put("algo", "SHA1").put("digits", 6).put("period", 60)
        val entry = JSONObject().put("type", "totp").put("name", testToken.name).put("issuer", testToken.issuer)
            .put("groups", JSONArray().put(id)).put("info", info).put("favorite", true)
        return JSONObject().put("version", 3).put("entries", JSONArray().put(entry))
            .put("groups", JSONArray().put(JSONObject().put("uuid", id).put("name", "Work")))
    }

    private fun aegisParams(nonce: ByteArray, ciphertextWithTag: ByteArray): JSONObject =
        JSONObject().put("nonce", hex(nonce)).put("tag", hex(ciphertextWithTag.takeLast(16).toByteArray()))
    private fun hex(value: ByteArray) = value.joinToString("") { "%02x".format(it.toInt() and 255) }

    private fun ByteArrayOutputStream.number(tag: Int, value: ULong) {
        varint((tag * 8).toULong())
        varint(value)
    }

    private fun ByteArrayOutputStream.field(tag: Int, value: ByteArray) {
        varint((tag * 8 + 2).toULong())
        varint(value.size.toULong())
        write(value)
    }

    private fun ByteArrayOutputStream.varint(value: ULong) {
        var remaining = value
        while (remaining > 127u) {
            write(((remaining and 127u) or 128u).toInt())
            remaining = remaining shr 7
        }
        write(remaining.toInt())
    }
}
