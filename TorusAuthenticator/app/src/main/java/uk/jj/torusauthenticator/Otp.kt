// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.torusauthenticator

import java.nio.ByteBuffer
import java.util.Locale
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.json.JSONArray
import org.json.JSONObject

internal enum class Kind { TOTP, HOTP, STEAM }
internal enum class Algorithm(val jca: String) {
    SHA1("HmacSHA1"), SHA256("HmacSHA256"), SHA512("HmacSHA512");

    companion object {
        fun read(value: String): Algorithm = valueOf(value.replace("-", "").uppercase(Locale.ROOT))
    }
}

internal data class Recovery(val code: String, val used: Boolean = false)

internal data class Account(
    val issuer: String,
    val name: String,
    val secret: String,
    val kind: Kind = Kind.TOTP,
    val algorithm: Algorithm = Algorithm.SHA1,
    val digits: Int = 6,
    val period: Int = 30,
    val counter: ULong = 0u,
    val group: String = "",
    val favourite: Boolean = false,
    val recovery: List<Recovery> = emptyList(),
    val id: String = UUID.randomUUID().toString()
) {
    init {
        require(issuer.length <= 160 && name.length <= 160 && group.length <= 80)
        require(issuer.isNotBlank() || name.isNotBlank())
        require(Base32.encode(Base32.decode(secret)) == secret)
        require(period == 30 || period == 60)
        require(if (kind == Kind.STEAM) digits == 5 && period == 30 && algorithm == Algorithm.SHA1 else digits in setOf(6, 8))
        require(recovery.size <= 100 && recovery.all { it.code.isNotBlank() && it.code.length <= 160 })
        require(UUID.fromString(id).toString() == id)
    }

    val label: String get() = issuer.ifBlank { name }
    val identity: Pair<String, String>
        get() = label.trim().lowercase(Locale.ROOT) to (if (issuer.isBlank()) "" else name.trim().lowercase(Locale.ROOT))
    fun sameToken(other: Account): Boolean =
        kind == other.kind && algorithm == other.algorithm && secret == other.secret &&
            digits == other.digits && (kind == Kind.HOTP || period == other.period)

    fun json(): JSONObject = JSONObject()
        .put("id", id).put("issuer", issuer).put("name", name).put("secret", secret)
        .put("kind", kind.name).put("algorithm", algorithm.name).put("digits", digits).put("period", period)
        .put("counter", counter.toString()).put("group", group).put("favourite", favourite)
        .put("recovery", JSONArray(recovery.map { JSONObject().put("code", it.code).put("used", it.used) }))

    companion object {
        fun fromJson(value: JSONObject): Account = with(value) {
            val codes = getJSONArray("recovery")
            require(codes.length() <= 100)
            Account(getString("issuer"), getString("name"), getString("secret"), Kind.valueOf(getString("kind")),
                Algorithm.valueOf(getString("algorithm")), getInt("digits"), getInt("period"),
                getString("counter").toULong(), getString("group"), getBoolean("favourite"),
                List(codes.length()) { Recovery(codes.getJSONObject(it).getString("code"), codes.getJSONObject(it).getBoolean("used")) },
                getString("id"))
        }
    }
}

internal data class VaultData(val accounts: List<Account> = emptyList(), val groups: List<String> = emptyList()) {
    init {
        require(accounts.size <= 2000 && groups.size <= 500)
        require(groups.all { it.isNotBlank() && it.length <= 80 })
        require(groups.map { it.lowercase(Locale.ROOT) }.toSet().size == groups.size)
        require(accounts.map { it.id }.toSet().size == accounts.size)
        require(accounts.all { it.group.isEmpty() || it.group in groups })
    }

    fun json(): JSONObject = JSONObject().put("format", 1)
        .put("accounts", JSONArray(accounts.map(Account::json))).put("groups", JSONArray(groups))

    companion object {
        fun fromJson(value: JSONObject): VaultData {
            require(value.getInt("format") == 1)
            val accounts = value.getJSONArray("accounts")
            val groups = value.getJSONArray("groups")
            require(accounts.length() <= 2000 && groups.length() <= 500)
            return VaultData(List(accounts.length()) { Account.fromJson(accounts.getJSONObject(it)) },
                List(groups.length()) { groups.getString(it) })
        }
    }
}

internal object Base32 {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    fun normalise(value: String): String = encode(decode(value))

    fun decode(value: String): ByteArray {
        val input = value.uppercase(Locale.ROOT).filterNot { it.isWhitespace() || it == '-' }
        val raw = input.trimEnd('=')
        require(raw.length in 2..410 && raw.length % 8 in setOf(0, 2, 4, 5, 7))
        require(raw.length == input.length || input.length == ((raw.length + 7) / 8) * 8)
        val result = ByteArray(raw.length * 5 / 8)
        var buffer = 0
        var bits = 0
        var write = 0
        for (character in raw) {
            val digit = ALPHABET.indexOf(character)
            require(digit >= 0)
            buffer = (buffer shl 5) or digit
            bits += 5
            if (bits >= 8) {
                bits -= 8
                result[write++] = (buffer shr bits).toByte()
            }
        }
        require((buffer and ((1 shl bits) - 1)) == 0)
        return result
    }

    fun encode(bytes: ByteArray): String = buildString {
        var buffer = 0
        var bits = 0
        for (byte in bytes) {
            buffer = (buffer shl 8) or (byte.toInt() and 255)
            bits += 8
            while (bits >= 5) {
                bits -= 5
                append(ALPHABET[(buffer shr bits) and 31])
            }
        }
        if (bits > 0) append(ALPHABET[(buffer shl (5 - bits)) and 31])
    }
}

internal object Otp {
    fun remaining(unixMillis: Long, period: Int): Int =
        period - Math.floorMod(Math.floorDiv(unixMillis, 1000L), period.toLong()).toInt()

    fun movingFactor(account: Account, unixMillis: Long): ULong = when (account.kind) {
        Kind.HOTP -> account.counter
        else -> (unixMillis.coerceAtLeast(0) / (account.period * 1000L)).toULong()
    }

    fun generate(account: Account, factor: ULong): String {
        val secret = Base32.decode(account.secret)
        val digest = try {
            Mac.getInstance(account.algorithm.jca).run {
                init(SecretKeySpec(secret, account.algorithm.jca))
                doFinal(ByteBuffer.allocate(8).putLong(factor.toLong()).array())
            }
        } finally { secret.fill(0) }
        val offset = digest.last().toInt() and 15
        var binary = ByteBuffer.wrap(digest, offset, 4).int and Int.MAX_VALUE
        digest.fill(0)
        if (account.kind == Kind.STEAM) {
            val alphabet = "23456789BCDFGHJKMNPQRTVWXY"
            return buildString {
                repeat(5) {
                    append(alphabet[binary % alphabet.length])
                    binary /= alphabet.length
                }
            }
        }
        val modulus = if (account.digits == 6) 1_000_000 else 100_000_000
        return (binary % modulus).toString().padStart(account.digits, '0')
    }
}
