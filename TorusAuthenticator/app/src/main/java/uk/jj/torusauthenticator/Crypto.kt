// SPDX-License-Identifier: GPL-3.0-only
// Torus Authenticator – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.torusauthenticator

import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.json.JSONObject

internal object Crypto {
    const val MAX_FILE = 32 * 1024 * 1024
    private val random = SecureRandom()
    fun random(size: Int): ByteArray = ByteArray(size).also(random::nextBytes)
    fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
    fun unb64(value: String): ByteArray = Base64.getDecoder().decode(value)
    fun json(bytes: ByteArray): JSONObject = JSONObject(String(bytes, StandardCharsets.UTF_8))
    fun bytes(value: JSONObject): ByteArray = value.toString().toByteArray(StandardCharsets.UTF_8)

    fun derive(password: CharArray, salt: ByteArray, memory: Int = 65_536, passes: Int = 3, lanes: Int = 4): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13).withSalt(salt)
            .withMemoryAsKB(memory).withIterations(passes).withParallelism(lanes).build()
        return ByteArray(32).also { Argon2BytesGenerator().apply { init(params) }.generateBytes(password, it) }
    }

    fun pbkdf2(password: CharArray, salt: ByteArray, iterations: Int): ByteArray {
        val spec = PBEKeySpec(password, salt, iterations, 256)
        return try { SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded }
        finally { spec.clearPassword() }
    }

    fun aes(key: ByteArray, mode: Int, nonce: ByteArray, data: ByteArray, aad: ByteArray? = null): ByteArray {
        require(key.size == 32 && nonce.size == 12)
        return Cipher.getInstance("AES/GCM/NoPadding").run {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            if (aad != null) updateAAD(aad)
            doFinal(data)
        }
    }

    fun seal(key: ByteArray, data: ByteArray, purpose: String): ByteArray {
        val nonce = random(12)
        return nonce + aes(key, Cipher.ENCRYPT_MODE, nonce, data, purpose.toByteArray(StandardCharsets.UTF_8))
    }

    fun open(key: ByteArray, data: ByteArray, purpose: String): ByteArray {
        require(data.size >= 28)
        return aes(key, Cipher.DECRYPT_MODE, data.copyOfRange(0, 12), data.copyOfRange(12, data.size),
            purpose.toByteArray(StandardCharsets.UTF_8))
    }
}

internal object PortableBackup {
    private val magic = "TORUS2FA1".toByteArray(StandardCharsets.US_ASCII)
    private const val SALT = 16

    fun isTorus(bytes: ByteArray): Boolean = bytes.size >= magic.size && magic.indices.all { bytes[it] == magic[it] }

    fun encode(data: VaultData, key: ByteArray, salt: ByteArray): ByteArray {
        require(salt.size == SALT)
        val header = magic + salt
        val nonce = Crypto.random(12)
        val payload = Crypto.bytes(data.json())
        return try {
            val encrypted = Crypto.aes(key, Cipher.ENCRYPT_MODE, nonce, payload, header)
            require(header.size + nonce.size + encrypted.size <= Crypto.MAX_FILE)
            header + nonce + encrypted
        } finally { payload.fill(0) }
    }

    fun read(file: ByteArray, password: CharArray): VaultData {
        require(isTorus(file) && file.size in (magic.size + SALT + 28)..Crypto.MAX_FILE)
        val headerEnd = magic.size + SALT
        val salt = file.copyOfRange(magic.size, headerEnd)
        val key = Crypto.derive(password, salt)
        return try { validated(file, key) } finally { key.fill(0) }
    }

    fun validated(file: ByteArray, key: ByteArray): VaultData {
        require(isTorus(file) && file.size in (magic.size + SALT + 28)..Crypto.MAX_FILE)
        val headerEnd = magic.size + SALT
        val nonce = file.copyOfRange(headerEnd, headerEnd + 12)
        val plain = Crypto.aes(key, Cipher.DECRYPT_MODE, nonce,
            file.copyOfRange(headerEnd + 12, file.size), file.copyOfRange(0, headerEnd))
        return try { VaultData.fromJson(Crypto.json(plain)) } finally { plain.fill(0) }
    }
}
