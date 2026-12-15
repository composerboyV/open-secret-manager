// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Secret decrypted from Android Keystore after strong biometric verification. */
sealed class BiometricSecret {
    /** 32-byte Argon2id-derived vault wrapping key (fast unlock, skips Argon2id). */
    class WrappingKey(val key: ByteArray) : BiometricSecret()

    /** Legacy plaintext password stored by builds prior to wrapping-key storage. */
    class LegacyPassword(val password: String) : BiometricSecret()
}

/**
 * Unlocking with a fingerprint or the face instead of typing the password.
 *
 * The 32-byte password-wrapping key derived from the device's password is kept
 * encrypted under a key that Android's keystore holds in secure hardware and
 * uses only after a strong biometric check. A new fingerprint or face enrolled
 * on the phone makes the key unusable, and changing the vault password rotates
 * the vault's salt and wrapper, invalidating any stored key. Legacy plaintext
 * entries written by earlier builds continue to unlock transparently.
 */
class BiometricUnlock(context: Context, val slotId: String = DEFAULT_SLOT_ID) {
    private val keyAlias: String =
        if (slotId == DEFAULT_SLOT_ID) KEY_ALIAS else "$KEY_ALIAS-$slotId"
    private val preferences = context.getSharedPreferences(
        if (slotId == DEFAULT_SLOT_ID) PREFS_PREFIX else "$PREFS_PREFIX-$slotId",
        Context.MODE_PRIVATE,
    )
    private val manager = BiometricManager.from(context)

    /** The phone has a strong biometric enrolled. */
    val available: Boolean
        get() = manager.canAuthenticate(BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

    val enabled: Boolean
        get() = preferences.contains(CIPHERTEXT)

    /** True when an earlier build stored a legacy plaintext password instead of a 32-byte wrapping key. */
    val isLegacyFormat: Boolean
        get() = enabled && preferences.getString(FORMAT, null) != FORMAT_WRAPPING_KEY

    /** A cipher to encrypt the wrapping key with, once a biometric check lets it run. */
    fun cipherToStore(): Cipher {
        deleteKey()
        return Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, newKey()) }
    }

    /** Encrypts the 32-byte derived wrapping key and wipes the caller's buffer. */
    fun storeKey(cipher: Cipher, wrappingKey: ByteArray) {
        try {
            val ciphertext = cipher.doFinal(wrappingKey)
            preferences.edit()
                .putString(CIPHERTEXT, Base64.encodeToString(ciphertext, Base64.NO_WRAP))
                .putString(IV, Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
                .putString(FORMAT, FORMAT_WRAPPING_KEY)
                .apply()
        } finally {
            wrappingKey.fill(0)
        }
    }

    fun store(cipher: Cipher, password: String) {
        val ciphertext = cipher.doFinal(password.toByteArray(Charsets.UTF_8))
        preferences.edit()
            .putString(CIPHERTEXT, Base64.encodeToString(ciphertext, Base64.NO_WRAP))
            .putString(IV, Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            .remove(FORMAT)
            .apply()
    }

    /**
     * A cipher to decrypt the stored key with, once a biometric check lets it
     * run, or null if the key no longer works (a new biometric was
     * enrolled), which turns this off.
     */
    fun cipherToRead(): Cipher? {
        val iv = preferences.getString(IV, null) ?: return null
        val key = existingKey() ?: return null.also { disable() }
        return try {
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, Base64.decode(iv, Base64.NO_WRAP)))
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            disable()
            null
        }
    }

    fun readSecret(cipher: Cipher): BiometricSecret {
        val ciphertext = Base64.decode(preferences.getString(CIPHERTEXT, "")!!, Base64.NO_WRAP)
        val plain = cipher.doFinal(ciphertext)
        return if (preferences.getString(FORMAT, null) == FORMAT_WRAPPING_KEY && plain.size == 32) {
            BiometricSecret.WrappingKey(plain)
        } else {
            try {
                BiometricSecret.LegacyPassword(String(plain, Charsets.UTF_8))
            } finally {
                plain.fill(0)
            }
        }
    }

    fun read(cipher: Cipher): String {
        val ciphertext = Base64.decode(preferences.getString(CIPHERTEXT, "")!!, Base64.NO_WRAP)
        return String(cipher.doFinal(ciphertext), Charsets.UTF_8)
    }

    fun disable() {
        preferences.edit().clear().apply()
        deleteKey()
    }

    private fun keyStore() = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private fun existingKey(): SecretKey? = keyStore().getKey(keyAlias, null) as SecretKey?

    private fun deleteKey() {
        keyStore().deleteEntry(keyAlias)
    }

    private fun newKey(): SecretKey {
        val spec = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
            .apply {
                // Every use needs its own biometric check.
                if (Build.VERSION.SDK_INT >= 30) {
                    setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                }
            }
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
            .apply { init(spec) }
            .generateKey()
    }

    companion object {
        const val DEFAULT_SLOT_ID = "default"
        private const val KEYSTORE = "AndroidKeyStore"
        private const val PREFS_PREFIX = "biometric-unlock"
        private const val KEY_ALIAS = "device-password"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val CIPHERTEXT = "ciphertext"
        private const val IV = "iv"
        private const val FORMAT = "format"
        private const val FORMAT_WRAPPING_KEY = "wrapping-key-v1"
    }
}
