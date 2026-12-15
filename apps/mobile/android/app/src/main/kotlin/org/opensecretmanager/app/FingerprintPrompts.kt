// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app

import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity

/**
 * The system's fingerprint prompts, for unlocking and for keeping the
 * password for it. [asker]: who an unlock is for, on a fill, save, or
 * passkey screen, said under the prompt, which covers the screen's own line.
 */
class FingerprintPrompts(
    private val activity: FragmentActivity,
    private val biometricProvider: () -> BiometricUnlock,
    private val session: VaultSession,
    private val asker: String? = null,
    private val onUnlocked: (() -> Unit)? = null,
) {
    constructor(
        activity: FragmentActivity,
        biometric: BiometricUnlock,
        session: VaultSession,
        asker: String? = null,
        onUnlocked: (() -> Unit)? = null,
    ) : this(activity, { biometric }, session, asker, onUnlocked)

    /** A prompt is shown: another would cancel it. */
    private var prompting = false

    private fun prompt(
        title: String,
        subtitle: String?,
        negative: String,
        cipher: javax.crypto.Cipher,
        onAborted: (() -> Unit)? = null,
        onCipher: (javax.crypto.Cipher) -> Unit,
    ) {
        if (prompting) {
            onAborted?.invoke()
            return
        }
        prompting = true
        BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    prompting = false
                    val ready = result.cryptoObject?.cipher
                    if (ready != null) {
                        onCipher(ready)
                    } else {
                        onAborted?.invoke()
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    prompting = false
                    onAborted?.invoke()
                    when (errorCode) {
                        // The owner chose the password, or turned away: the
                        // screen's own button stays.
                        BiometricPrompt.ERROR_NEGATIVE_BUTTON, BiometricPrompt.ERROR_USER_CANCELED, BiometricPrompt.ERROR_CANCELED -> Unit
                        BiometricPrompt.ERROR_LOCKOUT, BiometricPrompt.ERROR_LOCKOUT_PERMANENT ->
                            session.notify(trText("Too many tries with a fingerprint · use the password"))
                        else -> session.notify(errString.toString())
                    }
                }
            },
        ).authenticate(
            BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .apply { subtitle?.let(::setSubtitle) }
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .setNegativeButtonText(negative)
                .build(),
            BiometricPrompt.CryptoObject(cipher),
        )
    }

    fun unlock() {
        val biometric = biometricProvider()
        val cipher = biometric.cipherToRead() ?: run {
            session.notify(trText("Unlock with the password once: the fingerprints on this phone changed"))
            return
        }
        prompt(trText("Unlock the vault"), asker, trText("Use the password"), cipher) {
            when (val secret = biometric.readSecret(it)) {
                is BiometricSecret.WrappingKey -> session.unlockWithKey(secret.key, onUnlocked)
                is BiometricSecret.LegacyPassword -> session.unlock(secret.password, onUnlocked)
            }
        }
    }

    /** After an unlock with a password: seals the derived 32-byte wrapping key for fast next unlocks. */
    fun keep(wrappingKey: ByteArray) {
        if (prompting) {
            wrappingKey.fill(0)
            return
        }
        val biometric = biometricProvider()
        val cipher = try {
            biometric.cipherToStore()
        } catch (error: Exception) {
            wrappingKey.fill(0)
            throw error
        }
        prompt(
            title = trText("Unlock with a fingerprint next time"),
            subtitle = null,
            negative = trText("Not now"),
            cipher = cipher,
            onAborted = { wrappingKey.fill(0) },
        ) { biometric.storeKey(it, wrappingKey) }
    }
}
