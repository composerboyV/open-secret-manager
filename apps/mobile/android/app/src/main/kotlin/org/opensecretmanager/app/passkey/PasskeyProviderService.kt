// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app.passkey

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePasswordCredentialRequest
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import java.util.concurrent.atomic.AtomicInteger
import org.json.JSONObject
import org.opensecretmanager.app.R
import org.opensecretmanager.app.VaultApp
import org.opensecretmanager.app.autofill.Requester
import org.opensecretmanager.vault.Asks
import org.opensecretmanager.vault.Device
import org.opensecretmanager.vault.ItemSummary
import org.opensecretmanager.vault.PasskeySignIn
import org.opensecretmanager.vault.VaultSlotInfo
import org.opensecretmanager.vault.checkPasskeyRequest

/**
 * Passkeys and passwords for Android's Credential Manager, from Android 14 on.
 * Asked to save one, it offers one place, the vault, whether it is locked or
 * not. Asked for one while the vault is locked, it says nothing of what the
 * vault holds: the only entry is "Unlock Open Secret Manager". While it is
 * unlocked, it names each passkey or password login the vault holds for the
 * site or app that asks. Choosing an entry opens [PasskeyActivity], which
 * unlocks, says who asks, verifies the owner when a passkey site wants it, and
 * makes, saves, or fills. A request this app does not answer, such as one for a
 * site no passkey may be for, an `http://` page, or an app that speaks for a
 * page but is not a browser it trusts, is left to the other providers.
 */
@RequiresApi(34)
class PasskeyProviderService : CredentialProviderService() {
    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        val info = request.callingAppInfo
        if (info == null || info.packageName == packageName) return callback.onResult(BeginCreateCredentialResponse())
        val action = when (request) {
            is BeginCreatePublicKeyCredentialRequest -> {
                val asker = PasskeyAsker.of(this, info, request.clientDataHash)
                    ?.takeIf { runCatching { checkPasskeyRequest(request.requestJson, it.caller, true) }.isSuccess }
                if (asker != null) PasskeyActivity.CREATE else null
            }
            is BeginCreatePasswordCredentialRequest -> {
                val asker = PasskeyAsker.of(this, info, null)
                    ?.takeIf { it.requester !is Requester.Web || it.requester.origin.startsWith("https://") }
                if (asker != null) PasskeyActivity.CREATE_PASSWORD else null
            }
            else -> null
        } ?: return callback.onResult(BeginCreateCredentialResponse())
        val entry = CreateEntry(
            getString(R.string.passkey_account),
            PasskeyEntries.pending(this, Intent(this, PasskeyActivity::class.java).setAction(action)),
            description = getString(R.string.passkey_saved_where),
        )
        callback.onResult(BeginCreateCredentialResponse(listOf(entry)))
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val info = request.callingAppInfo
        if (info == null || info.packageName == packageName) return callback.onResult(BeginGetCredentialResponse())
        val passkeys = PasskeyEntries.askedPasskeys(this, request)
        val passwords = PasskeyEntries.askedPasswords(this, request)
        if (passkeys.isEmpty() && passwords.isEmpty()) return callback.onResult(BeginGetCredentialResponse())
        val session = (application as VaultApp).session
        val multiVault = session.state.value.slots.size > 1
        session.offeredCredentialsAll({ unlocked, _ ->
            PasskeyEntries.queryAll(unlocked, passkeys, passwords)
        }) { found ->
            callback.onResult(
                if (found == null) {
                    BeginGetCredentialResponse(
                        authenticationActions = listOf(
                            AuthenticationAction(
                                getString(R.string.passkey_unlock),
                                PasskeyEntries.pending(this, Intent(this, PasskeyActivity::class.java).setAction(PasskeyActivity.UNLOCK)),
                            ),
                        ),
                    )
                } else {
                    PasskeyEntries.responseMulti(this, passkeys, passwords, found, multiVault)
                },
            )
        }
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        // Nothing is kept of a sign-in to clear.
        callback.onResult(null)
    }
}

/** What the system's list shows for a Credential Manager request, from the service and once [PasskeyActivity] unlocked. */
@RequiresApi(34)
internal object PasskeyEntries {
    /** Each entry's own request code, so that each keeps its own extras. */
    private val requests = AtomicInteger()

    internal data class Queried(
        val passkeys: List<PasskeySignIn?>,
        val passwords: List<List<ItemSummary>>,
    )

    /** Mutable, as the system adds the request to it; not one-shot, as an entry can be chosen again after going back. */
    fun pending(context: Context, intent: Intent): PendingIntent =
        PendingIntent.getActivity(context, requests.incrementAndGet(), intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

    /** The passkey requests this app answers, each with who asks. */
    fun askedPasskeys(context: Context, request: BeginGetCredentialRequest): List<Pair<BeginGetPublicKeyCredentialOption, PasskeyAsker>> {
        val info = request.callingAppInfo ?: return emptyList()
        val apps = PasskeyApps(context)
        return request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>().mapNotNull { option ->
            val asker = PasskeyAsker.of(context, info, option.clientDataHash) ?: return@mapNotNull null
            if (asker.requester is Requester.App) {
                val rpId = runCatching { JSONObject(option.requestJson).optString("rpId") }.getOrNull()?.trim().orEmpty()
                if (rpId.isEmpty() || (!apps.allowed(asker.requester, rpId) && !asker.linkedTo(rpId))) {
                    return@mapNotNull null
                }
            }
            asker.takeIf { runCatching { checkPasskeyRequest(option.requestJson, it.caller, false) }.isSuccess }
                ?.let { option to it }
        }
    }

    /** The password requests this app answers, each with who asks. */
    fun askedPasswords(context: Context, request: BeginGetCredentialRequest): List<Pair<BeginGetPasswordOption, PasskeyAsker>> {
        val info = request.callingAppInfo ?: return emptyList()
        val asker = PasskeyAsker.of(context, info, null) ?: return emptyList()
        if (asker.requester is Requester.Web && !asker.requester.origin.startsWith("https://")) return emptyList()
        return request.beginGetCredentialOptions
            .filterIsInstance<BeginGetPasswordOption>()
            .map { it to asker }
    }

    /** Reads matching passkeys and password logins from an unlocked [device]. */
    fun query(
        device: Device,
        passkeys: List<Pair<BeginGetPublicKeyCredentialOption, PasskeyAsker>>,
        passwords: List<Pair<BeginGetPasswordOption, PasskeyAsker>>,
    ): Queried = Queried(
        passkeys = passkeys.map { (option, asker) -> runCatching { device.passkeySignIn(option.requestJson, asker.caller) }.getOrNull() },
        passwords = passwords.map { (option, asker) ->
            val offered = runCatching { device.offer(asker.requester.asked(), Asks.LOGIN).logins }.getOrDefault(emptyList())
            val allowed = option.allowedUserIds
            if (allowed.isEmpty()) offered else offered.filter { it.username in allowed }
        },
    )

    /** Entries for every passkey and password login [found] names for its request. */
    fun response(
        context: Context,
        passkeys: List<Pair<BeginGetPublicKeyCredentialOption, PasskeyAsker>>,
        passwords: List<Pair<BeginGetPasswordOption, PasskeyAsker>>,
        found: Queried,
    ): BeginGetCredentialResponse {
        val apps = PasskeyApps(context)
        val passkeyEntries: List<CredentialEntry> = passkeys.zip(found.passkeys).flatMap { (request, signIn) ->
            val asker = request.second
            val app = asker.requester as? Requester.App
            if (signIn == null || (app != null && !apps.allowed(app, signIn.rpId) && !asker.linkedTo(signIn.rpId))) {
                emptyList()
            } else {
                signIn.passkeys.map { passkey ->
                    val intent = Intent(context, PasskeyActivity::class.java)
                        .setAction(PasskeyActivity.GET)
                        .putExtra(PasskeyActivity.ITEM, passkey.itemId)
                        .putExtra(PasskeyActivity.CREDENTIAL, passkey.credentialId)
                    PublicKeyCredentialEntry(
                        context,
                        passkey.userName.ifEmpty { passkey.title },
                        pending(context, intent),
                        request.first,
                        displayName = passkey.userDisplayName.takeIf { it.isNotEmpty() && it != passkey.userName },
                    )
                }
            }
        }
        val passwordEntries: List<CredentialEntry> = passwords.zip(found.passwords).flatMap { (request, logins) ->
            logins.map { login ->
                val intent = Intent(context, PasskeyActivity::class.java)
                    .setAction(PasskeyActivity.GET_PASSWORD)
                    .putExtra(PasskeyActivity.ITEM, login.id)
                PasswordCredentialEntry.Builder(
                    context,
                    login.username.ifEmpty { login.title },
                    pending(context, intent),
                    request.first,
                )
                    .setDisplayName(login.title.takeIf { it.isNotEmpty() && it != login.username })
                    .build()
            }
        }
        return BeginGetCredentialResponse(credentialEntries = passkeyEntries + passwordEntries)
    }

    internal data class QueriedMulti(
        val passkeys: List<List<Triple<String, String, PasskeySignIn>>>,
        val passwords: List<List<Triple<String, String, ItemSummary>>>,
    )

    /** Reads matching passkeys and password logins across ALL simultaneously unlocked slots. */
    fun queryAll(
        unlocked: List<Pair<VaultSlotInfo, Device>>,
        passkeys: List<Pair<BeginGetPublicKeyCredentialOption, PasskeyAsker>>,
        passwords: List<Pair<BeginGetPasswordOption, PasskeyAsker>>,
    ): QueriedMulti = QueriedMulti(
        passkeys = passkeys.map { (option, asker) ->
            unlocked.mapNotNull { (info, dev) ->
                runCatching { dev.passkeySignIn(option.requestJson, asker.caller) }.getOrNull()
                    ?.let { Triple(info.slotId, info.name, it) }
            }
        },
        passwords = passwords.map { (option, asker) ->
            val allowed = option.allowedUserIds
            unlocked.flatMap { (info, dev) ->
                val offered = runCatching { dev.offer(asker.requester.asked(), Asks.LOGIN).logins }.getOrDefault(emptyList())
                (if (allowed.isEmpty()) offered else offered.filter { it.username in allowed })
                    .map { Triple(info.slotId, info.name, it) }
            }
        },
    )

    /** Multi-vault Credential Manager entries tagging `[VaultName]` when 2+ slots exist. */
    fun responseMulti(
        context: Context,
        passkeys: List<Pair<BeginGetPublicKeyCredentialOption, PasskeyAsker>>,
        passwords: List<Pair<BeginGetPasswordOption, PasskeyAsker>>,
        found: QueriedMulti,
        multiVault: Boolean,
    ): BeginGetCredentialResponse {
        val apps = PasskeyApps(context)
        val passkeyEntries: List<CredentialEntry> = passkeys.zip(found.passkeys).flatMap { (request, perSlot) ->
            val asker = request.second
            val app = asker.requester as? Requester.App
            perSlot.flatMap { (slotId, vaultName, signIn) ->
                if (app != null && !apps.allowed(app, signIn.rpId) && !asker.linkedTo(signIn.rpId)) {
                    emptyList()
                } else {
                    signIn.passkeys.map { passkey ->
                        val intent = Intent(context, PasskeyActivity::class.java)
                            .setAction(PasskeyActivity.GET)
                            .putExtra(PasskeyActivity.ITEM, passkey.itemId)
                            .putExtra(PasskeyActivity.CREDENTIAL, passkey.credentialId)
                            .putExtra(PasskeyActivity.SLOT_ID, slotId)
                        val baseDisplay = passkey.userDisplayName.takeIf { it.isNotEmpty() && it != passkey.userName }
                        val display = when {
                            multiVault && baseDisplay != null -> "$baseDisplay · [$vaultName]"
                            multiVault -> "[$vaultName]"
                            else -> baseDisplay
                        }
                        PublicKeyCredentialEntry(
                            context,
                            passkey.userName.ifEmpty { passkey.title },
                            pending(context, intent),
                            request.first,
                            displayName = display,
                        )
                    }
                }
            }
        }
        val passwordEntries: List<CredentialEntry> = passwords.zip(found.passwords).flatMap { (request, logins) ->
            logins.map { (slotId, vaultName, login) ->
                val intent = Intent(context, PasskeyActivity::class.java)
                    .setAction(PasskeyActivity.GET_PASSWORD)
                    .putExtra(PasskeyActivity.ITEM, login.id)
                    .putExtra(PasskeyActivity.SLOT_ID, slotId)
                val baseDisplay = login.title.takeIf { it.isNotEmpty() && it != login.username }
                val display = when {
                    multiVault && baseDisplay != null -> "$baseDisplay · [$vaultName]"
                    multiVault -> "[$vaultName]"
                    else -> baseDisplay
                }
                PasswordCredentialEntry.Builder(
                    context,
                    login.username.ifEmpty { login.title },
                    pending(context, intent),
                    request.first,
                )
                    .setDisplayName(display)
                    .build()
            }
        }
        return BeginGetCredentialResponse(credentialEntries = passkeyEntries + passwordEntries)
    }
}
