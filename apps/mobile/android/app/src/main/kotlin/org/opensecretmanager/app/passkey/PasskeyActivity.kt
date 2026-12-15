// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app.passkey

import android.content.Intent
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.os.Bundle
import android.os.SystemClock
import org.opensecretmanager.app.OsmTheme
import org.opensecretmanager.app.tr
import org.opensecretmanager.app.trText
import androidx.activity.compose.setContent
import androidx.annotation.RequiresApi
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.credentials.CreatePasswordRequest
import androidx.credentials.CreatePasswordResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PasswordCredential
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.domerrors.DataError
import androidx.credentials.exceptions.domerrors.DomError
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.domerrors.NotAllowedError
import androidx.credentials.exceptions.domerrors.NotSupportedError
import androidx.credentials.exceptions.domerrors.SecurityError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.PendingIntentHandler
import org.opensecretmanager.app.BiometricUnlock
import org.opensecretmanager.app.Busy
import org.opensecretmanager.app.FingerprintPrompts
import org.opensecretmanager.app.Message
import org.opensecretmanager.app.ProtectedActivity
import org.opensecretmanager.app.Screen
import org.opensecretmanager.app.UiState
import org.opensecretmanager.app.Unlock
import org.opensecretmanager.app.VaultApp
import org.opensecretmanager.app.VaultDot
import org.opensecretmanager.app.VaultSession
import org.opensecretmanager.app.autofill.Asker
import org.opensecretmanager.app.autofill.AutofillSlotStrip
import org.opensecretmanager.app.autofill.Requester
import org.opensecretmanager.app.autofill.SaveChoices
import org.opensecretmanager.app.screenState
import org.opensecretmanager.vault.Asks
import org.opensecretmanager.vault.MobileException
import org.opensecretmanager.vault.PasskeyCreation
import org.opensecretmanager.vault.PasskeyRefusal
import org.opensecretmanager.vault.PasskeySignIn
import org.opensecretmanager.vault.PasskeyVerification

/**
 * Where a passkey is made or used, after the owner chose this app in the
 * system's list: unlock if the vault is locked, see who asks, and, for a
 * new passkey, choose where it goes. An app that is not a browser is named
 * as such the first time it asks for a site's passkeys, with whether
 * Android verified the site names it as its own; the owner's choice is
 * remembered for that app and site only after verification and signing
 * succeed. The owner is verified when the site asks for it and does not
 * refuse it: an explicit unlock performed inside this screen verifies the
 * owner once within [UNLOCK_VERIFICATION_TTL_MS], and otherwise a Class 3
 * strong biometric (`BIOMETRIC_STRONG`) or this phone's vault password does,
 * every time; nothing is said to be verified that was not.
 */
@RequiresApi(34)
class PasskeyActivity : ProtectedActivity() {
    private lateinit var session: VaultSession
    private lateinit var asked: Asked

    /**
     * Monotonic timestamp when the owner explicitly unlocked the vault inside
     * this Activity instance. Cleared on [onStop] and consumed once by
     * [consumeUnlockedHere] so an external unlock cannot spoof UV=1.
     */
    private var unlockedInActivityAt: Long? = null

    /** Pending vault-password verification fallback when strong biometrics are unavailable or declined. */
    internal var verifyPasswordPrompt by mutableStateOf<VerifyPasswordRequest?>(null)
        private set

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setResult(RESULT_CANCELED)
        session = (application as VaultApp).session
        if (savedInstanceState == null) session.askAtOnceNext()
        asked = read(intent) ?: return finish()
        val current = asked
        if (current is Asked.Get && session.state.value.unlockedSlotCount > 0 && passkeyAllowed(current.asker, null)) {
            background = window.decorView.background
            window.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            return signIn(current)
        }
        if (current is Asked.GetPassword && session.state.value.unlockedSlotCount > 0) {
            background = window.decorView.background
            window.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            return fillPassword(current)
        }
        show()
    }

    override fun onStop() {
        super.onStop()
        unlockedInActivityAt = null
    }

    /** What [onCreate] drew over, while nothing is drawn. */
    private var background: android.graphics.drawable.Drawable? = null

    private fun show() {
        background?.let(window::setBackgroundDrawable)
        background = null
        val prompts = FingerprintPrompts(this, { session.biometricForActive() }, session, asked.asker?.requester?.said, ::markUnlockedHere)
        setContent {
            OsmTheme {
                PasskeyScreen(asked, session, prompts, this)
            }
        }
    }

    /** What the system asked of the entry the owner chose. */
    private fun read(intent: Intent): Asked? = when (intent.action) {
        CREATE -> PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)?.let { request ->
            val create = request.callingRequest as? CreatePublicKeyCredentialRequest ?: return@let null
            PasskeyAsker.of(this, request.callingAppInfo, create.clientDataHash)?.let { Asked.Create(create.requestJson, it, create.isConditional) }
        }
        CREATE_PASSWORD -> PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)?.let { request ->
            val create = request.callingRequest as? CreatePasswordRequest ?: return@let null
            PasskeyAsker.of(this, request.callingAppInfo, null)
                ?.takeIf { it.requester !is Requester.Web || it.requester.origin.startsWith("https://") }
                ?.let { Asked.CreatePassword(create.id, create.password, it) }
        }
        GET -> PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)?.let { request ->
            val option = request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().firstOrNull() ?: return@let null
            val item = intent.getStringExtra(ITEM) ?: return@let null
            val credential = intent.getStringExtra(CREDENTIAL) ?: return@let null
            val slotId = intent.getStringExtra(SLOT_ID)
            PasskeyAsker.of(this, request.callingAppInfo, option.clientDataHash)?.let { Asked.Get(option.requestJson, it, item, credential, slotId) }
        }
        GET_PASSWORD -> PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)?.let { request ->
            val item = intent.getStringExtra(ITEM) ?: return@let null
            val slotId = intent.getStringExtra(SLOT_ID)
            PasskeyAsker.of(this, request.callingAppInfo, null)
                ?.takeIf { it.requester !is Requester.Web || it.requester.origin.startsWith("https://") }
                ?.let { Asked.GetPassword(it, item, slotId) }
        }
        UNLOCK -> PendingIntentHandler.retrieveBeginGetCredentialRequest(intent)?.let { Asked.Unlock(it) }
        else -> null
    }

    /** Whether the app asking may use [rpId]'s passkeys without asking the owner first: a page of a trusted browser always may. */
    internal fun passkeyAllowed(asker: PasskeyAsker, rpId: String?): Boolean {
        val app = asker.requester as? Requester.App ?: return true
        return rpId != null && PasskeyApps(this).allowed(app, rpId)
    }

    internal fun allow(asker: PasskeyAsker, rpId: String) {
        (asker.requester as? Requester.App)?.let { PasskeyApps(this).allow(it, rpId) }
    }

    /** Records an explicit unlock completed inside this Activity. */
    internal fun markUnlockedHere() {
        unlockedInActivityAt = SystemClock.elapsedRealtime()
    }

    /** Consumes a fresh in-activity unlock once for user verification. */
    private fun consumeUnlockedHere(): Boolean {
        val at = unlockedInActivityAt ?: return false
        unlockedInActivityAt = null
        return session.state.value.screen == Screen.UNLOCKED &&
            SystemClock.elapsedRealtime() - at <= UNLOCK_VERIFICATION_TTL_MS
    }

    private fun askVaultPassword(title: String, done: (Boolean) -> Unit) {
        verifyPasswordPrompt = VerifyPasswordRequest(title, done)
        if (background != null) show()
    }

    internal fun finishPasswordVerification(password: String) {
        val pending = verifyPasswordPrompt ?: return
        if (pending.submitting) return
        verifyPasswordPrompt = pending.copy(submitting = true)
        session.verifyVaultPassword(password) { verified ->
            if (verified) {
                pending.done(true)
            } else {
                verifyPasswordPrompt = null
                cancel()
            }
        }
    }

    /**
     * Verifies the owner as the site asks, then [done] with whether the owner
     * was verified, or ends the request if the owner cancelled. Only Class 3
     * strong biometrics (`BIOMETRIC_STRONG`) or this phone's vault password
     * satisfy user verification (never weak device credentials).
     */
    internal fun verify(verification: PasskeyVerification, title: String, done: (Boolean) -> Unit) {
        if (consumeUnlockedHere()) return done(true)
        if (verification == PasskeyVerification.DISCOURAGED) return done(false)
        val canStrong = BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS
        if (!canStrong) {
            if (verification == PasskeyVerification.PREFERRED) return done(false)
            return askVaultPassword(title, done)
        }
        BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = done(true)

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON) {
                        askVaultPassword(title, done)
                    } else {
                        cancel()
                    }
                }
            },
        ).authenticate(
            BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(asked.asker?.requester?.said ?: "")
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .setNegativeButtonText(trText("Use vault password"))
                .build(),
        )
    }

    /** Signs in with the passkey the owner chose, once the site's request is read and the owner verified. */
    internal fun signIn(get: Asked.Get, allowOnSuccess: Boolean = false) {
        session.forPasskeyInSlot(get.slotId, { it.passkeySignIn(get.options, get.asker.caller) }) { read ->
            val signIn = read.getOrElse { error ->
                if (error is MobileException.Locked && background != null) {
                    return@forPasskeyInSlot show()
                }
                return@forPasskeyInSlot fail(error)
            }
            if (signIn.passkeys.none { it.itemId == get.item && it.credentialId == get.credential }) {
                return@forPasskeyInSlot fail(NotAllowedError(), "That passkey is not one this site takes")
            }
            verify(signIn.verification, "Sign in to ${signIn.rpId}") { verified ->
                session.forPasskeyInSlot(get.slotId, { it.signInWithPasskey(get.options, get.asker.caller, get.item, get.credential, verified) }) { signed ->
                    signed.onSuccess { json ->
                        if (allowOnSuccess) allow(get.asker, signIn.rpId)
                        signedIn(json)
                    }.onFailure(::fail)
                }
            }
        }
    }

    /** Makes the passkey once the owner chose to save it, into the login [into] or a new one in [slotId]. */
    internal fun create(create: Asked.Create, creation: PasskeyCreation, into: String?, slotId: String? = null) {
        verify(creation.verification, "Save a passkey for ${creation.rpId}") { verified ->
            session.forPasskeyInSlot(slotId, { it.createPasskey(create.options, create.asker.caller, verified, into) }) { made ->
                made.onSuccess { json ->
                    allow(create.asker, creation.rpId)
                    created(json)
                }.onFailure(::fail)
            }
        }
    }

    /** Fills the password login the owner chose in Android's Credential Manager sheet. */
    internal fun fillPassword(get: Asked.GetPassword) {
        session.forPasskeyInSlot(get.slotId, { it.fill(get.asker.requester.asked(), get.item, Asks.LOGIN) }) { read ->
            val filled = read.getOrElse { error ->
                if (error is MobileException.Locked && background != null) {
                    return@forPasskeyInSlot show()
                }
                return@forPasskeyInSlot fail(error)
            }
            val creds = filled.credentials ?: return@forPasskeyInSlot fail(MobileException.NotFound())
            val result = Intent()
            PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PasswordCredential(creds.username, creds.password)))
            setResult(RESULT_OK, result)
            finish()
        }
    }

    /** Completes a Credential Manager password save after the vault wrote the login. */
    internal fun passwordCreated() {
        val result = Intent()
        PendingIntentHandler.setCreateCredentialResponse(result, CreatePasswordResponse())
        setResult(RESULT_OK, result)
        finish()
    }

    /** After an unlock that the system's list asked for: the passkeys and passwords across unlocked vaults. */
    internal fun unlocked(unlock: Asked.Unlock) {
        val passkeys = PasskeyEntries.askedPasskeys(this, unlock.request)
        val passwords = PasskeyEntries.askedPasswords(this, unlock.request)
        val multiVault = session.state.value.slots.size > 1
        session.offeredCredentialsAll({ unlocked, _ -> PasskeyEntries.queryAll(unlocked, passkeys, passwords) }) { found ->
            val result = Intent()
            val queried = found ?: PasskeyEntries.QueriedMulti(emptyList(), emptyList())
            PendingIntentHandler.setBeginGetCredentialResponse(
                result,
                PasskeyEntries.responseMulti(this, passkeys, passwords, queried, multiVault),
            )
            setResult(RESULT_OK, result)
            finish()
        }
    }

    private fun created(json: String) {
        val result = Intent()
        PendingIntentHandler.setCreateCredentialResponse(result, CreatePublicKeyCredentialResponse(json))
        setResult(RESULT_OK, result)
        finish()
    }

    private fun signedIn(json: String) {
        val result = Intent()
        PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PublicKeyCredential(json)))
        setResult(RESULT_OK, result)
        finish()
    }

    /** Ends the request with what failed, as the site is told it. */
    internal fun fail(error: Throwable) {
        val reason = (error as? MobileException)?.message ?: error.message
        when (error) {
            is MobileException.PasskeyRefused -> fail(
                when (error.refusal) {
                    PasskeyRefusal.SITE -> SecurityError()
                    PasskeyRefusal.ALGORITHM -> NotSupportedError()
                    PasskeyRefusal.MALFORMED -> DataError()
                },
                error.reason,
            )
            is MobileException.PasskeyExists -> fail(InvalidStateError(), "Your vault already has a passkey for this account")
            is MobileException.NotVerified -> fail(NotAllowedError(), "The site asks to verify it is you")
            else -> {
                val result = Intent()
                when (asked) {
                    is Asked.Create, is Asked.CreatePassword -> PendingIntentHandler.setCreateCredentialException(result, CreateCredentialUnknownException(reason))
                    else -> PendingIntentHandler.setGetCredentialException(result, GetCredentialUnknownException(reason))
                }
                setResult(RESULT_OK, result)
                finish()
            }
        }
    }

    internal fun fail(error: DomError, reason: String?) {
        val result = Intent()
        when (asked) {
            is Asked.Create, is Asked.CreatePassword -> PendingIntentHandler.setCreateCredentialException(result, CreatePublicKeyCredentialDomException(error, reason))
            else -> PendingIntentHandler.setGetCredentialException(result, GetPublicKeyCredentialDomException(error, reason))
        }
        setResult(RESULT_OK, result)
        finish()
    }

    /** The owner said no: the app is told the request was cancelled. */
    internal fun cancel() {
        val result = Intent()
        when (asked) {
            is Asked.Create, is Asked.CreatePassword -> PendingIntentHandler.setCreateCredentialException(result, CreateCredentialCancellationException())
            is Asked.Get, is Asked.GetPassword -> PendingIntentHandler.setGetCredentialException(result, GetCredentialCancellationException())
            is Asked.Unlock -> return finish()
        }
        setResult(RESULT_OK, result)
        finish()
    }

    companion object {
        const val CREATE = "org.opensecretmanager.app.passkey.CREATE"
        const val CREATE_PASSWORD = "org.opensecretmanager.app.passkey.CREATE_PASSWORD"
        const val GET = "org.opensecretmanager.app.passkey.GET"
        const val GET_PASSWORD = "org.opensecretmanager.app.passkey.GET_PASSWORD"
        const val UNLOCK = "org.opensecretmanager.app.passkey.UNLOCK"
        /** For [GET]: the login and the passkey the owner chose. */
        const val ITEM = "item"
        const val CREDENTIAL = "credential"
        const val SLOT_ID = "slot_id"
        /** Maximum age of an in-activity unlock counted as fresh user verification. */
        private const val UNLOCK_VERIFICATION_TTL_MS = 60_000L
    }
}

internal data class VerifyPasswordRequest(
    val title: String,
    val done: (Boolean) -> Unit,
    val submitting: Boolean = false,
)

/** What the system asked for. */
internal sealed interface Asked {
    val asker: PasskeyAsker?

    /** A new passkey, from a site's `PublicKeyCredentialCreationOptionsJSON`. */
    data class Create(val options: String, override val asker: PasskeyAsker, val conditional: Boolean) : Asked

    /** A password login saved through Android's Credential Manager. */
    data class CreatePassword(val username: String, val password: String, override val asker: PasskeyAsker) : Asked

    /** A sign-in with the passkey the owner chose, from `PublicKeyCredentialRequestOptionsJSON`. */
    data class Get(
        val options: String,
        override val asker: PasskeyAsker,
        val item: String,
        val credential: String,
        val slotId: String? = null,
    ) : Asked

    /** A sign-in with a password login chosen in Android's Credential Manager. */
    data class GetPassword(
        override val asker: PasskeyAsker,
        val item: String,
        val slotId: String? = null,
    ) : Asked

    /** The vault unlocked, for the system's list to name passkeys and passwords. */
    data class Unlock(val request: BeginGetCredentialRequest) : Asked {
        override val asker: PasskeyAsker? get() = null
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalComposeUiApi::class)
@Composable
private fun PasskeyScreen(
    asked: Asked,
    session: VaultSession,
    prompts: FingerprintPrompts,
    activity: PasskeyActivity,
) {
    val state by session.screenState()
    val context = LocalContext.current
    val biometric = remember(state.activeSlotId) { BiometricUnlock(context, state.activeSlotId) }
    val multiVault = state.slots.size > 1
    val passwordPrompt = activity.verifyPasswordPrompt
    Scaffold(
        modifier = Modifier.semantics { testTagsAsResourceId = true },
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        when (asked) {
                            is Asked.Create -> tr("Save a passkey")
                            is Asked.CreatePassword -> tr("Save a password")
                            is Asked.Get -> tr("Sign in with a passkey")
                            is Asked.GetPassword -> tr("Sign in with a password")
                            is Asked.Unlock -> tr("Unlock Open Secret Manager")
                        },
                    )
                },
                actions = { TextButton(onClick = activity::cancel, modifier = Modifier.testTag("cancel")) { Text(tr("Cancel")) } },
            )
        },
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxSize()) {
            when {
                passwordPrompt != null -> VerifyPasswordScreen(passwordPrompt, asked.asker?.requester, state, activity)
                state.screen == Screen.OPENING -> Message(tr("Opening…"))
                state.screen == Screen.LOCKED -> Column {
                    asked.asker?.let { Asker(it.requester) }
                    if (multiVault) AutofillSlotStrip(state.slots) { session.selectSlot(it) }
                    Unlock(state, session, biometric, prompts::unlock, prompts::keep, activity::markUnlockedHere)
                }
                state.screen == Screen.UNLOCKED -> Unlocked(asked, state, session, activity)
                state.screen == Screen.REMOVED -> Message(tr("This phone was removed from the vault"))
                state.screen == Screen.UNREADABLE -> Message(tr("The vault on this phone cannot be opened"), state.unreadable)
                else -> Message(tr("This phone has no vault yet"), tr("Join your vault in Open Secret Manager first."))
            }
            state.busy?.let { Busy(it) }
        }
    }
}

@Composable
private fun VerifyPasswordScreen(
    request: VerifyPasswordRequest,
    requester: Requester?,
    state: UiState,
    activity: PasskeyActivity,
) {
    var password by remember { mutableStateOf("") }
    Column(Modifier.verticalScroll(rememberScrollState())) {
        requester?.let { Asker(it) }
        Column(
            Modifier.padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(request.title, style = MaterialTheme.typography.titleMedium)
            Text(
                tr("Enter this phone's vault password to verify it is you."),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text(tr("Vault password")) },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                modifier = Modifier.fillMaxWidth().testTag("verify-password"),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Button(
                    onClick = {
                        val typed = password
                        password = ""
                        activity.finishPasswordVerification(typed)
                    },
                    enabled = password.isNotEmpty() && !request.submitting && state.busy == null,
                    modifier = Modifier.testTag("verify-password-confirm"),
                ) {
                    Text(tr("Verify"))
                }
                TextButton(onClick = activity::cancel) {
                    Text(tr("Cancel"))
                }
            }
        }
    }
}

/** Once the vault is open: what the request needs of the owner. */
@Composable
private fun Unlocked(asked: Asked, state: UiState, session: VaultSession, activity: PasskeyActivity) {
    when (asked) {
        is Asked.Unlock -> {
            LaunchedEffect(Unit) { activity.unlocked(asked) }
            Busy(tr("Opening…"))
        }
        is Asked.GetPassword -> {
            LaunchedEffect(Unit) { activity.fillPassword(asked) }
            Busy(tr("Opening…"))
        }
        is Asked.CreatePassword -> {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Asker(asked.asker.requester)
                Column(
                    Modifier.fillMaxWidth().padding(24.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Column {
                        Text(tr("Username"), style = MaterialTheme.typography.labelMedium)
                        Text(asked.username.ifEmpty { tr("None") }, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.testTag("save-username"))
                        Text(tr("The password is not shown."), style = MaterialTheme.typography.bodySmall)
                    }
                    SaveChoices(asked.username, asked.password, asked.asker.requester, session, state.busy == null, made = false) {
                        activity.passwordCreated()
                    }
                }
            }
        }
        is Asked.Get -> {
            var signIn by remember { mutableStateOf<PasskeySignIn?>(null) }
            LaunchedEffect(Unit) {
                session.forPasskeyInSlot(asked.slotId, { it.passkeySignIn(asked.options, asked.asker.caller) }) { read ->
                    read.onSuccess { found ->
                        if (activity.passkeyAllowed(asked.asker, found.rpId)) activity.signIn(asked) else signIn = found
                    }.onFailure(activity::fail)
                }
            }
            val found = signIn ?: return Busy(tr("Opening…"))
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Asker(asked.asker.requester)
                AppWarning(asked.asker, found.rpId, tr("to sign in to {rpId} with a passkey", "rpId" to found.rpId))
                Row(Modifier.padding(24.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Button(onClick = { activity.signIn(asked, allowOnSuccess = true) }, modifier = Modifier.testTag("allow-passkey")) {
                        Text(tr("Sign in"))
                    }
                }
            }
        }
        is Asked.Create -> {
            val unlockedSlots = remember(state.slots) { state.slots.filter { it.screen == Screen.UNLOCKED } }
            var targetSlotId by remember(state.activeSlotId, unlockedSlots) {
                mutableStateOf(
                    unlockedSlots.firstOrNull { it.slotId == state.activeSlotId }?.slotId
                        ?: unlockedSlots.firstOrNull()?.slotId
                        ?: state.activeSlotId,
                )
            }
            var creation by remember(targetSlotId) { mutableStateOf<PasskeyCreation?>(null) }
            LaunchedEffect(targetSlotId) {
                if (asked.conditional) return@LaunchedEffect activity.fail(NotAllowedError(), "A passkey is made here only when you choose to")
                session.forPasskeyInSlot(targetSlotId, { it.passkeyCreation(asked.options, asked.asker.caller) }) { read ->
                    read.onSuccess { creation = it }.onFailure(activity::fail)
                }
            }
            val shown = creation ?: return Busy(tr("Opening…"))
            SaveChoice(
                create = asked,
                creation = shown,
                unlockedSlots = unlockedSlots,
                targetSlotId = targetSlotId,
                onSelectTargetSlot = { targetSlotId = it },
                activity = activity,
            )
        }
    }
}

/** For an app that is not a browser, the first time it asks for a site's passkeys: what that means. */
@Composable
private fun AppWarning(asker: PasskeyAsker, rpId: String, asks: String) {
    val app = asker.requester as? Requester.App ?: return
    Column(Modifier.padding(horizontal = 24.dp, vertical = 12.dp).testTag("app-warning")) {
        Text(
            tr("{app} is an app, not a browser, and asks {asks}. Go on only if it is that site's own app.", "app" to app.label, "asks" to asks),
            style = MaterialTheme.typography.bodyMedium,
        )
        Text(
            if (asker.linkedTo(rpId)) {
                tr("Android verified that {rpId} names this app as its own.", "rpId" to rpId)
            } else {
                tr("Android has not verified that {rpId} names this app as its own.", "rpId" to rpId)
            },
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(top = 8.dp).testTag("linked"),
        )
    }
    HorizontalDivider()
}

/** Where a new passkey goes: a new login for the site, or one of its logins, in the selected vault. */
@Composable
private fun SaveChoice(
    create: Asked.Create,
    creation: PasskeyCreation,
    unlockedSlots: List<org.opensecretmanager.app.VaultSlotUi>,
    targetSlotId: String,
    onSelectTargetSlot: (String) -> Unit,
    activity: PasskeyActivity,
) {
    var into by remember(targetSlotId) { mutableStateOf<String?>(null) }
    Column(Modifier.verticalScroll(rememberScrollState())) {
        Asker(create.asker.requester)
        if (!activity.passkeyAllowed(create.asker, creation.rpId)) AppWarning(create.asker, creation.rpId, tr("to save a passkey for {rpId}", "rpId" to creation.rpId))
        Column(Modifier.padding(horizontal = 24.dp, vertical = 12.dp)) {
            Text(tr("For {rpId}", "rpId" to creation.rpId), style = MaterialTheme.typography.titleMedium, modifier = Modifier.testTag("passkey-site"))
            Text(
                listOf(creation.userName, creation.userDisplayName).filter { it.isNotEmpty() }.distinct().joinToString(" · ").ifEmpty { tr("No account name") },
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.testTag("passkey-account"),
            )
            if (unlockedSlots.size > 1) {
                Text(
                    tr("Save to vault"),
                    style = MaterialTheme.typography.labelMedium,
                    modifier = Modifier.padding(top = 12.dp, bottom = 4.dp),
                )
                Row(
                    Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    unlockedSlots.forEach { slot ->
                        FilterChip(
                            selected = targetSlotId == slot.slotId,
                            onClick = { onSelectTargetSlot(slot.slotId) },
                            leadingIcon = { VaultDot(slot.badgeColor, size = 8.dp) },
                            label = { Text(slot.name) },
                            modifier = Modifier.testTag("passkey-vault:${slot.slotId}"),
                        )
                    }
                }
            }
        }
        HorizontalDivider()
        Choice(tr("A new login for {rpId}", "rpId" to creation.rpId), null, into == null, "save-new") { into = null }
        creation.logins.forEach { login ->
            Choice(tr("Add to {title}", "title" to login.title), login.username, into == login.id, "save-into:${login.title}") { into = login.id }
        }
        Row(Modifier.padding(24.dp), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(onClick = { activity.create(create, creation, into, targetSlotId) }, modifier = Modifier.testTag("save-passkey")) { Text(tr("Save")) }
        }
    }
}

@Composable
private fun Choice(title: String, below: String?, chosen: Boolean, tag: String, onChoose: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clickable(onClick = onChoose).padding(horizontal = 12.dp, vertical = 4.dp).testTag(tag),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = chosen, onClick = onChoose)
        Column {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            below?.takeIf { it.isNotEmpty() }?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
        }
    }
}
