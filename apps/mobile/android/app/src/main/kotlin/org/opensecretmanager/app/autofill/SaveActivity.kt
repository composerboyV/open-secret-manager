// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app.autofill

import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import org.opensecretmanager.app.OsmTheme
import androidx.activity.compose.setContent
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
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
import androidx.compose.ui.unit.dp
import org.opensecretmanager.app.AttributedSaveCandidate
import org.opensecretmanager.app.BiometricUnlock
import org.opensecretmanager.app.Busy
import org.opensecretmanager.app.FingerprintPrompts
import org.opensecretmanager.app.Message
import org.opensecretmanager.app.ProtectedActivity
import org.opensecretmanager.app.Screen
import org.opensecretmanager.app.Unlock
import org.opensecretmanager.app.tr
import org.opensecretmanager.app.trText
import org.opensecretmanager.app.VaultApp
import org.opensecretmanager.app.VaultBadge
import org.opensecretmanager.app.VaultDot
import org.opensecretmanager.app.VaultSession
import org.opensecretmanager.app.screenState
import org.opensecretmanager.vault.SaveCandidate

/**
 * Where the owner saves what another app's login form or a page submitted,
 * after choosing to save it in the system's offer: unlock, see who sent it,
 * and either update the password of a login that form could be filled with,
 * or save a new login. A new login for a trusted browser's page is saved for
 * its origin; one for an app, for that app. Once this screen goes, the vault
 * locks as when the app is left.
 */
class SaveActivity : ProtectedActivity() {
    private var id = 0

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        id = intent.getIntExtra(SAVE, 0)
        val save = PendingSave.open(id)
        // Android can start this screen late, once the form's app is opened
        // again, for a save the owner already handled from the app's screen.
        if (save == null && PendingSave.settled(id)) {
            Toast.makeText(applicationContext, "That login was already saved or discarded", Toast.LENGTH_SHORT).show()
            finish()
            return
        }
        val session = (application as VaultApp).session
        if (savedInstanceState == null) session.askAtOnceNext()
        val requester = save?.let { Requester.of(this, it.form) }
        val prompts = FingerprintPrompts(this, { session.biometricForActive() }, session, requester?.said)
        setContent {
            OsmTheme {
                SaveScreen(
                    save = save,
                    requester = requester,
                    session = session,
                    prompts = prompts,
                    onSaved = ::saved,
                    onCancel = ::finish,
                )
            }
        }
    }

    private fun saved(what: String?) {
        what?.let { Toast.makeText(applicationContext, it, Toast.LENGTH_SHORT).show() }
        finish()
    }

    override fun onDestroy() {
        if (isFinishing) PendingSave.forget(id)
        super.onDestroy()
    }

    companion object {
        /** The extra naming the save in [PendingSave]. */
        const val SAVE = "save"
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalComposeUiApi::class)
@Composable
private fun SaveScreen(
    save: PendingSave.Save?,
    requester: Requester?,
    session: VaultSession,
    prompts: FingerprintPrompts,
    onSaved: (String?) -> Unit,
    onCancel: () -> Unit,
) {
    val state by session.screenState()
    val context = LocalContext.current
    val biometric = remember(state.activeSlotId) { BiometricUnlock(context, state.activeSlotId) }
    val multiVault = state.slots.size > 1
    val snackbar = remember { SnackbarHostState() }
    LaunchedEffect(state.notice) {
        state.notice?.let {
            snackbar.showSnackbar(it)
            session.dismissNotice()
        }
    }
    Scaffold(
        modifier = Modifier.semantics { testTagsAsResourceId = true },
        topBar = {
            TopAppBar(
                title = { Text(tr("Save a login")) },
                actions = { TextButton(onClick = onCancel, modifier = Modifier.testTag("cancel")) { Text(tr("Cancel")) } },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxSize()) {
            when {
                save == null -> Message(tr("Nothing to save"), tr("Submit the form again to save its login."))
                requester == null -> Message(
                    tr("Nothing to save"),
                    tr("Open Secret Manager cannot tell which app sent this login, so it saves nothing."),
                )
                state.screen == Screen.OPENING -> Message(tr("Opening…"))
                state.unlockedSlotCount > 0 && state.screen == Screen.UNLOCKED -> Column {
                    Asker(requester)
                    if (multiVault) AutofillSlotStrip(state.slots) { session.selectSlot(it) }
                    Column(
                        Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(24.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Column {
                            Text(tr("Username"), style = MaterialTheme.typography.labelMedium)
                            Text(save.username.ifEmpty { tr("None") }, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.testTag("save-username"))
                            Text(tr("The password the form sent is not shown."), style = MaterialTheme.typography.bodySmall)
                        }
                        SaveChoices(save.username, save.password, requester, session, state.busy == null, made = false, onSaved)
                    }
                }
                state.screen == Screen.LOCKED -> Column {
                    Asker(requester)
                    if (multiVault) AutofillSlotStrip(state.slots) { session.selectSlot(it) }
                    Unlock(state, session, biometric, prompts::unlock, prompts::keep)
                }
                state.screen == Screen.REMOVED -> Message(tr("This phone was removed from the vault"))
                state.screen == Screen.UNREADABLE -> Message(tr("The vault on this phone cannot be opened"), state.unreadable)
                else -> Message(tr("This phone has no vault yet"), tr("Join your vault in Open Secret Manager first."))
            }
            state.busy?.let { Busy(it) }
        }
    }
}

@Composable
internal fun SaveChoices(
    username: String,
    password: String,
    requester: Requester,
    session: VaultSession,
    idle: Boolean,
    made: Boolean,
    onSaved: (String?) -> Unit,
) {
    val state by session.screenState()
    val unlockedSlots = remember(state.slots) { state.slots.filter { it.screen == Screen.UNLOCKED } }
    val multiVault = state.slots.size > 1
    var targetSlotId by remember(state.activeSlotId, unlockedSlots) {
        mutableStateOf(
            unlockedSlots.firstOrNull { it.slotId == state.activeSlotId }?.slotId
                ?: unlockedSlots.firstOrNull()?.slotId
                ?: state.activeSlotId,
        )
    }
    var candidates by remember { mutableStateOf<List<AttributedSaveCandidate>?>(null) }
    var reads by remember { mutableIntStateOf(0) }
    LaunchedEffect(reads, username, state.unlockedSlotCount) {
        session.saveCandidatesAll(requester.asked(), username, password) { candidates = it }
    }
    val shown = candidates ?: return
    var title by remember { mutableStateOf(requester.title) }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        val already = shown.firstOrNull { it.candidate.hasThisPassword }
        if (already != null) {
            Text(
                tr("Already saved, in {title}", "title" to already.candidate.title),
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.testTag("already-saved"),
            )
            if (multiVault) VaultBadge(already.vaultName, already.badgeColor)
            Button(onClick = { onSaved(null) }, modifier = Modifier.testTag("done")) { Text(tr("Done")) }
            return@Column
        }
        if (shown.isNotEmpty()) {
            HorizontalDivider()
            Text(if (made) tr("A new password for a login") else tr("Update a login"), style = MaterialTheme.typography.titleMedium)
            shown.forEach { entry ->
                val candidate = entry.candidate
                OutlinedButton(
                    onClick = {
                        session.updateSavedInSlot(entry.slotId, requester.asked(), candidate, username, password) { saved ->
                            if (saved) onSaved(trText("Password updated in {title}", "title" to candidate.title)) else reads++
                        }
                    },
                    enabled = idle,
                    modifier = Modifier.fillMaxWidth().testTag("update:${candidate.title}"),
                ) {
                    val label = if (candidate.username.isNotBlank()) {
                        tr("Update the password of {title} ({username})", "title" to candidate.title, "username" to candidate.username)
                    } else {
                        tr("Update the password of {title}", "title" to candidate.title)
                    }
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(label, modifier = Modifier.weight(1f, fill = false))
                        if (multiVault) VaultBadge(entry.vaultName, entry.badgeColor)
                    }
                }
            }
        }
        HorizontalDivider()
        Text(if (shown.isEmpty()) tr("Save a new login") else tr("Or save a new login"), style = MaterialTheme.typography.titleMedium)
        if (unlockedSlots.size > 1) {
            Text(tr("Save to vault"), style = MaterialTheme.typography.labelMedium)
            Row(
                Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                unlockedSlots.forEach { slot ->
                    FilterChip(
                        selected = targetSlotId == slot.slotId,
                        onClick = { targetSlotId = slot.slotId },
                        leadingIcon = { VaultDot(slot.badgeColor, size = 8.dp) },
                        label = { Text(slot.name) },
                        modifier = Modifier.testTag("save-vault:${slot.slotId}"),
                    )
                }
            }
        }
        OutlinedTextField(
            value = title,
            onValueChange = { title = it },
            label = { Text(tr("Title")) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth().testTag("save-title"),
        )
        Text(
            when (requester) {
                is Requester.Web -> tr("It is offered on {origin} only.", "origin" to requester.origin.removePrefix("https://"))
                is Requester.App -> tr("It is offered to {app} again, and to no other app.", "app" to requester.label)
            },
            style = MaterialTheme.typography.bodySmall,
        )
        Button(
            onClick = {
                session.saveNewInSlot(targetSlotId, requester.asked(), title, username, password) {
                    onSaved(
                        if (made) "Saved as $title · if the sign-up does not go through, delete it in Open Secret Manager"
                        else "Saved in Open Secret Manager",
                    )
                }
            },
            enabled = title.isNotBlank() && idle,
            modifier = Modifier.testTag("save-new"),
        ) { Text(if (made) "Save as a new login and fill" else "Save as a new login") }
    }
}
