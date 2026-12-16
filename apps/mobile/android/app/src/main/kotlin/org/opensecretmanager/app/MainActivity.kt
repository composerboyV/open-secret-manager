// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import android.text.format.DateUtils
import android.view.WindowManager
import android.view.autofill.AutofillManager
import androidx.activity.compose.BackHandler
import androidx.activity.enableEdgeToEdge
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.compose.setContent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.graphics.Color
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Surface
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import kotlinx.coroutines.launch
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTag as semanticsTestTag
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.semantics.text
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.LifecycleResumeEffect
import kotlinx.coroutines.delay
import org.opensecretmanager.app.autofill.OtherFieldService
import org.opensecretmanager.app.autofill.PendingSave
import org.opensecretmanager.app.autofill.SaveActivity
import org.opensecretmanager.vault.AttachmentSummary
import org.opensecretmanager.vault.CardDraft
import org.opensecretmanager.vault.CustomFieldDraft
import org.opensecretmanager.vault.CxfExportSummary
import org.opensecretmanager.vault.CxfImportSummary
import org.opensecretmanager.vault.DeletedEntry
import org.opensecretmanager.vault.HistoryEntry
import org.opensecretmanager.vault.IdentityDraft
import org.opensecretmanager.vault.ItemDetail
import org.opensecretmanager.vault.OneTimeCode
import org.opensecretmanager.vault.PasskeyDetail
import org.opensecretmanager.vault.ItemDraft
import org.opensecretmanager.vault.ItemKind
import org.opensecretmanager.vault.ItemSummary
import org.opensecretmanager.vault.PairedBrowserInfo
import org.opensecretmanager.vault.RemoteBrowserKind
import org.opensecretmanager.vault.RemoteBrowserRequest
import org.opensecretmanager.vault.SyncState
import org.opensecretmanager.vault.SyncStatus
import org.opensecretmanager.vault.checkCardNumber

class MainActivity : ProtectedActivity() {
    private lateinit var biometric: BiometricUnlock

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Status and navigation bars drawn to suit the theme, light or dark.
        enableEdgeToEdge()
        val session = (application as VaultApp).session
        biometric = BiometricUnlock(this)
        val prompts = FingerprintPrompts(this, { session.biometricForActive() }, session)
        setContent {
            OsmTheme {
                VaultScreen(
                    session = session,
                    biometric = biometric,
                    onUnlockWithBiometric = prompts::unlock,
                    onRememberWithBiometric = prompts::keep,
                )
            }
        }
    }

}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultScreen(
    session: VaultSession,
    biometric: BiometricUnlock,
    onUnlockWithBiometric: () -> Unit,
    onRememberWithBiometric: (ByteArray) -> Unit,
) {
    val state by session.screenState()
    val snackbar = remember { SnackbarHostState() }
    // Kept while an item or another screen of the vault is open, and let go
    // of when it locks.
    val place = remember(state.screen == Screen.UNLOCKED, state.locks) { ListPlace() }
    LaunchedEffect(state.notice) {
        state.notice?.let {
            snackbar.showSnackbar(it)
            session.dismissNotice()
        }
    }
    val fields = state.editor?.takeIf { state.screen == Screen.UNLOCKED }?.let { editor ->
        remember(editor) { EditorFields(editor.detail, editor.draft, editor.generated) }
    }
    val atItems = fields == null && state.screen == Screen.UNLOCKED && state.detail == null && state.history == null &&
        state.deleted == null && !state.passwordChange && !state.cxfImport && !state.cxfExport && !state.backupScreen && !state.remoteBrowsers
    val inSettings = atItems && place.settings
    val inGenerator = atItems && !place.settings && place.generator
    // An item shown on its own, as after restoring one, is closed to the list, not to the settings it came from.
    LaunchedEffect(state.detail != null) {
        if (state.detail != null) {
            place.settings = false
            place.generator = false
        }
    }
    val context = LocalContext.current
    val activeBiometric = remember(state.activeSlotId, biometric) {
        if (state.activeSlotId == biometric.slotId) biometric else BiometricUnlock(context, state.activeSlotId)
    }
    var addVaultOpen by remember { mutableStateOf(false) }
    var manageSlot by remember { mutableStateOf<VaultSlotUi?>(null) }
    var periodicUpdate by remember { mutableStateOf<AndroidUpdateResult?>(null) }
    LaunchedEffect(state.screen) {
        if (state.screen == Screen.UNLOCKED && UpdateChecker.shouldRunPeriodicCheck(context)) {
            UpdateChecker.markChecked(context)
            runCatching { UpdateChecker.checkForUpdates(BuildConfig.VERSION_NAME) }
                .getOrNull()
                ?.takeIf { it.available }
                ?.let { periodicUpdate = it }
        }
    }
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
                title = {
                    val heading = when {
                        fields == null && state.history != null -> tr("History")
                        fields == null && state.deleted != null -> tr("Recently deleted")
                        fields == null && state.passwordChange -> tr("Change password")
                        fields == null && state.cxfImport -> tr("Import FIDO CXF")
                        fields == null && state.cxfExport -> tr("Export as FIDO CXF")
                        fields == null && state.backupScreen -> tr("Back up & verify")
                        fields == null && state.remoteBrowsers -> tr("Remote browsers")
                        inSettings -> tr("Settings")
                        inGenerator -> tr("Password generator")
                        fields == null -> null
                        state.editor?.detail == null -> tr("New item")
                        else -> tr("Edit item")
                    }
                    if (heading != null) {
                        Text(heading, style = MaterialTheme.typography.titleLarge, modifier = Modifier.semantics { heading() })
                    } else if (state.screen == Screen.UNLOCKED) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            BrandMark(26.dp)
                            Text("Open Secret Manager", style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                },
                actions = {
                    if (fields != null) {
                        // Up here, where no notice covers them.
                        TextButton(onClick = session::closeEditor, modifier = Modifier.testTag("cancel-edit")) { Text(tr("Cancel")) }
                        Button(
                            onClick = { session.save(fields.draft(), fields.removedAttachmentIds.toList()) },
                            enabled = fields.title.isNotBlank() && state.busy == null,
                            modifier = Modifier.testTag("save"),
                        ) { Text(tr("Save")) }
                        Spacer(Modifier.width(8.dp))
                    } else if (state.screen == Screen.UNLOCKED) {
                        if (atItems && !inSettings) {
                            TextButton(
                                onClick = {
                                    place.generator = false
                                    place.settings = true
                                },
                                modifier = Modifier.testTag("settings"),
                            ) { Text(tr("Settings")) }
                        }
                        TextButton(onClick = session::lock, modifier = Modifier.testTag("lock")) {
                            Text(if (state.unlockedSlotCount > 1) tr("Lock all") else tr("Lock"))
                        }
                    }
                },
            )
        },
        floatingActionButton = {
            if (atItems && !inSettings && !inGenerator && state.busy == null) {
                ExtendedFloatingActionButton(
                    onClick = session::startNew,
                    containerColor = MaterialTheme.colorScheme.primary,
                    contentColor = MaterialTheme.colorScheme.onPrimary,
                    modifier = Modifier.testTag("new-item"),
                ) { Text(tr("+  New item"), fontWeight = FontWeight.Bold) }
            }
        },
    ) { padding ->
        // The keyboard's own room: edge to edge, the window no longer shrinks for it.
        Column(Modifier.padding(padding).consumeWindowInsets(padding).imePadding().fillMaxSize()) {
            val showSwitcher = state.slots.size > 1 && fields == null && !inSettings && !inGenerator &&
                state.detail == null && state.history == null && state.deleted == null &&
                !state.passwordChange && !state.cxfImport && !state.cxfExport && !state.backupScreen && !state.remoteBrowsers
            if (showSwitcher) {
                VaultSwitcherStrip(
                    slots = state.slots,
                    onSelect = { session.selectSlot(it.slotId) },
                    onManage = { manageSlot = it },
                    onAdd = { addVaultOpen = true },
                )
            }
            if (fields == null && state.screen == Screen.UNLOCKED) WaitingSave()
            if (fields == null && state.screen == Screen.UNLOCKED && !place.settings) {
                periodicUpdate?.let { found ->
                    Surface(
                        shape = MaterialTheme.shapes.medium,
                        color = MaterialTheme.colorScheme.secondaryContainer,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp).testTag("update-available-banner"),
                    ) {
                        Row(
                            Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                tr("Android {latest} is available", "latest" to found.latest),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSecondaryContainer,
                                modifier = Modifier.weight(1f),
                            )
                            TextButton(onClick = { place.settings = true }) {
                                Text(tr("Review"))
                            }
                        }
                    }
                }
            }
            if (state.screen == Screen.LOCKED) {
                state.remoteRequest?.let { pending ->
                    Surface(
                        shape = MaterialTheme.shapes.medium,
                        color = MaterialTheme.colorScheme.tertiaryContainer,
                        border = BorderStroke(1.dp, MaterialTheme.osm.warnBorder),
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp).testTag("remote-request-locked"),
                    ) {
                        Text(
                            tr(
                                "Remote request from {browser} for {origin} · unlock to decide",
                                "browser" to pending.browserLabel.ifBlank { pending.browser },
                                "origin" to pending.origin,
                            ),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onTertiaryContainer,
                            modifier = Modifier.padding(14.dp),
                        )
                    }
                }
            }
            Box(Modifier.weight(1f).fillMaxWidth()) {
                when (state.screen) {
                    Screen.OPENING -> Message(tr("Opening…"))
                    Screen.NO_VAULT -> JoinStart(state, session)
                    Screen.JOINING -> JoinConfirm(state, session)
                    Screen.LOCKED -> Unlock(state, session, activeBiometric, onUnlockWithBiometric, onRememberWithBiometric)
                    Screen.UNLOCKED -> fields?.let { ItemEditor(it, state.editor?.detail, state.editor?.changedElsewhere.orEmpty(), state.pendingEditorAttachments, session) }
                        ?: state.history?.let { HistoryList(it, session) }
                        ?: state.deleted?.let { DeletedList(it, session) }
                        ?: state.passwordChange.takeIf { it }?.let { PasswordChange(state, session) }
                        ?: state.cxfImport.takeIf { it }?.let { CxfImportScreen(state, session) }
                        ?: state.cxfExport.takeIf { it }?.let { CxfExportScreen(state, session) }
                        ?: state.backupScreen.takeIf { it }?.let { BackupScreen(state, session) }
                        ?: state.remoteBrowsers.takeIf { it }?.let { RemoteBrowsersScreen(state, session) }
                        ?: state.detail?.let { Detail(it, state.attention[it.id].orEmpty(), state.slots, state.activeSlotId, session) }
                        ?: if (place.settings) {
                            SettingsScreen(
                                state = state,
                                session = session,
                                place = place,
                                onAddVault = { addVaultOpen = true },
                                onManageVault = { manageSlot = it },
                            )
                        } else if (place.generator) {
                            GeneratorScreen(session, place)
                        } else {
                            Items(state, session, place)
                        }
                    Screen.REMOVED -> Message(
                        tr("This phone was removed from the vault"),
                        tr("Your other devices moved to a new key that this phone never received. What it already held stays readable here."),
                    )
                    Screen.UNREADABLE -> Message(tr("The vault on this phone cannot be opened"), state.unreadable ?: "")
                }
                state.busy?.let { Busy(it) }
            }
            // A row of its own under the screen, inside the keyboard's room: over the screen it would cover
            // a button and swallow its taps, and in the Scaffold's own place the keyboard can be over it.
            SnackbarHost(snackbar)
        }
        if (state.screen == Screen.UNLOCKED) {
            state.remoteRequest?.takeIf { !it.locked }?.let { request ->
                RemoteBrowserRequestDialog(
                    request = request,
                    vaultName = state.remoteRequestVaultName.takeIf { state.slots.size > 1 },
                    vaultColor = state.remoteRequestBadgeColor,
                    session = session,
                )
            }
        }
        if (addVaultOpen) {
            AddVaultDialog(
                existingCount = state.slots.size,
                onDismiss = { addVaultOpen = false },
                onCreate = { name, color ->
                    addVaultOpen = false
                    place.settings = false
                    session.createSlot(name, color)
                },
            )
        }
        manageSlot?.let { target ->
            val current = state.slots.firstOrNull { it.slotId == target.slotId } ?: target
            ManageVaultDialog(
                slot = current,
                canRemove = state.slots.size > 1,
                onDismiss = { manageSlot = null },
                onSave = { name, color ->
                    manageSlot = null
                    session.renameSlot(current.slotId, name, color)
                },
                onLock = {
                    manageSlot = null
                    session.lockSlot(current.slotId)
                },
                onRemove = {
                    manageSlot = null
                    place.settings = false
                    session.removeSlot(current.slotId)
                },
            )
        }
    }
}

/**
 * A login the owner chose to save in the system's offer, whose save screen
 * Android did not open: Android 15 and later open it only while the form's
 * app is on the screen or has just left it. Offered here until it is saved
 * or discarded, or its time is up ([PendingSave.KEPT_MILLIS]).
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
private fun WaitingSave() {
    val context = LocalContext.current
    var waiting by remember { mutableStateOf(PendingSave.waiting()) }
    LifecycleResumeEffect(Unit) {
        waiting = PendingSave.waiting()
        onPauseOrDispose { }
    }
    val shown = waiting ?: return
    // Tags as resource ids: the autofill tests find this from outside.
    Column(Modifier.fillMaxWidth().padding(16.dp).semantics { testTagsAsResourceId = true }.testTag("waiting-save")) {
        Text(tr("A login from {from} is waiting to be saved", "from" to shown.from), style = MaterialTheme.typography.titleMedium)
        Text(
            tr(
                "You chose Save, but Android did not open the save screen. The login is kept in this app's memory for up to {minutes} minutes, and nowhere else.",
                "minutes" to (PendingSave.KEPT_MILLIS / 60_000),
            ),
            style = MaterialTheme.typography.bodySmall,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = { context.startActivity(Intent(context, SaveActivity::class.java).putExtra(SaveActivity.SAVE, shown.id)) },
                modifier = Modifier.testTag("waiting-save-open"),
            ) { Text(tr("Save it")) }
            TextButton(
                onClick = {
                    PendingSave.forget(shown.id)
                    waiting = null
                },
                modifier = Modifier.testTag("waiting-save-discard"),
            ) { Text(tr("Discard")) }
        }
        HorizontalDivider()
    }
}

@Composable
internal fun Message(title: String, detail: String? = null) {
    Column(Modifier.fillMaxSize().padding(24.dp), verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally) {
        BrandMark(56.dp)
        Spacer(Modifier.height(16.dp))
        Text(title, style = MaterialTheme.typography.titleLarge, modifier = Modifier.semantics { heading() }.testTag("message"))
        detail?.let {
            Spacer(Modifier.height(8.dp))
            Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
internal fun Busy(what: String) {
    Column(
        Modifier.fillMaxSize().padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        CircularProgressIndicator()
        Spacer(Modifier.height(12.dp))
        Text(what, modifier = Modifier.testTag("busy"))
    }
}

@Composable
private fun JoinStart(state: UiState, session: VaultSession) {
    val context = LocalContext.current
    var invitation by remember { mutableStateOf("") }
    var scanning by remember { mutableStateOf(false) }
    val hasCamera = remember { context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY) }
    // The camera is asked for only when the owner chooses to scan.
    val askCamera = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) scanning = true else session.tell(trText("Without the camera, paste the invitation instead"))
    }
    if (scanning) {
        ScanInvitation(
            onInvitation = {
                scanning = false
                session.joinStart(it)
            },
            onCancel = { scanning = false },
            onFailed = {
                scanning = false
                session.tell(trText("The camera could not be started · paste the invitation instead"))
            },
        )
        return
    }
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        BrandMark(44.dp)
        Text(tr("Join your vault"), style = MaterialTheme.typography.headlineMedium, modifier = Modifier.semantics { heading() })
        Text(
            if (hasCamera) {
                tr("On your computer, open Devices, choose Invite a device, and pick a phone. Scan the QR code it shows, or paste the invitation here.")
            } else {
                tr("On your computer, open Devices, choose Invite a device, and pick a phone. Paste the invitation here.")
            },
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (hasCamera) {
            Button(
                onClick = {
                    val allowed = ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
                    if (allowed) scanning = true else askCamera.launch(Manifest.permission.CAMERA)
                },
                enabled = state.busy == null,
                modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).testTag("join-scan"),
            ) { Text(tr("Scan the QR code")) }
        }
        OutlinedTextField(
            value = invitation,
            onValueChange = { invitation = it },
            label = { Text(tr("Invitation")) },
            modifier = Modifier.fillMaxWidth().testTag("invitation"),
            minLines = 3,
            shape = MaterialTheme.shapes.medium,
            textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = MaterialTheme.osm.mono),
        )
        Button(
            onClick = { session.joinStart(invitation) },
            enabled = invitation.isNotBlank() && state.busy == null,
            modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).testTag("join-continue"),
        ) { Text(tr("Continue")) }
    }
}

@Composable
private fun JoinConfirm(state: UiState, session: VaultSession) {
    var password by remember { mutableStateOf("") }
    var again by remember { mutableStateOf("") }
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Text(tr("Compare the codes"), style = MaterialTheme.typography.headlineMedium, modifier = Modifier.semantics { heading() })
        Text(
            tr("Your computer shows a code too. Continue only if they are identical."),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Card {
            Text(
                state.joinCode ?: "",
                fontFamily = MaterialTheme.osm.mono,
                fontWeight = FontWeight.Bold,
                fontSize = 34.sp,
                color = MaterialTheme.colorScheme.primary,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth().padding(vertical = 24.dp).testTag("join-code"),
            )
        }
        Text(
            tr("This phone's password: at least 12 characters. Your other devices keep their own."),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        SecretField(password, { password = it }, tr("New password for this phone"), "new-password")
        SecretField(again, { again = it }, tr("The same again"), "new-password-again")
        Button(
            onClick = { session.joinFinish(password) },
            enabled = password.length >= 12 && password == again && state.busy == null,
            modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).testTag("join-finish"),
        ) { Text(tr("Codes match · join")) }
        OutlinedButton(
            onClick = session::cancelJoin,
            enabled = state.busy == null,
            modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
        ) { Text(tr("They differ")) }
    }
}

@Composable
private fun SecretField(value: String, onChange: (String) -> Unit, label: String, tag: String) {
    var shown by remember { mutableStateOf(false) }
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = true,
        shape = MaterialTheme.shapes.medium,
        visualTransformation = if (shown) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
        trailingIcon = {
            TextButton(onClick = { shown = !shown }) {
                Text(if (shown) tr("Hide") else tr("Show"), style = MaterialTheme.typography.labelMedium)
            }
        },
        modifier = Modifier.fillMaxWidth().testTag(tag),
    )
}

/** This phone's password changed, given the current one. */
@Composable
private fun PasswordChange(state: UiState, session: VaultSession) {
    var current by remember { mutableStateOf("") }
    var new by remember { mutableStateOf("") }
    var again by remember { mutableStateOf("") }
    BackHandler(onBack = session::closePasswordChange)
    // In characters, as the shared code counts them.
    val long = new.codePointCount(0, new.length) >= 12
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        SecretField(current, { current = it }, tr("Current password"), "current-password")
        SecretField(new, { new = it }, tr("New password, at least 12 characters"), "new-password")
        SecretField(again, { again = it }, tr("New password again"), "new-password-again")
        when {
            new.isNotEmpty() && !long -> tr("Use at least 12 characters")
            again.isNotEmpty() && again != new -> tr("The two passwords differ")
            else -> null
        }?.let {
            Text(
                it,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }.testTag("password-problem"),
            )
        }
        Text(
            tr(
                "Only this phone's password changes: your other devices keep their own, and the recovery key opens the vault as before. " +
                    "Unlocking with a fingerprint is turned off, to be turned on again at the next unlock.",
            ),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Button(
            onClick = { session.changePassword(current, new) },
            enabled = current.isNotEmpty() && long && again == new && state.busy == null,
            modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).testTag("save-password"),
        ) { Text(tr("Change password")) }
        OutlinedButton(
            onClick = session::closePasswordChange,
            modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).testTag("cancel-password"),
        ) { Text(tr("Cancel")) }
    }
}

@OptIn(ExperimentalComposeUiApi::class)
@Composable
internal fun Unlock(
    state: UiState,
    session: VaultSession,
    biometric: BiometricUnlock,
    onUnlockWithBiometric: () -> Unit,
    onRememberWithBiometric: (ByteArray) -> Unit,
    onUnlocked: () -> Unit = {},
) {
    var password by remember(state.activeSlotId) { mutableStateOf("") }
    var keepForFingerprint by remember(state.activeSlotId) { mutableStateOf(false) }
    // A fingerprint is asked for at once, when the app comes back or a
    // request's screen opens (see VaultSession.takeAskAtOnce): once, so
    // "Use the password" and the owner's own Lock leave the screen as it is.
    LifecycleResumeEffect(Unit) {
        if (session.takeAskAtOnce() && biometric.available && biometric.enabled) onUnlockWithBiometric()
        onPauseOrDispose { }
    }
    Column(
        Modifier.fillMaxSize().semantics { testTagsAsResourceId = true }.verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp, Alignment.CenterVertically),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        BrandMark(68.dp)
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(tr("Vault locked"), style = MaterialTheme.typography.headlineSmall, modifier = Modifier.semantics { heading() }.testTag("locked"))
            Text(
                tr("Enter this phone's password to open your vault."),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
        }
        Card {
            Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                SecretField(password, { password = it }, tr("This phone's password"), "password")
                if (biometric.available && (!biometric.enabled || biometric.isLegacyFormat)) {
                    val rememberBiometricLabel = tr("Unlock with a fingerprint next time")
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(
                            checked = keepForFingerprint,
                            onCheckedChange = { keepForFingerprint = it },
                            modifier = Modifier.semantics { contentDescription = rememberBiometricLabel }.testTag("remember-biometric"),
                        )
                        Text(rememberBiometricLabel, style = MaterialTheme.typography.bodyMedium)
                    }
                }
                Button(
                    onClick = {
                        val typed = password
                        password = ""
                        if (keepForFingerprint) {
                            session.unlockForBiometric(typed) { wrappingKey ->
                                onUnlocked()
                                onRememberWithBiometric(wrappingKey)
                            }
                        } else {
                            session.unlock(typed) {
                                onUnlocked()
                            }
                        }
                    },
                    enabled = password.isNotEmpty() && state.busy == null,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).testTag("unlock"),
                ) { Text(tr("Unlock"), style = MaterialTheme.typography.labelLarge) }
                if (biometric.available && biometric.enabled) {
                    OutlinedButton(
                        onClick = onUnlockWithBiometric,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).testTag("unlock-biometric"),
                    ) { Text(tr("Use a fingerprint")) }
                }
            }
        }
        SyncLine(state.sync, session)
    }
}

/** Where the item list was: its search, and how far it was scrolled. */
private class ListPlace {
    var query by mutableStateOf("")
    val scroll = LazyListState()
    var settings by mutableStateOf(false)
    var generator by mutableStateOf(false)
    var filter by mutableStateOf(ItemFilter.ALL)
    var selectedTag by mutableStateOf<String?>(null)
}

private enum class ItemFilter(val label: String, val tag: String) {
    ALL("All", "filter-all"),
    FAVORITES("Favorites", "filter-favorites"),
    LOGINS("Logins", "filter-logins"),
    CARDS("Cards", "filter-cards"),
    NOTES("Notes", "filter-notes"),
    ATTENTION("Needs attention", "filter-attention"),
    IDENTITIES("Identities", "filter-identities"),
}

@Composable
private fun Items(state: UiState, session: VaultSession, place: ListPlace) {
    val query = place.query
    val filter = place.filter
    val searchItemsDesc = tr("Search items")
    val allTags = remember(state.items) {
        val seen = linkedMapOf<String, String>()
        for (item in state.items) {
            for (tag in item.tags) {
                val key = tag.lowercase()
                if (!seen.containsKey(key)) seen[key] = tag
            }
        }
        seen.values.sortedWith(String.CASE_INSENSITIVE_ORDER)
    }
    val selectedTag = place.selectedTag?.takeIf { sel -> allTags.any { it.equals(sel, ignoreCase = true) } }
    LaunchedEffect(allTags, place.selectedTag) {
        if (place.selectedTag != null && selectedTag == null) place.selectedTag = null
    }
    val shown = state.items.filter {
        (query.isBlank() || it.title.contains(query, ignoreCase = true) || it.username.contains(query, ignoreCase = true) ||
            it.url.contains(query, ignoreCase = true) || it.tags.any { tag -> tag.contains(query, ignoreCase = true) }) &&
            (selectedTag == null || it.tags.any { tag -> tag.equals(selectedTag, ignoreCase = true) }) &&
            when (filter) {
                ItemFilter.ALL -> true
                ItemFilter.FAVORITES -> it.favorite
                ItemFilter.LOGINS -> it.kind == ItemKind.LOGIN
                ItemFilter.CARDS -> it.kind == ItemKind.CARD
                ItemFilter.NOTES -> it.kind == ItemKind.SECURE_NOTE
                ItemFilter.ATTENTION -> state.attention.containsKey(it.id)
                ItemFilter.IDENTITIES -> it.kind == ItemKind.IDENTITY
            }
    }
    val clearSearchDesc = tr("Clear search")
    val generatorDesc = tr("Password generator")
    Column(Modifier.fillMaxSize()) {
        Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            if (state.rowsChanged) RowsChanged(session)
            Row(
                Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { place.query = it },
                    placeholder = { Text(tr("Search {count} items", "count" to state.items.size)) },
                    leadingIcon = { SearchGlyph() },
                    trailingIcon = if (query.isNotEmpty()) {
                        {
                            TextButton(
                                onClick = { place.query = "" },
                                modifier = Modifier.semantics { contentDescription = clearSearchDesc }.testTag("clear-search"),
                            ) { Text("✕") }
                        }
                    } else {
                        null
                    },
                    singleLine = true,
                    shape = CircleShape,
                    colors = OutlinedTextFieldDefaults.colors(
                        unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainer,
                        focusedContainerColor = MaterialTheme.colorScheme.surfaceContainer,
                        unfocusedBorderColor = MaterialTheme.colorScheme.outlineVariant,
                    ),
                    modifier = Modifier.weight(1f).semantics { contentDescription = searchItemsDesc }.testTag("search"),
                )
                Surface(
                    onClick = { place.generator = true },
                    shape = CircleShape,
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    modifier = Modifier
                        .size(52.dp)
                        .semantics { contentDescription = generatorDesc }
                        .testTag("open-generator"),
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Text(
                            "✦",
                            color = MaterialTheme.colorScheme.primary,
                            fontSize = 18.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.clearAndSetSemantics { },
                        )
                    }
                }
            }
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ItemFilter.entries.forEach { choice ->
                    FilterChip(
                        selected = filter == choice,
                        onClick = { place.filter = choice },
                        label = { Text(tr(choice.label)) },
                        shape = CircleShape,
                        colors = FilterChipDefaults.filterChipColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainer,
                            selectedContainerColor = MaterialTheme.colorScheme.primary,
                            selectedLabelColor = MaterialTheme.colorScheme.onPrimary,
                        ),
                        border = FilterChipDefaults.filterChipBorder(
                            enabled = true,
                            selected = filter == choice,
                            borderColor = MaterialTheme.colorScheme.outlineVariant,
                        ),
                        modifier = Modifier.testTag(choice.tag),
                    )
                }
            }
            if (allTags.isNotEmpty()) {
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    allTags.forEach { tag ->
                        val active = selectedTag?.equals(tag, ignoreCase = true) == true
                        FilterChip(
                            selected = active,
                            onClick = { place.selectedTag = if (active) null else tag },
                            label = { Text("#$tag") },
                            shape = CircleShape,
                            colors = FilterChipDefaults.filterChipColors(
                                containerColor = MaterialTheme.colorScheme.surfaceContainer,
                                selectedContainerColor = MaterialTheme.colorScheme.primaryContainer,
                                selectedLabelColor = MaterialTheme.colorScheme.onPrimaryContainer,
                            ),
                            border = FilterChipDefaults.filterChipBorder(
                                enabled = true,
                                selected = active,
                                borderColor = MaterialTheme.colorScheme.outlineVariant,
                            ),
                            modifier = Modifier.testTag("tag:$tag"),
                        )
                    }
                }
            }
        }
        LazyColumn(
            Modifier.weight(1f),
            state = place.scroll,
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 96.dp),
        ) {
            itemsIndexed(shown, key = { _, item -> item.id }) { index, item ->
                if (index > 0) {
                    HorizontalDivider(
                        modifier = Modifier.padding(start = 66.dp, end = 8.dp),
                        color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.65f),
                    )
                }
                ItemRow(item, state.attention.containsKey(item.id)) { session.open(item.id) }
            }
            if (shown.isEmpty()) {
                item {
                    Column(
                        Modifier.fillMaxWidth().padding(vertical = 56.dp, horizontal = 24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        BrandMark(36.dp, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text(
                            if (state.items.isEmpty()) tr("Nothing here yet") else if (filter == ItemFilter.ATTENTION && query.isBlank()) tr("Nothing needs attention") else tr("No match"),
                            style = MaterialTheme.typography.titleMedium,
                            textAlign = TextAlign.Center,
                        )
                        Text(
                            if (state.items.isEmpty()) tr("Add an item, or sync with your computer.") else if (filter == ItemFilter.ATTENTION && query.isBlank()) tr("By what this checks: short, one kind of character, common, its own name, or shared.") else tr("Try another word or filter."),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                    }
                }
            }
        }
        // Clear of the floating button, which would otherwise cover "Sync now".
        Box(Modifier.padding(start = 16.dp, end = 168.dp)) { SyncLine(state.sync, session) }
    }
}

/** Standalone password & passphrase generator reusing the phone's saved generator choices. */
@Composable
private fun GeneratorScreen(session: VaultSession, place: ListPlace) {
    val context = LocalContext.current
    var options by remember { mutableStateOf(Generator.options(context)) }
    var generated by remember { mutableStateOf(session.generatePassword()) }
    BackHandler { place.generator = false }
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        TextButton(onClick = { place.generator = false }, modifier = Modifier.testTag("back")) { Text(tr("‹ All items")) }
        Card {
            Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                Text(
                    tr("Generated password"),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Surface(
                    shape = MaterialTheme.shapes.small,
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        generated,
                        fontFamily = MaterialTheme.osm.mono,
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.fillMaxWidth().padding(14.dp).testTag("standalone-generated-password"),
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = {
                            SecretClipboard.copy(context, trText("Generated password"), generated, secret = true)
                            session.tell(trText("Generated password copied · cleared in 30 seconds"))
                        },
                        modifier = Modifier.weight(1f).height(48.dp).testTag("standalone-copy-password"),
                    ) { Text(tr("Copy")) }
                    OutlinedButton(
                        onClick = { generated = session.generatePassword() },
                        modifier = Modifier.weight(1f).height(48.dp).testTag("standalone-generate"),
                    ) { Text(tr("Generate")) }
                }
            }
        }
        Card {
            Box(Modifier.fillMaxWidth().padding(16.dp)) {
                GeneratorOptions(options) { updated ->
                    Generator.set(context, updated)
                    options = updated
                    generated = session.generatePassword()
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

/** What the list's toolbar and the old bottom of the list held: the phone's own settings. */
@Composable
private fun SettingsScreen(
    state: UiState,
    session: VaultSession,
    place: ListPlace,
    onAddVault: () -> Unit,
    onManageVault: (VaultSlotUi) -> Unit,
) {
    BackHandler { place.settings = false }
    var confirmBreachCheck by remember { mutableStateOf(false) }
    if (confirmBreachCheck) {
        AlertDialog(
            onDismissRequest = { confirmBreachCheck = false },
            title = { Text(tr("Check for breached passwords")) },
            text = {
                Text(
                    tr(
                        "Sends only the first 5 characters of each login password's SHA-1 hash (k-Anonymity with padding) to api.pwnedpasswords.com in randomized order. Plaintext passwords, full hashes, usernames, and websites never leave this phone. Results stay in memory only until the vault locks.",
                    ),
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmBreachCheck = false
                        session.checkBreachedPasswords()
                    },
                    modifier = Modifier.testTag("confirm-breach-check"),
                ) { Text(tr("Check now")) }
            },
            dismissButton = {
                TextButton(onClick = { confirmBreachCheck = false }) { Text(tr("Cancel")) }
            },
        )
    }
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        TextButton(onClick = { place.settings = false }, modifier = Modifier.testTag("back")) { Text(tr("‹ All items")) }
        SectionLabel(tr("Vault workspaces"))
        CardRows(
            buildList {
                state.slots.forEach { slot ->
                    add {
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .clickable { onManageVault(slot) }
                                .padding(horizontal = 16.dp, vertical = 12.dp)
                                .testTag("vault-setting:${slot.slotId}"),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            VaultDot(slot.badgeColor, size = 10.dp)
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    slot.name,
                                    style = MaterialTheme.typography.bodyLarge,
                                    fontWeight = if (slot.active) FontWeight.SemiBold else FontWeight.Normal,
                                )
                                val status = when (slot.screen) {
                                    Screen.UNLOCKED -> {
                                        val c = slot.itemCount ?: 0
                                        if (c == 1) tr("Unlocked · {count} item", "count" to c)
                                        else tr("Unlocked · {count} items", "count" to c)
                                    }
                                    Screen.LOCKED -> tr("Locked")
                                    Screen.NO_VAULT, Screen.JOINING -> tr("Not joined yet")
                                    Screen.REMOVED -> tr("Removed")
                                    else -> tr("Unavailable")
                                }
                                Text(status, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            Chevron()
                        }
                    }
                }
                if (state.slots.size < 8) {
                    add {
                        SettingRow(
                            tr("Add vault"),
                            tr("Join another independent vault on this phone (up to 8)"),
                            Modifier.clickable(onClick = onAddVault).testTag("settings-add-vault"),
                        ) { Chevron() }
                    }
                }
            },
        )
        SectionLabel(tr("Vault"))
        CardRows(
            listOf(
                {
                    SettingRow(
                        tr("Password generator"),
                        tr("Make a strong password or passphrase and copy it"),
                        Modifier.clickable {
                            place.settings = false
                            place.generator = true
                        }.testTag("settings-generator"),
                    ) { Chevron() }
                },
                { SettingRow(tr("Recently deleted"), tr("Bring back what any device deleted"), Modifier.clickable(onClick = session::openDeleted).testTag("recently-deleted")) { Chevron() } },
                { SettingRow(tr("Back up & verify"), tr("Save an encrypted .osmbackup archive or verify an existing backup"), Modifier.clickable(onClick = session::openBackup).testTag("settings-backup")) { Chevron() } },
                { SettingRow(tr("Import FIDO CXF"), tr("Bring in logins, passkeys, cards, and IDs from a CXF JSON file"), Modifier.clickable(onClick = session::openCxfImport).testTag("import-cxf")) { Chevron() } },
                { SettingRow(tr("Export as FIDO CXF"), tr("Save an unencrypted FIDO CXF 1.0 JSON copy"), Modifier.clickable(onClick = session::openCxfExport).testTag("export-cxf")) { Chevron() } },
                { SettingRow(tr("Change this phone's password"), null, Modifier.clickable(onClick = session::openPasswordChange).testTag("change-password")) { Chevron() } },
                {
                    val breachSub = when {
                        state.breachChecking -> tr("Checking…")
                        state.breachReport == null -> tr("Off by default · manual k-Anonymity check")
                        state.breachReport.checkedLogins == 0u -> tr("No login passwords to check")
                        state.breachReport.breached.isEmpty() -> tr("No breached passwords found ({checked} checked)", "checked" to state.breachReport.checkedLogins)
                        state.breachReport.breached.size == 1 -> tr("Checked {checked} logins · 1 breached", "checked" to state.breachReport.checkedLogins)
                        else -> tr("Checked {checked} logins · {count} breached", "checked" to state.breachReport.checkedLogins, "count" to state.breachReport.breached.size)
                    }
                    SettingRow(
                        tr("Breached password check"),
                        breachSub,
                        Modifier.clickable(enabled = !state.breachChecking) { confirmBreachCheck = true }.testTag("settings-breach-check"),
                    ) { Chevron() }
                },
                { AttachmentStorageRow(state.attachmentStorageBytes, state.missingAttachmentCount) },
                { Box(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) { SyncLine(state.sync, session) } },
            ),
        )
        SectionLabel(tr("Appearance"))
        CardRows(listOf({ ThemeChoice() }, { LanguageChoice() }))
        SectionLabel(tr("Security"))
        CardRows(listOf({ StayUnlockedChoice() }))
        SectionLabel(tr("Filling and syncing"))
        CardRows(
            listOf(
                {
                    SettingRow(
                        tr("Remote browsers"),
                        tr("Pair a desktop browser over your relay without installing the desktop app"),
                        Modifier.clickable(onClick = session::openRemoteBrowsers).testTag("remote-browsers"),
                    ) { Chevron() }
                },
                { BackgroundSyncSwitch() },
            ),
        )
        AutofillOffer()
        OtherFieldChoice()
        SectionLabel(tr("Updates"))
        UpdatesSection()
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun AttachmentStorageRow(usedBytes: ULong?, missingCount: UInt) {
    val maxBytes = 512.0 * 1024.0 * 1024.0
    Column(
        Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 12.dp)
            .testTag("settings-attachment-storage"),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Text(tr("Encrypted attachments"), style = MaterialTheme.typography.bodyLarge)
        val summary = if (usedBytes != null) {
            tr("{used} of 512 MiB used · up to 10 MiB per file", "used" to formatAttachmentSize(usedBytes))
        } else {
            tr("Up to 10 MiB per file · 512 MiB per vault")
        }
        Text(summary, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (usedBytes != null) {
            val fraction = (usedBytes.toDouble() / maxBytes).toFloat().coerceIn(0f, 1f)
            LinearProgressIndicator(
                progress = { fraction },
                modifier = Modifier.fillMaxWidth().height(6.dp).clip(MaterialTheme.shapes.small),
            )
        }
        if (missingCount > 0u) {
            val missingText = if (missingCount == 1u) {
                tr("1 attachment waiting for sync from another device")
            } else {
                tr("{count} attachments waiting for sync from another device", "count" to missingCount)
            }
            Text(
                missingText,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onTertiaryContainer,
            )
        }
    }
}

@Composable
private fun UpdatesSection() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var periodicEnabled by remember { mutableStateOf(UpdateChecker.isPeriodicEnabled(context)) }
    var checking by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<AndroidUpdateResult?>(null) }
    var problem by remember { mutableStateOf<String?>(null) }

    CardRows(
        listOf(
            {
                SettingRow(
                    tr("Check periodically for new releases"),
                    tr("Off by default. When turned on, checks GitHub Releases once every 24 hours independently of F-Droid and shows a quiet notice; never downloads or installs APKs automatically."),
                ) {
                    Switch(
                        checked = periodicEnabled,
                        onCheckedChange = { enabled ->
                            periodicEnabled = enabled
                            UpdateChecker.setPeriodicEnabled(context, enabled)
                        },
                        modifier = Modifier.testTag("periodic-update-check"),
                    )
                }
            },
            {
                Column(
                    Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        tr("Updates · version {version}", "version" to BuildConfig.VERSION_NAME),
                        style = MaterialTheme.typography.titleSmall,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            enabled = !checking,
                            onClick = {
                                checking = true
                                problem = null
                                scope.launch {
                                    try {
                                        val found = UpdateChecker.checkForUpdates(BuildConfig.VERSION_NAME)
                                        UpdateChecker.markChecked(context)
                                        result = found
                                    } catch (error: Exception) {
                                        result = null
                                        problem = error.message ?: trText("Could not check for updates")
                                    } finally {
                                        checking = false
                                    }
                                }
                            },
                            modifier = Modifier.testTag("check-updates"),
                        ) {
                            Text(if (checking) tr("Checking…") else tr("Check for updates"))
                        }
                    }
                    result?.let { found ->
                        if (found.available) {
                            val published = found.publishedAt?.let { " ($it)" } ?: ""
                            Text(
                                tr("Android {latest} is available{published}", "latest" to found.latest, "published" to published),
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium,
                            )
                            if (found.verified2of2 && found.manifestKeyId != null && found.rekorLogIndex != null) {
                                Text(
                                    tr(
                                        "2-of-2 verified (key {keyId} · Rekor #{logIndex})",
                                        "keyId" to found.manifestKeyId,
                                        "logIndex" to found.rekorLogIndex,
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.primary,
                                )
                            } else if (found.verificationNote != null) {
                                Text(
                                    found.verificationNote,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            found.apkSha256?.let { sha ->
                                Text(
                                    tr("Expected APK SHA-256: {sha256}", "sha256" to sha),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Text(
                                tr("Pinned signing cert: {cert}", "cert" to found.signingCertSha256),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Button(onClick = { UpdateChecker.openExternalUrl(context, found.releaseUrl) }) {
                                    Text(tr("Open GitHub release"))
                                }
                                OutlinedButton(onClick = { UpdateChecker.openExternalUrl(context, UpdateChecker.FDROID_URL) }) {
                                    Text(tr("Open in F-Droid"))
                                }
                                OutlinedButton(
                                    onClick = {
                                        UpdateChecker.openExternalUrl(
                                            context,
                                            UpdateChecker.OBTAINIUM_DEEP_LINK,
                                            UpdateChecker.OBTAINIUM_FALLBACK_URL,
                                        )
                                    },
                                ) {
                                    Text(tr("Track in Obtainium"))
                                }
                            }
                        } else {
                            Text(
                                tr("Up to date ({current}).", "current" to found.current),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    problem?.let { err ->
                        Text(
                            err,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                }
            },
        ),
    )
}

@Composable
private fun ThemeChoice() {
    val context = LocalContext.current
    var choosing by remember { mutableStateOf(false) }
    val current = AppTheme.preference
    val systemLabel = tr("System")
    val lightLabel = tr("Light")
    val darkLabel = tr("Dark")
    fun describe(choice: AppThemeMode) = when (choice) {
        AppThemeMode.SYSTEM -> systemLabel
        AppThemeMode.LIGHT -> lightLabel
        AppThemeMode.DARK -> darkLabel
    }
    SettingRow(tr("Theme"), tr("Warm Paper in light mode, Warm Obsidian in dark mode")) {
        Box {
            TextButton(onClick = { choosing = true }, modifier = Modifier.testTag("app-theme")) { Text(describe(current)) }
            DropdownMenu(expanded = choosing, onDismissRequest = { choosing = false }) {
                AppThemeMode.entries.forEach { choice ->
                    DropdownMenuItem(
                        text = { Text(describe(choice)) },
                        onClick = {
                            AppTheme.set(context, choice)
                            choosing = false
                        },
                        modifier = Modifier.testTag("app-theme:${choice.code}"),
                    )
                }
            }
        }
    }
}

@Composable
private fun LanguageChoice() {
    val context = LocalContext.current
    var choosing by remember { mutableStateOf(false) }
    val current = I18n.preference
    val autoLabel = tr("Automatic (system)")
    fun describe(choice: AppLanguage) = when (choice) {
        AppLanguage.AUTO -> autoLabel
        AppLanguage.EN -> "English"
        AppLanguage.KO -> "한국어"
    }
    SettingRow(tr("Language")) {
        Box {
            TextButton(onClick = { choosing = true }, modifier = Modifier.testTag("app-language")) { Text(describe(current)) }
            DropdownMenu(expanded = choosing, onDismissRequest = { choosing = false }) {
                AppLanguage.entries.forEach { choice ->
                    DropdownMenuItem(
                        text = { Text(describe(choice)) },
                        onClick = {
                            I18n.set(context, choice)
                            choosing = false
                        },
                        modifier = Modifier.testTag("app-language:${choice.code}"),
                    )
                }
            }
        }
    }
}

/**
 * How long the vault stays unlocked once the app is left or the phone's
 * screen turns off, for filling other apps' fields from the system's list
 * without unlocking again.
 */
@Composable
private fun StayUnlockedChoice() {
    val context = LocalContext.current
    var minutes by remember { mutableIntStateOf(StayUnlocked.minutes(context)) }
    var choosing by remember { mutableStateOf(false) }
    @Composable
    fun describe(choice: Int) = when {
        choice == 0 -> tr("At once")
        choice == 1 -> tr("After 1 minute")
        choice == 60 -> tr("After 1 hour")
        choice % 60 == 0 -> tr("After {hours} hours", "hours" to (choice / 60))
        else -> tr("After {minutes} minutes", "minutes" to choice)
    }
    SettingRow(tr("Lock once the app is left or the screen is off")) {
        Box {
            TextButton(onClick = { choosing = true }, modifier = Modifier.testTag("stay-unlocked")) { Text(describe(minutes)) }
            DropdownMenu(expanded = choosing, onDismissRequest = { choosing = false }) {
                StayUnlocked.CHOICES.forEach { choice ->
                    DropdownMenuItem(
                        text = { Text(describe(choice)) },
                        onClick = {
                            minutes = choice
                            StayUnlocked.set(context, choice)
                            choosing = false
                        },
                        modifier = Modifier.testTag("stay-unlocked:$choice"),
                    )
                }
            }
        }
    }
}

/** Whether this phone syncs now and then while the app is closed. */
@Composable
private fun BackgroundSyncSwitch() {
    val context = LocalContext.current
    var on by remember { mutableStateOf(BackgroundSync.enabled(context)) }
    val label = tr("Sync now and then while the app is closed")
    SettingRow(label) {
        Switch(
            checked = on,
            onCheckedChange = {
                on = it
                BackgroundSync.set(context, it)
            },
            modifier = Modifier.semantics { contentDescription = label }.testTag("background-sync"),
        )
    }
}

/** Until the owner picks this app to fill logins in other apps: the way to the setting. */
@Composable
private fun AutofillOffer() {
    val context = LocalContext.current
    val manager = context.getSystemService(AutofillManager::class.java) ?: return
    var enabled by remember { mutableStateOf(manager.hasEnabledAutofillServices()) }
    LifecycleResumeEffect(manager) {
        enabled = manager.hasEnabledAutofillServices()
        onPauseOrDispose { }
    }
    if (enabled || !manager.isAutofillSupported) return
    CardRows(
        listOf({
            SettingRow(
                tr("Fill logins in other apps"),
                tr("Choose this app as Android's autofill service"),
                Modifier.clickable {
                    context.startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:${context.packageName}")))
                }.testTag("turn-on-autofill"),
            ) { Chevron() }
        }),
    )
}

/**
 * Once this app fills logins in other apps: whether a login chosen for one
 * field of an app's page that tells autofill of one field at a time fills
 * the other too ([OtherFieldService]). It is turned on and off in Android's
 * accessibility settings, which open from here.
 */
@Composable
private fun OtherFieldChoice() {
    val context = LocalContext.current
    val manager = context.getSystemService(AutofillManager::class.java) ?: return
    var filling by remember { mutableStateOf(manager.hasEnabledAutofillServices()) }
    var on by remember { mutableStateOf(OtherFieldService.enabled(context)) }
    LifecycleResumeEffect(manager) {
        filling = manager.hasEnabledAutofillServices()
        on = OtherFieldService.enabled(context)
        onPauseOrDispose { }
    }
    if (!filling) return
    Card { Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                tr("Fill the ID and the password together, in apps that show them to autofill one at a time"),
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.weight(1f),
            )
            TextButton(
                onClick = { context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) },
                modifier = Modifier.testTag("other-field"),
            ) { Text(if (on) tr("On") else tr("Off")) }
        }
        if (!on) {
            Text(
                tr(
                    "Turned on in Android's accessibility settings, as \"{label}\". Android may first say the setting is restricted for an app installed from a file: allow it in this app's App info, in the ⋮ menu.",
                    "label" to context.getString(R.string.other_field_label),
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    } }
}

/** An unlock found records taken out of the vault's file or changed in it. */
@Composable
private fun RowsChanged(session: VaultSession) {
    Surface(
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.errorContainer,
        modifier = Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite }.testTag("rows-changed"),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                tr("Something in this vault's file was taken out or changed"),
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onErrorContainer,
            )
            Text(
                tr(
                    "Since this phone last wrote to it, something outside the app removed or changed records in the vault's file: " +
                        "an item, an edit, or a device's keys. Your other devices send back what they have at the next sync.",
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onErrorContainer,
            )
            TextButton(onClick = session::confirmRowsChanged, modifier = Modifier.testTag("rows-changed-ok")) { Text(tr("I understand")) }
        }
    }
}

@Composable
private fun ItemRow(item: ItemSummary, needsAttention: Boolean, onClick: () -> Unit) {
    val attentionDesc = tr("Needs attention")
    val favoriteDesc = tr("Favorite")
    Row(
        Modifier.fillMaxWidth().clip(MaterialTheme.shapes.medium).clickable(onClick = onClick)
            .padding(horizontal = 8.dp, vertical = 10.dp).testTag("item:${item.title}"),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        ItemAvatar(item.title, item.kind)
        Column(Modifier.weight(1f)) {
            Text(item.title, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            val below = if (item.kind == ItemKind.CARD) {
                cardLine(item.brand, item.cardEnding, item.attachments)
            } else {
                loginLine(item.username, item.passkeys, item.attachments, item.hasSshKey)
            }
            if (item.conflict) {
                Text(tr("Needs a decision on your computer"), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            } else if (below.isNotEmpty()) {
                Text(
                    below,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        if (needsAttention) AttentionBadge(attentionDesc, "attention:${item.title}")
        if (item.favorite) Text("★", color = MaterialTheme.colorScheme.primary, modifier = Modifier.semantics { contentDescription = favoriteDesc })
    }
}

/** Copies one of an item's other fields, which is not shown. */
@Composable
private fun CopyField(detail: ItemDetail, name: String, session: VaultSession) {
    TextButton(onClick = { session.copyField(detail.id, name) }, modifier = Modifier.testTag("copy-field:$name")) { Text(tr("Copy")) }
}

/** A login as a list names it: its username, passkeys, SSH key, and file attachments if it has any. */
internal fun loginLine(
    username: String,
    passkeys: UInt,
    attachments: UInt = 0u,
    hasSshKey: Boolean = false,
): String =
    listOfNotNull(
        username.takeIf { it.isNotEmpty() },
        when (passkeys) {
            0u -> null
            1u -> trText("passkey")
            else -> trText("{count} passkeys", "count" to passkeys)
        },
        if (hasSshKey) trText("SSH key") else null,
        when (attachments) {
            0u -> null
            1u -> trText("{count} file", "count" to 1u)
            else -> trText("{count} files", "count" to attachments)
        },
    ).joinToString(" · ")

/** A card as a list names it: its brand and the last four digits of its number, plus file count if any. */
internal fun cardLine(brand: String?, ending: String?, attachments: UInt = 0u): String {
    val base = listOfNotNull(brand?.takeIf { it.isNotBlank() } ?: trText("Card"), ending?.let { "•••• $it" }).joinToString(" ")
    val files = when (attachments) {
        0u -> null
        1u -> trText("{count} file", "count" to 1u)
        else -> trText("{count} files", "count" to attachments)
    }
    return listOfNotNull(base.takeIf { it.isNotEmpty() }, files).joinToString(" · ")
}

private fun formatAttachmentSize(bytes: ULong): String {
    val value = bytes.toDouble()
    return when {
        bytes < 1024uL -> "$bytes B"
        bytes < 1024uL * 1024uL -> if (bytes < 10uL * 1024uL) String.format(java.util.Locale.US, "%.1f KiB", value / 1024.0) else "${bytes / 1024uL} KiB"
        else -> String.format(java.util.Locale.US, "%.1f MiB", value / (1024.0 * 1024.0))
    }
}

@Composable
private fun Detail(
    detail: ItemDetail,
    attention: List<String>,
    slots: List<VaultSlotUi>,
    activeSlotId: String,
    session: VaultSession,
) {
    var confirmingDelete by remember(detail.id) { mutableStateOf(false) }
    var transferOpen by remember(detail.id) { mutableStateOf(false) }
    var removing by remember(detail.id) { mutableStateOf<PasskeyDetail?>(null) }
    var removingAttachment by remember(detail.id) { mutableStateOf<AttachmentSummary?>(null) }
    val attachPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        session.attachFile(detail, uri)
    }
    val attachmentSaver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri ->
        session.finishAttachmentExport(uri)
    }
    val editable = !detail.conflict
    BackHandler(onBack = session::close)
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        TextButton(onClick = session::close, modifier = Modifier.testTag("back")) { Text(tr("‹ All items")) }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
            ItemAvatar(detail.title, detail.kind, 56.dp)
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(detail.title, style = MaterialTheme.typography.headlineSmall, modifier = Modifier.semantics { heading() })
                if (detail.url.isNotEmpty()) {
                    Text(
                        detail.url,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
        if (detail.conflict) {
            Surface(
                shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.errorContainer,
                border = BorderStroke(1.dp, MaterialTheme.osm.errorBorder),
                modifier = Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite },
            ) {
                Text(
                    tr("Two devices changed this at once. Choose which version to keep on your computer."),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                    modifier = Modifier.padding(16.dp),
                )
            }
        }
        if (attention.isNotEmpty()) {
            Surface(
                shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.tertiaryContainer,
                border = BorderStroke(1.dp, MaterialTheme.osm.warnBorder),
                modifier = Modifier.fillMaxWidth().semantics(mergeDescendants = true) {}.testTag("attention-note"),
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(tr("Worth changing this password"), style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onTertiaryContainer)
                    Text(attention.joinToString(" "), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onTertiaryContainer)
                }
            }
        }
        if (editable) {
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Button(onClick = { session.startEdit(detail) }, modifier = Modifier.weight(1f).height(48.dp).testTag("edit")) { Text(tr("Edit")) }
                OutlinedButton(onClick = { confirmingDelete = true }, modifier = Modifier.weight(1f).height(48.dp).testTag("delete")) { Text(tr("Delete…")) }
            }
            if (slots.size > 1) {
                OutlinedButton(
                    onClick = { transferOpen = true },
                    modifier = Modifier.fillMaxWidth().height(44.dp).testTag("transfer-item"),
                ) { Text(tr("Move / Copy to another vault")) }
            }
        }
        if (transferOpen) {
            TransferItemDialog(
                detail = detail,
                sourceSlotId = activeSlotId,
                slots = slots,
                onDismiss = { transferOpen = false },
                onConfirm = { destSlotId, moveItem ->
                    transferOpen = false
                    session.copyOrMoveItem(detail, destSlotId, moveItem)
                },
            )
        }
        // Group primary fields into one cohesive record card, matching Desktop and iOS.
        val primaryRows = buildList<@Composable () -> Unit> {
            detail.card?.let { card ->
                if (card.cardholder.isNotEmpty()) {
                    add { FieldRow(tr("Cardholder name"), card.cardholder, "card-cardholder") { CopyField(detail, "Cardholder name", session) } }
                }
                if (card.hasNumber) {
                    add { FieldRow(tr("Number"), card.numberEnding?.let { "•••• $it" } ?: "••••••••", "card-number", monospace = true) { CopyField(detail, "Number", session) } }
                }
                if (card.expiryMonth.isNotEmpty() || card.expiryYear.isNotEmpty()) {
                    add { FieldRow(tr("Expires"), "${card.expiryMonth.ifEmpty { "--" }} / ${card.expiryYear.ifEmpty { "----" }}", "card-expiry", monospace = true) }
                }
                if (card.hasSecurityCode) {
                    add { FieldRow(tr("Security code"), "•••", "card-code", monospace = true) { CopyField(detail, "Security code", session) } }
                }
                if (card.brand.isNotEmpty()) {
                    add { FieldRow(tr("Brand"), card.brand, "card-brand") }
                }
            }
            detail.identity?.let { identity ->
                val name = listOf(identity.titlePrefix, identity.firstName, identity.middleName, identity.lastName)
                    .filter { it.isNotEmpty() }
                    .joinToString(" ")
                if (name.isNotEmpty()) {
                    val copyTarget = if (identity.firstName.isNotEmpty()) "First name" else "Last name"
                    add { FieldRow(tr("Name"), name, "identity-name") { CopyField(detail, copyTarget, session) } }
                }
                if (identity.company.isNotEmpty()) add { FieldRow(tr("Company"), identity.company, "identity-company") { CopyField(detail, "Company", session) } }
                if (identity.email.isNotEmpty()) add { FieldRow(tr("Email"), identity.email, "identity-email") { CopyField(detail, "Email", session) } }
                if (identity.phone.isNotEmpty()) add { FieldRow(tr("Phone"), identity.phone, "identity-phone") { CopyField(detail, "Phone", session) } }
                val cityLine = listOf(identity.city, identity.state, identity.postalCode).filter { it.isNotEmpty() }.joinToString(", ")
                val address = listOf(identity.address1, identity.address2, identity.address3, cityLine, identity.country)
                    .filter { it.isNotEmpty() }
                    .joinToString(" · ")
                if (address.isNotEmpty()) {
                    val copyTarget = if (identity.address1.isNotEmpty()) "Address line 1" else "Postal code"
                    add { FieldRow(tr("Address"), address, "identity-address") { CopyField(detail, copyTarget, session) } }
                }
                if (identity.hasSsn) add { FieldRow(tr("Social security number"), "••••••••", "identity-ssn", monospace = true) { CopyField(detail, "Social security number", session) } }
                if (identity.hasPassportNumber) add { FieldRow(tr("Passport number"), "••••••••", "identity-passport", monospace = true) { CopyField(detail, "Passport number", session) } }
                if (identity.hasLicenseNumber) add { FieldRow(tr("License number"), "••••••••", "identity-license", monospace = true) { CopyField(detail, "License number", session) } }
            }
            if (detail.username.isNotEmpty()) {
                add {
                    FieldRow(tr("Username"), detail.username, "detail-username") {
                        TextButton(onClick = { session.copyUsername(detail) }) { Text(tr("Copy")) }
                    }
                }
            }
            if (detail.hasPassword) {
                add {
                    FieldRow(tr("Password"), "••••••••••", monospace = true) {
                        TextButton(onClick = { session.copyPassword(detail.id) }, modifier = Modifier.testTag("copy-password")) { Text(tr("Copy")) }
                    }
                }
            }
            if (detail.url.isNotEmpty()) {
                add { FieldRow(tr("Website"), detail.url) }
            }
        }
        CardRows(primaryRows)
        if (detail.hasOneTimeCode) {
            OneTimeCodeField(detail.id, detail.revision, session)
        }
        if (detail.passkeys.isNotEmpty()) {
            SectionLabel(tr("Passkeys"))
            CardRows(
                detail.passkeys.map { passkey ->
                    {
                        FieldRow(tr("Passkey for {rpId}", "rpId" to passkey.rpId), passkeyAccount(passkey), "passkey:${passkey.rpId}") {
                            if (!detail.conflict) {
                                TextButton(onClick = { removing = passkey }, modifier = Modifier.testTag("remove-passkey:${passkey.rpId}")) {
                                    Text(tr("Remove"))
                                }
                            }
                        }
                    }
                },
            )
        }
        detail.sshKey?.let { sshKey ->
            SectionLabel(tr("SSH key"))
            CardRows(
                listOf(
                    {
                        FieldRow(tr("SSH key"), sshKey.keyType, "ssh-key-type", monospace = true) {
                            TextButton(
                                onClick = { session.copySshPublicKey(sshKey.publicKey) },
                                modifier = Modifier.testTag("copy-ssh-public-key"),
                            ) {
                                Text(tr("Copy public key"))
                            }
                        }
                    },
                    {
                        FieldRow(tr("Fingerprint"), sshKey.fingerprint, "ssh-key-fingerprint", monospace = true)
                    },
                    {
                        FieldRow(tr("Public key"), sshKey.publicKey, "ssh-key-public", monospace = true)
                    },
                ),
            )
        }
        if (detail.attachments.isNotEmpty() || editable) {
            SectionLabel(tr("Attachments"))
            val attachmentRows = buildList<@Composable () -> Unit> {
                detail.attachments.forEach { attachment ->
                    add {
                        val subtitle = buildList {
                            add(formatAttachmentSize(attachment.plaintextSize))
                            attachment.mimeType?.takeIf { it.isNotBlank() }?.let { add(it) }
                            if (!attachment.availableLocally && !attachment.pruned) {
                                add(tr("Not on this device yet · sync with a device that holds it"))
                            } else if (attachment.pruned) {
                                add(tr("Removed from older history"))
                            }
                        }.joinToString(" · ")
                        Column(
                            Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp).testTag("attachment:${attachment.id}"),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(attachment.filename, style = MaterialTheme.typography.bodyLarge)
                            Text(
                                subtitle,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                if (attachment.availableLocally && attachment.copyableText) {
                                    TextButton(
                                        onClick = { session.copyAttachmentText(detail, attachment) },
                                        modifier = Modifier.testTag("copy-attachment:${attachment.id}"),
                                    ) { Text(tr("Copy text")) }
                                }
                                if (attachment.availableLocally) {
                                    TextButton(
                                        onClick = {
                                            session.prepareAttachmentExport(detail, attachment) { suggestedName ->
                                                attachmentSaver.launch(suggestedName)
                                            }
                                        },
                                        modifier = Modifier.testTag("save-attachment:${attachment.id}"),
                                    ) { Text(tr("Save copy")) }
                                }
                                if (editable) {
                                    TextButton(
                                        onClick = { removingAttachment = attachment },
                                        modifier = Modifier.testTag("remove-attachment:${attachment.id}"),
                                    ) { Text(tr("Remove")) }
                                }
                            }
                        }
                    }
                }
                if (editable && detail.attachments.size < 16) {
                    add {
                        TextButton(
                            onClick = {
                                session.beginFilePicker()
                                attachPicker.launch(arrayOf("*/*"))
                            },
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 4.dp).testTag("attach-file"),
                        ) { Text(tr("Attach file")) }
                    }
                }
            }
            if (attachmentRows.isNotEmpty()) {
                CardRows(attachmentRows)
            }
        }
        if (detail.fields.isNotEmpty()) {
            SectionLabel(tr("Custom fields"))
            CardRows(
                detail.fields.map { name ->
                    {
                        FieldRow(name, "••••••••", "field:$name", monospace = true) {
                            TextButton(onClick = { session.copyField(detail.id, name) }, modifier = Modifier.testTag("copy-field:$name")) {
                                Text(tr("Copy"))
                            }
                        }
                    }
                },
            )
        }
        if (detail.tags.isNotEmpty()) {
            val joinedTags = detail.tags.joinToString(", ") { "#$it" }
            Card {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(tr("Tags"), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.clearAndSetSemantics {
                            semanticsTestTag = "detail-tags"
                            text = AnnotatedString(joinedTags)
                        },
                    ) {
                        detail.tags.forEach { TagPill(it) }
                    }
                }
            }
        }
        if (detail.notes.isNotEmpty()) {
            Card { FieldRow(tr("Notes"), detail.notes, "detail-notes") }
        }
        CardRows(
            listOf {
                SettingRow(
                    tr("History"),
                    tr("Every version, and which device made it"),
                    Modifier.clickable { session.openHistory(detail) }.testTag("history"),
                ) { Chevron() }
            },
        )
        Spacer(Modifier.height(16.dp))
    }
    if (confirmingDelete) {
        AlertDialog(
            onDismissRequest = { confirmingDelete = false },
            title = { Text(tr("Delete {title}?", "title" to detail.title)) },
            text = { Text(tr("It is deleted on all your devices. Its earlier versions stay in the vault's history and in backups.")) },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmingDelete = false
                        session.delete(detail)
                    },
                    modifier = Modifier.testTag("confirm-delete"),
                ) { Text(tr("Delete")) }
            },
            dismissButton = {
                TextButton(onClick = { confirmingDelete = false }, modifier = Modifier.testTag("keep")) { Text(tr("Keep")) }
            },
        )
    }
    removing?.let { passkey ->
        AlertDialog(
            onDismissRequest = { removing = null },
            title = { Text(tr("Remove this passkey?")) },
            text = {
                Text(
                    tr(
                        "It is removed on all your devices, and you will no longer sign in to {rpId} with it. Its key stays in this item's history and in backups.",
                        "rpId" to passkey.rpId,
                    ),
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        removing = null
                        session.removePasskey(detail, passkey)
                    },
                    modifier = Modifier.testTag("confirm-remove-passkey"),
                ) { Text(tr("Remove")) }
            },
            dismissButton = {
                TextButton(onClick = { removing = null }, modifier = Modifier.testTag("keep")) { Text(tr("Keep")) }
            },
        )
    }
    removingAttachment?.let { attachment ->
        AlertDialog(
            onDismissRequest = { removingAttachment = null },
            title = { Text(tr("Remove attachment?")) },
            text = {
                Text(
                    tr(
                        "Remove {filename} on all your devices? Local storage is reclaimed after removal.",
                        "filename" to attachment.filename,
                    ),
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        removingAttachment = null
                        session.removeAttachment(detail, attachment)
                    },
                    modifier = Modifier.testTag("confirm-remove-attachment"),
                ) { Text(tr("Remove")) }
            },
            dismissButton = {
                TextButton(onClick = { removingAttachment = null }, modifier = Modifier.testTag("keep")) { Text(tr("Keep")) }
            },
        )
    }
}

/** The account a passkey is for, and when it was made, if that is known. */
private fun passkeyAccount(passkey: PasskeyDetail): String {
    val account = when {
        passkey.userName.isEmpty() -> trText("No account name")
        passkey.userDisplayName.isNotEmpty() && passkey.userDisplayName != passkey.userName -> "${passkey.userName} (${passkey.userDisplayName})"
        else -> passkey.userName
    }
    if (passkey.createdAt == 0uL) return account
    val made = java.text.DateFormat.getDateInstance(java.text.DateFormat.MEDIUM).format(java.util.Date(passkey.createdAt.toLong() * 1000))
    return trText("{account} · made {date}", "account" to account, "date" to made)
}

/** Whether a phone restores items of [kind]: all kinds, when not in conflict. */
private fun restoresHere(@Suppress("UNUSED_PARAMETER") kind: ItemKind) = true

/** A time a device recorded, in seconds since 1970, as this phone writes dates. */
private fun savedTime(seconds: ULong): String =
    java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.MEDIUM, java.text.DateFormat.SHORT)
        .format(java.util.Date(seconds.toLong() * 1000))

private fun said(version: HistoryEntry): String = when {
    version.deleted -> trText("Deleted the item")
    version.first -> trText("Made the item")
    version.merged -> trText("Settled a conflict between versions")
    version.changed.isNotEmpty() -> trText("Changed {fields}", "fields" to version.changed.joinToString(", "))
    else -> trText("Saved without a change")
}

/** An item's versions, newest first; one that is not current can be brought back. */
@Composable
private fun HistoryList(history: History, session: VaultSession) {
    var confirming by remember(history) { mutableStateOf<HistoryEntry?>(null) }
    val restorable = restoresHere(history.detail.kind) && history.versions.count { it.current } == 1
    BackHandler(onBack = session::closeHistory)
    LazyColumn(
        Modifier.fillMaxSize().padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(bottom = 24.dp),
    ) {
        item {
            TextButton(onClick = session::closeHistory, modifier = Modifier.testTag("back")) { Text("‹ ${history.detail.title}") }
            Text(
                tr("Newest first. Restoring a version makes it the newest; the others stay. Each time is by the clock of the device that saved the version; versions saved before times were kept have none."),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 4.dp, vertical = 6.dp),
            )
            if (!restorable) {
                Text(
                    tr("Items in conflict are restored on your computer."),
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp).testTag("restore-elsewhere"),
                )
            }
        }
        itemsIndexed(history.versions, key = { _, version -> version.revision }) { index, version ->
            Card(Modifier.testTag("version-$index")) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            if (version.thisDevice) tr("This phone") else tr("Device {device}", "device" to version.device),
                            style = MaterialTheme.typography.titleSmall,
                        )
                        if (version.current) {
                            Text(
                                tr("CURRENT"),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                                modifier = Modifier
                                    .background(MaterialTheme.colorScheme.primaryContainer, CircleShape)
                                    .padding(horizontal = 8.dp, vertical = 2.dp),
                            )
                        }
                    }
                    Text(
                        version.savedAt?.let(::savedTime) ?: tr("Time not recorded"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.testTag("time-$index"),
                    )
                    Text(
                        said(version),
                        style = MaterialTheme.typography.bodyLarge,
                        modifier = Modifier.padding(top = 6.dp).testTag("said-$index"),
                    )
                    if (!version.deleted) {
                        Text(
                            listOf(version.title, version.username, version.url).filter { it.isNotEmpty() }.joinToString(" · "),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    if (restorable && !version.current && !version.deleted) {
                        OutlinedButton(
                            onClick = { confirming = version },
                            modifier = Modifier.padding(top = 8.dp).testTag("restore-$index"),
                        ) { Text(tr("Restore this version…")) }
                    }
                }
            }
        }
    }
    confirming?.let { version ->
        AlertDialog(
            onDismissRequest = { confirming = null },
            title = { Text(tr("Restore this version?")) },
            text = { Text(tr("It becomes the newest version on all your devices. The current one stays in the history.")) },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirming = null
                        session.restoreVersion(version)
                    },
                    modifier = Modifier.testTag("confirm-restore"),
                ) { Text(tr("Restore")) }
            },
            dismissButton = {
                TextButton(onClick = { confirming = null }, modifier = Modifier.testTag("keep")) { Text(tr("Keep the current")) }
            },
        )
    }
}

/** The items deleted on any device, which can be brought back or dismissed from Recently deleted. */
@Composable
private fun DeletedList(deleted: List<DeletedEntry>, session: VaultSession) {
    var confirmingDismiss by remember { mutableStateOf<DeletedEntry?>(null) }
    var confirmingEmpty by remember { mutableStateOf(false) }
    BackHandler(onBack = session::closeDeleted)
    LazyColumn(
        Modifier.fillMaxSize().padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(bottom = 24.dp),
    ) {
        item {
            TextButton(onClick = session::closeDeleted, modifier = Modifier.testTag("back")) { Text(tr("‹ Settings")) }
            Text(
                if (deleted.isEmpty()) {
                    tr("Nothing has been deleted.")
                } else {
                    tr("Deleted on any of your devices, most recently first. Restoring one brings it back on all of them, as it was before it was deleted.")
                },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 4.dp, vertical = 6.dp).testTag("deleted-hint"),
            )
            if (deleted.isNotEmpty()) {
                OutlinedButton(
                    onClick = { confirmingEmpty = true },
                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp).testTag("empty-trash"),
                ) { Text(tr("Empty trash…")) }
            }
        }
        items(deleted, key = { it.id }) { entry ->
            Card(Modifier.testTag("deleted:${entry.title}")) {
                Row(Modifier.fillMaxWidth().padding(16.dp), verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    ItemAvatar(entry.title, entry.kind)
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(entry.title, style = MaterialTheme.typography.titleMedium)
                        listOf(entry.username, entry.url).filter { it.isNotEmpty() }.takeIf { it.isNotEmpty() }?.let {
                            Text(it.joinToString(" · "), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Text(
                            tr(
                                "Deleted on {where}{time}",
                                "where" to (if (entry.thisDevice) tr("this phone") else tr("device {device}", "device" to entry.device)),
                                "time" to (entry.deletedAt?.let { " · " + savedTime(it) } ?: ""),
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.padding(top = 8.dp),
                        ) {
                            if (restoresHere(entry.kind)) {
                                OutlinedButton(
                                    onClick = { session.restoreDeleted(entry) },
                                    modifier = Modifier.testTag("restore:${entry.title}"),
                                ) { Text(tr("Restore")) }
                            } else {
                                Text(tr("Identities are restored on your computer."), style = MaterialTheme.typography.bodySmall)
                            }
                            TextButton(
                                onClick = { confirmingDismiss = entry },
                                modifier = Modifier.testTag("dismiss-deleted:${entry.title}"),
                            ) { Text(tr("Remove")) }
                        }
                    }
                }
            }
        }
    }
    confirmingDismiss?.let { entry ->
        AlertDialog(
            onDismissRequest = { confirmingDismiss = null },
            title = { Text(tr("Remove from Recently deleted?")) },
            text = { Text(tr("Remove {title} from Recently deleted on all your devices? Signed history remains encrypted in the vault log and backups for sync integrity.", "title" to entry.title)) },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmingDismiss = null
                        session.dismissDeleted(entry)
                    },
                    modifier = Modifier.testTag("confirm-dismiss-deleted"),
                ) { Text(tr("Remove")) }
            },
            dismissButton = {
                TextButton(onClick = { confirmingDismiss = null }) { Text(tr("Keep")) }
            },
        )
    }
    if (confirmingEmpty) {
        AlertDialog(
            onDismissRequest = { confirmingEmpty = false },
            title = { Text(tr("Empty Recently deleted?")) },
            text = {
                Text(
                    if (deleted.size == 1) {
                        tr("Remove all {count} item from Recently deleted on all your devices? Signed history remains encrypted in the vault log and backups for sync integrity.", "count" to deleted.size)
                    } else {
                        tr("Remove all {count} items from Recently deleted on all your devices? Signed history remains encrypted in the vault log and backups for sync integrity.", "count" to deleted.size)
                    },
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmingEmpty = false
                        session.emptyTrash()
                    },
                    modifier = Modifier.testTag("confirm-empty-trash"),
                ) { Text(tr("Empty trash")) }
            },
            dismissButton = {
                TextButton(onClick = { confirmingEmpty = false }) { Text(tr("Keep")) }
            },
        )
    }
}

private fun describeCxfKinds(logins: UInt, notes: UInt, cards: UInt, identities: UInt): String = buildList {
    if (logins > 0u) add(if (logins == 1u) trText("{count} login", "count" to logins) else trText("{count} logins", "count" to logins))
    if (notes > 0u) add(if (notes == 1u) trText("{count} secure note", "count" to notes) else trText("{count} secure notes", "count" to notes))
    if (cards > 0u) add(if (cards == 1u) trText("{count} card", "count" to cards) else trText("{count} cards", "count" to cards))
    if (identities > 0u) add(if (identities == 1u) trText("{count} identity", "count" to identities) else trText("{count} identities", "count" to identities))
}.joinToString(", ")

@Composable
private fun CxfImportScreen(state: UiState, session: VaultSession) {
    BackHandler { session.closeCxfImport() }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            session.previewCxfImport(uri)
        } else {
            session.endFilePicker()
        }
    }
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        TextButton(onClick = session::closeCxfImport, modifier = Modifier.testTag("back")) { Text(tr("‹ Settings")) }
        val preview = state.importPreview
        if (preview == null) {
            Text(
                tr("Choose a FIDO Credential Exchange (CXF 1.0) JSON file exported from another password manager. It is read on this phone and nothing is added until you confirm."),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Button(
                onClick = {
                    session.beginFilePicker()
                    picker.launch(arrayOf("application/json", "text/plain", "application/octet-stream", "*/*"))
                },
                enabled = state.busy == null,
                modifier = Modifier.fillMaxWidth().testTag("choose-cxf-import"),
            ) { Text(tr("Choose FIDO CXF file")) }
        } else {
            val kinds = describeCxfKinds(preview.logins, preview.notes, preview.cards, preview.identities)
            val passkeySuffix = if (preview.passkeys > 0u) {
                if (preview.passkeys == 1u) tr(" · {count} passkey", "count" to preview.passkeys) else tr(" · {count} passkeys", "count" to preview.passkeys)
            } else {
                ""
            }
            val itemsLabel = if (preview.items == 1u) tr("{count} item", "count" to preview.items) else tr("{count} items", "count" to preview.items)
            Card(Modifier.fillMaxWidth().testTag("cxf-import-summary")) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(preview.file, style = MaterialTheme.typography.titleMedium)
                    Text(
                        tr("{items} to add{kinds}{passkeys}", "items" to itemsLabel, "kinds" to (if (kinds.isNotEmpty()) ": $kinds" else ""), "passkeys" to passkeySuffix),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    if (preview.already > 0u) {
                        Text(
                            if (preview.already == 1u) {
                                tr("{count} looks like an item already in your vault (same website and username). They are added all the same.", "count" to preview.already)
                            } else {
                                tr("{count} look like items already in your vault (same website and username). They are added all the same.", "count" to preview.already)
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    if (preview.warnings.isNotEmpty()) {
                        HorizontalDivider()
                        Text(
                            if (preview.warnings.size == 1) {
                                tr("{count} entry was skipped:", "count" to preview.warnings.size)
                            } else {
                                tr("{count} entries were skipped:", "count" to preview.warnings.size)
                            },
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        preview.warnings.take(20).forEach { warning ->
                            Text(
                                tr("Entry {row}: {message}", "row" to warning.row, "message" to warning.message),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (preview.warnings.size > 20) {
                            Text(
                                tr("and {count} more", "count" to (preview.warnings.size - 20)),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
            Text(
                tr("The export holds your secrets unencrypted. After importing, delete the file and empty your phone's trash."),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Button(
                onClick = session::confirmCxfImport,
                enabled = state.busy == null,
                modifier = Modifier.fillMaxWidth().testTag("confirm-cxf-import"),
            ) { Text(tr("Add {items}", "items" to itemsLabel)) }
            OutlinedButton(
                onClick = session::cancelCxfImportPreview,
                enabled = state.busy == null,
                modifier = Modifier.fillMaxWidth().testTag("cancel-cxf-import"),
            ) { Text(tr("Choose another file")) }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun CxfExportScreen(state: UiState, session: VaultSession) {
    BackHandler { session.closeCxfExport() }
    var password by remember { mutableStateOf("") }
    var includePasskeys by remember { mutableStateOf(true) }
    val saver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        session.finishCxfExport(uri)
    }
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        TextButton(onClick = session::closeCxfExport, modifier = Modifier.testTag("back")) { Text(tr("‹ Settings")) }
        Surface(
            shape = MaterialTheme.shapes.medium,
            color = MaterialTheme.colorScheme.errorContainer,
            modifier = Modifier.fillMaxWidth().testTag("cxf-export-warning"),
        ) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    tr("Unencrypted file"),
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                )
                Text(
                    tr("FIDO CXF JSON stores passwords, one-time codes, card numbers, government IDs, custom fields, and passkey private keys without encryption. Move it directly to the other app, then delete the file and empty the trash."),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                )
            }
        }
        Text(
            tr("Exports all live items (excluding Recently deleted) directly from native storage. For encrypted backups with history, use Back up on your computer."),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        val includePasskeysLabel = tr("Include passkey private keys")
        Row(
            Modifier.fillMaxWidth().clickable(enabled = state.busy == null) { includePasskeys = !includePasskeys },
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Checkbox(
                checked = includePasskeys,
                onCheckedChange = { includePasskeys = it },
                enabled = state.busy == null,
                modifier = Modifier.semantics { contentDescription = includePasskeysLabel }.testTag("export-include-passkeys"),
            )
            Text(includePasskeysLabel, style = MaterialTheme.typography.bodyMedium)
        }
        OutlinedTextField(
            value = password,
            onValueChange = { password = it },
            label = { Text(tr("Confirm this phone's password")) },
            singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            enabled = state.busy == null,
            modifier = Modifier.fillMaxWidth().testTag("export-password"),
        )
        state.lastExport?.let { exported ->
            val kinds = describeCxfKinds(exported.logins, exported.notes, exported.cards, exported.identities)
            val passkeyDetail = when {
                exported.passkeys > 0u -> if (exported.passkeys == 1u) tr(" · {count} passkey", "count" to exported.passkeys) else tr(" · {count} passkeys", "count" to exported.passkeys)
                exported.skippedPasskeys > 0u -> if (exported.skippedPasskeys == 1u) tr(" · {count} passkey omitted", "count" to exported.skippedPasskeys) else tr(" · {count} passkeys omitted", "count" to exported.skippedPasskeys)
                else -> ""
            }
            val itemsLabel = if (exported.items == 1u) tr("{count} item", "count" to exported.items) else tr("{count} items", "count" to exported.items)
            Card(Modifier.fillMaxWidth().testTag("cxf-export-summary")) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(tr("Exported as FIDO CXF"), style = MaterialTheme.typography.titleSmall)
                    Text(
                        itemsLabel + (if (kinds.isNotEmpty()) ": $kinds" else "") + passkeyDetail,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
        Button(
            onClick = {
                val entered = password
                session.prepareCxfExport(entered, includePasskeys) { suggestedName ->
                    password = ""
                    saver.launch(suggestedName)
                }
            },
            enabled = password.isNotEmpty() && state.busy == null,
            modifier = Modifier.fillMaxWidth().testTag("start-cxf-export"),
        ) { Text(if (state.lastExport != null) tr("Export another copy") else tr("Choose where to export")) }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun BackupScreen(state: UiState, session: VaultSession) {
    BackHandler { session.closeBackup() }
    var enableKey by remember { mutableStateOf("") }
    var verifyKey by remember { mutableStateOf("") }
    val backupSaver = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        session.finishBackupExport(uri)
    }
    val backupVerifier = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val entered = verifyKey
        verifyKey = ""
        if (uri != null) {
            session.verifyBackupUri(uri, entered)
        } else {
            session.endFilePicker()
        }
    }
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        TextButton(onClick = session::closeBackup, modifier = Modifier.testTag("back")) { Text(tr("‹ Settings")) }
        SectionLabel(tr("Encrypted backup (.osmbackup)"))
        Text(
            tr("Saves every item, full history, held changes, and encrypted file attachments sealed under your vault's recovery key. Your password alone cannot open a backup."),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (!state.recoveryEnabled) {
            Card(Modifier.fillMaxWidth().testTag("backup-enable-card")) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(tr("Enable backups on this phone"), style = MaterialTheme.typography.titleSmall)
                    Text(
                        tr("Enter your vault's printed recovery key once (OSM-RK1-…) to allow this phone to create encrypted backups."),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = enableKey,
                        onValueChange = { enableKey = it },
                        label = { Text(tr("Vault recovery key (OSM-RK1-…)")) },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        enabled = state.busy == null,
                        modifier = Modifier.fillMaxWidth().testTag("backup-enable-recovery-key"),
                    )
                    Button(
                        onClick = {
                            val entered = enableKey
                            session.enableBackupRecovery(entered) { enableKey = "" }
                        },
                        enabled = enableKey.isNotBlank() && state.busy == null,
                        modifier = Modifier.fillMaxWidth().testTag("backup-enable-submit"),
                    ) { Text(tr("Enable backups")) }
                }
            }
        } else {
            state.lastBackupExport?.let { exported ->
                val itemsLabel = if (exported.items == 1u) tr("{count} item", "count" to exported.items) else tr("{count} items", "count" to exported.items)
                val counts = tr(
                    "{items} · {revisions} revisions · {attachments} attachments",
                    "items" to itemsLabel,
                    "revisions" to exported.revisions,
                    "attachments" to exported.attachments,
                )
                val heldNote = if (exported.held > 0u) " · " + tr("{held} held changes", "held" to exported.held) else ""
                Card(Modifier.fillMaxWidth().testTag("osm-backup-export-summary")) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            tr("Encrypted backup saved (v{version})", "version" to exported.formatVersion),
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.osm.good,
                        )
                        Text(
                            counts + heldNote,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
            Button(
                onClick = {
                    session.prepareBackupExport { suggestedName ->
                        backupSaver.launch(suggestedName)
                    }
                },
                enabled = state.busy == null,
                modifier = Modifier.fillMaxWidth().testTag("start-osm-backup"),
            ) { Text(if (state.lastBackupExport != null) tr("Save another backup") else tr("Save encrypted backup")) }
        }

        HorizontalDivider(Modifier.padding(vertical = 4.dp))
        SectionLabel(tr("Verify an existing backup"))
        Text(
            tr("Checks cryptographic signatures, history, and attachments read-only without changing your vault."),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        OutlinedTextField(
            value = verifyKey,
            onValueChange = { verifyKey = it },
            label = { Text(tr("Offline recovery key (optional)")) },
            singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            enabled = state.busy == null,
            modifier = Modifier.fillMaxWidth().testTag("verify-backup-recovery-key"),
        )
        Text(
            tr("Leave blank to verify against this unlocked vault, or enter a printed recovery key (OSM-RK1-…) to test an offline key or another vault's backup."),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        state.lastBackupVerify?.let { verified ->
            val itemsLabel = if (verified.items == 1u) tr("{count} item", "count" to verified.items) else tr("{count} items", "count" to verified.items)
            val counts = tr(
                "{items} · {revisions} revisions · {attachments} attachments",
                "items" to itemsLabel,
                "revisions" to verified.revisions,
                "attachments" to verified.attachments,
            )
            val heldNote = if (verified.held > 0u) " · " + tr("{held} held changes", "held" to verified.held) else ""
            val scopeLine = if (verified.matchesActiveVault) tr("Matches this active vault") else tr("Valid archive for another vault")
            Card(Modifier.fillMaxWidth().testTag("osm-backup-verify-summary")) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        tr("Verified backup · {file} (v{version})", "file" to verified.fileName, "version" to verified.formatVersion),
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.osm.good,
                    )
                    Text(
                        counts + heldNote,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        scopeLine,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
        OutlinedButton(
            onClick = {
                session.beginFilePicker()
                backupVerifier.launch(arrayOf("*/*"))
            },
            enabled = state.busy == null && (state.recoveryEnabled || verifyKey.isNotBlank()),
            modifier = Modifier.fillMaxWidth().testTag("choose-verify-backup"),
        ) { Text(tr("Choose .osmbackup file to verify")) }
        Spacer(Modifier.height(24.dp))
    }
}

data class EditableCustomField(
    val id: Int,
    val name: String,
    val existing: Boolean,
    val value: String = "",
    val showValue: Boolean = false,
)

/**
 * What the editor holds while it is open: a new item, or [detail] as it was
 * read, from [draft] if there is one. A blank password or one-time code
 * secret keeps what the item has. A new item's password is the one made for
 * it, [generated], shown, until the owner types over it.
 */
class EditorFields(detail: ItemDetail?, draft: ItemDraft? = null, generated: String? = null) {
    var kind by mutableStateOf(draft?.kind ?: detail?.kind ?: ItemKind.LOGIN)
    var title by mutableStateOf(draft?.title ?: detail?.title ?: "")
    var username by mutableStateOf(draft?.username ?: detail?.username ?: "")
    var url by mutableStateOf(draft?.url ?: detail?.url ?: "")
    var password by mutableStateOf(draft?.password ?: generated ?: "")
    var showPassword by mutableStateOf(draft == null && generated != null)
    /** The password is one the generator made. */
    var made by mutableStateOf(draft == null && generated != null)
    var generatorOpen by mutableStateOf(false)
    var code by mutableStateOf(draft?.oneTimeCodeSecret?.takeIf { it.isNotEmpty() } ?: "")
    var removeCode by mutableStateOf(draft?.oneTimeCodeSecret == "")
    var notes by mutableStateOf(draft?.notes ?: detail?.notes ?: "")
    var tagsText by mutableStateOf((draft?.tags ?: detail?.tags ?: emptyList()).joinToString(", "))
    var favorite by mutableStateOf(draft?.favorite ?: detail?.favorite ?: false)
    val removedAttachmentIds = mutableStateListOf<String>()
    private var nextCustomFieldId = 0
    val customFields = mutableStateListOf<EditableCustomField>().apply {
        val existingNames = detail?.fields?.toSet().orEmpty()
        val draftFields = draft?.customFields
        if (draftFields != null) {
            for (field in draftFields) {
                add(
                    EditableCustomField(
                        id = nextCustomFieldId++,
                        name = field.name,
                        existing = existingNames.contains(field.name) || field.value == null,
                        value = field.value ?: "",
                    ),
                )
            }
        } else {
            for (name in detail?.fields ?: emptyList()) {
                add(EditableCustomField(id = nextCustomFieldId++, name = name, existing = true))
            }
        }
    }

    fun addCustomField() {
        customFields.add(EditableCustomField(id = nextCustomFieldId++, name = "", existing = false))
    }

    fun updateCustomField(id: Int, update: (EditableCustomField) -> EditableCustomField) {
        val index = customFields.indexOfFirst { it.id == id }
        if (index >= 0) customFields[index] = update(customFields[index])
    }

    fun removeCustomField(id: Int) {
        customFields.removeAll { it.id == id }
    }
    var cardholder by mutableStateOf(draft?.card?.cardholder ?: detail?.card?.cardholder ?: "")
    var number by mutableStateOf(draft?.card?.number ?: "")
    var showNumber by mutableStateOf(false)
    var expiryMonth by mutableStateOf(draft?.card?.expiryMonth ?: detail?.card?.expiryMonth ?: "")
    var expiryYear by mutableStateOf(draft?.card?.expiryYear ?: detail?.card?.expiryYear ?: "")
    var securityCode by mutableStateOf(draft?.card?.securityCode?.takeIf { it.isNotEmpty() } ?: "")
    var removeSecurityCode by mutableStateOf(draft?.card?.securityCode == "")
    /** The brand the owner typed; `null` until then, for the one the number names. */
    var brand by mutableStateOf(draft?.card?.brand)
    var idTitlePrefix by mutableStateOf(draft?.identity?.titlePrefix ?: detail?.identity?.titlePrefix ?: "")
    var idFirstName by mutableStateOf(draft?.identity?.firstName ?: detail?.identity?.firstName ?: "")
    var idMiddleName by mutableStateOf(draft?.identity?.middleName ?: detail?.identity?.middleName ?: "")
    var idLastName by mutableStateOf(draft?.identity?.lastName ?: detail?.identity?.lastName ?: "")
    var idCompany by mutableStateOf(draft?.identity?.company ?: detail?.identity?.company ?: "")
    var idEmail by mutableStateOf(draft?.identity?.email ?: detail?.identity?.email ?: "")
    var idPhone by mutableStateOf(draft?.identity?.phone ?: detail?.identity?.phone ?: "")
    var idAddress1 by mutableStateOf(draft?.identity?.address1 ?: detail?.identity?.address1 ?: "")
    var idAddress2 by mutableStateOf(draft?.identity?.address2 ?: detail?.identity?.address2 ?: "")
    var idAddress3 by mutableStateOf(draft?.identity?.address3 ?: detail?.identity?.address3 ?: "")
    var idCity by mutableStateOf(draft?.identity?.city ?: detail?.identity?.city ?: "")
    var idState by mutableStateOf(draft?.identity?.state ?: detail?.identity?.state ?: "")
    var idPostalCode by mutableStateOf(draft?.identity?.postalCode ?: detail?.identity?.postalCode ?: "")
    var idCountry by mutableStateOf(draft?.identity?.country ?: detail?.identity?.country ?: "")
    var idSsn by mutableStateOf(draft?.identity?.ssn?.takeIf { it.isNotEmpty() } ?: "")
    var removeIdSsn by mutableStateOf(draft?.identity?.ssn == "")
    var idPassport by mutableStateOf(draft?.identity?.passportNumber?.takeIf { it.isNotEmpty() } ?: "")
    var removeIdPassport by mutableStateOf(draft?.identity?.passportNumber == "")
    var idLicense by mutableStateOf(draft?.identity?.licenseNumber?.takeIf { it.isNotEmpty() } ?: "")
    var removeIdLicense by mutableStateOf(draft?.identity?.licenseNumber == "")

    fun draft(): ItemDraft {
        val login = kind == ItemKind.LOGIN
        return ItemDraft(
            title = title,
            kind = kind,
            username = if (login) username else "",
            url = if (login) url else "",
            notes = notes,
            favorite = favorite,
            tags = tagsText.split(',').map { it.trim() }.filter { it.isNotEmpty() },
            password = if (login) password.ifEmpty { null } else null,
            oneTimeCodeSecret = when {
                !login -> null
                removeCode -> ""
                code.isNotBlank() -> code
                else -> null
            },
            // Blank, the number and the code stay as they are.
            card = if (kind == ItemKind.CARD) {
                CardDraft(
                    cardholder = cardholder,
                    expiryMonth = expiryMonth,
                    expiryYear = expiryYear,
                    brand = brand,
                    number = number.ifEmpty { null },
                    securityCode = when {
                        removeSecurityCode -> ""
                        securityCode.isNotBlank() -> securityCode
                        else -> null
                    },
                )
            } else {
                null
            },
            identity = if (kind == ItemKind.IDENTITY) {
                IdentityDraft(
                    titlePrefix = idTitlePrefix,
                    firstName = idFirstName,
                    middleName = idMiddleName,
                    lastName = idLastName,
                    company = idCompany,
                    email = idEmail,
                    phone = idPhone,
                    address1 = idAddress1,
                    address2 = idAddress2,
                    address3 = idAddress3,
                    city = idCity,
                    state = idState,
                    postalCode = idPostalCode,
                    country = idCountry,
                    ssn = when {
                        removeIdSsn -> ""
                        idSsn.isNotBlank() -> idSsn
                        else -> null
                    },
                    passportNumber = when {
                        removeIdPassport -> ""
                        idPassport.isNotBlank() -> idPassport
                        else -> null
                    },
                    licenseNumber = when {
                        removeIdLicense -> ""
                        idLicense.isNotBlank() -> idLicense
                        else -> null
                    },
                )
            } else {
                null
            },
            customFields = customFields
                .filter { it.existing || it.name.isNotBlank() || it.value.isNotEmpty() }
                .map { row ->
                    CustomFieldDraft(
                        name = row.name.trim(),
                        value = row.value.ifEmpty { null },
                    )
                },
        )
    }
}

@Composable
private fun ItemEditor(
    fields: EditorFields,
    detail: ItemDetail?,
    changedElsewhere: List<String>,
    pendingAttachments: List<PendingEditorAttachment>,
    session: VaultSession,
) {
    val context = LocalContext.current
    var scanningTotp by remember { mutableStateOf(false) }
    val hasCamera = remember { context.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY) }
    val askCamera = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) scanningTotp = true else session.tell(trText("Without the camera, paste the secret or otpauth:// URI instead"))
    }
    val attachPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        session.stageEditorAttachment(uri)
    }
    BackHandler {
        if (scanningTotp) scanningTotp = false else session.closeEditor()
    }
    if (scanningTotp) {
        ScanTotpQr(
            onTotpUri = { uri ->
                fields.code = uri
                fields.removeCode = false
                scanningTotp = false
                session.tell(trText("2FA QR code scanned · save to apply"))
            },
            onCancel = { scanningTotp = false },
            onFailed = {
                scanningTotp = false
                session.tell(trText("The camera could not be started · paste the secret instead"))
            },
        )
        return
    }
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (detail != null) {
            Text(
                detail.title,
                style = MaterialTheme.typography.headlineMedium,
                modifier = Modifier.padding(horizontal = 4.dp).semantics { heading() },
            )
        }
        if (changedElsewhere.isNotEmpty()) {
            Column(
                Modifier.fillMaxWidth()
                    .background(MaterialTheme.colorScheme.errorContainer, MaterialTheme.shapes.medium)
                    .padding(16.dp)
                    .semantics { liveRegion = LiveRegionMode.Polite }
                    .testTag("changed-elsewhere"),
            ) {
                Text(
                    tr("Another device changed this item while you edited it"),
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                )
                Text(
                    tr(
                        "It changed its {fields}. What you typed is kept, on top of the item as it is now; nothing is saved until you save.",
                        "fields" to changedElsewhere.joinToString(", "),
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                )
            }
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = fields.kind == ItemKind.LOGIN,
                onClick = { fields.kind = ItemKind.LOGIN },
                label = { Text(tr("Login")) },
                modifier = Modifier.testTag("kind-login"),
            )
            FilterChip(
                selected = fields.kind == ItemKind.SECURE_NOTE,
                onClick = { fields.kind = ItemKind.SECURE_NOTE },
                label = { Text(tr("Secure note")) },
                modifier = Modifier.testTag("kind-note"),
            )
            FilterChip(
                selected = fields.kind == ItemKind.CARD,
                onClick = { fields.kind = ItemKind.CARD },
                label = { Text(tr("Card")) },
                modifier = Modifier.testTag("kind-card"),
            )
            FilterChip(
                selected = fields.kind == ItemKind.IDENTITY,
                onClick = { fields.kind = ItemKind.IDENTITY },
                label = { Text(tr("Identity")) },
                modifier = Modifier.testTag("kind-identity"),
            )
        }
        EditField(fields.title, { fields.title = it }, tr("Title"), "edit-title")
        if (fields.kind == ItemKind.LOGIN) {
            EditField(fields.username, { fields.username = it }, tr("Username"), "edit-username")
            EditField(fields.url, { fields.url = it }, tr("Website"), "edit-url", keyboard = KeyboardType.Uri)
            OutlinedTextField(
                value = fields.password,
                onValueChange = {
                    fields.password = it
                    fields.made = false
                },
                label = { Text(tr("Password")) },
                placeholder = { if (detail?.hasPassword == true) Text(tr("Unchanged")) },
                supportingText = {
                    when {
                        fields.made -> Text(tr("Made for this item with the generator's choice. Type over it, or clear it."), modifier = Modifier.testTag("password-made"))
                        detail?.hasPassword == true -> Text(tr("Left blank, the password stays as it is"))
                    }
                },
                singleLine = true,
                visualTransformation = if (fields.showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                modifier = Modifier.fillMaxWidth().testTag("edit-password"),
            )
            val context = LocalContext.current
            fun generate() {
                fields.password = session.generatePassword()
                fields.made = true
                fields.showPassword = true
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                TextButton(onClick = { fields.showPassword = !fields.showPassword }, modifier = Modifier.testTag("show-password")) {
                    Text(if (fields.showPassword) tr("Hide") else tr("Show"))
                }
                TextButton(onClick = ::generate, modifier = Modifier.testTag("generate")) { Text(tr("Generate")) }
                TextButton(
                    onClick = { fields.generatorOpen = !fields.generatorOpen },
                    modifier = Modifier.testTag("generator-open"),
                ) { Text(if (fields.generatorOpen) tr("Close options") else tr("Options")) }
                TextButton(
                    onClick = {
                        fields.password = ""
                        fields.made = false
                    },
                    enabled = fields.password.isNotEmpty(),
                    modifier = Modifier.testTag("clear-password"),
                ) { Text(tr("Clear")) }
            }
            if (fields.generatorOpen) {
                // Each change makes the password again with it.
                var options by remember { mutableStateOf(Generator.options(context)) }
                GeneratorOptions(options) {
                    Generator.set(context, it)
                    options = it
                    generate()
                }
            }
            OutlinedTextField(
                value = fields.code,
                onValueChange = { fields.code = it },
                label = { Text(tr("One-time code secret")) },
                placeholder = { Text(if (detail?.hasOneTimeCode == true) tr("Unchanged") else tr("Base32 secret or otpauth:// URI (optional)")) },
                supportingText = { if (detail?.hasOneTimeCode == true) Text(tr("Left blank, the one-time code stays as it is")) },
                singleLine = true,
                enabled = !fields.removeCode,
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth().testTag("edit-code"),
            )
            if (hasCamera && !fields.removeCode) {
                TextButton(
                    onClick = {
                        val allowed = ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
                        if (allowed) scanningTotp = true else askCamera.launch(Manifest.permission.CAMERA)
                    },
                    modifier = Modifier.testTag("scan-totp-qr"),
                ) { Text(tr("Scan 2FA QR code")) }
            }
            if (detail?.hasOneTimeCode == true) {
                val removeCodeLabel = tr("Remove the one-time code")
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(
                        checked = fields.removeCode,
                        onCheckedChange = { fields.removeCode = it },
                        modifier = Modifier.semantics { contentDescription = removeCodeLabel }.testTag("remove-code"),
                    )
                    Text(removeCodeLabel)
                }
            }
        }
        if (fields.kind == ItemKind.CARD) CardEditor(fields, detail)
        if (fields.kind == ItemKind.IDENTITY) IdentityEditor(fields, detail)
        CustomFieldsEditor(fields)
        SectionLabel(tr("Attachments"))
        val keptExistingAttachments = detail?.attachments.orEmpty().filter { it.id !in fields.removedAttachmentIds }
        val totalEditorAttachments = keptExistingAttachments.size + pendingAttachments.size
        val editorAttachmentRows = buildList<@Composable () -> Unit> {
            keptExistingAttachments.forEach { attachment ->
                add {
                    val subtitle = buildList {
                        add(formatAttachmentSize(attachment.plaintextSize))
                        if (!attachment.availableLocally && !attachment.pruned) {
                            add(tr("Not on this device yet · sync with a device that holds it"))
                        } else if (attachment.pruned) {
                            add(tr("Removed from older history"))
                        }
                    }.joinToString(" · ")
                    Row(
                        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp).testTag("editor-attachment:${attachment.id}"),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(attachment.filename, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        TextButton(
                            onClick = { fields.removedAttachmentIds.add(attachment.id) },
                            modifier = Modifier.testTag("editor-remove-attachment:${attachment.id}"),
                        ) { Text(tr("Remove")) }
                    }
                }
            }
            pendingAttachments.forEach { attachment ->
                add {
                    Row(
                        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp).testTag("editor-pending-attachment:${attachment.id}"),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(attachment.filename, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(
                                "${formatAttachmentSize(attachment.size)} · ${tr("Attached on save")}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        TextButton(
                            onClick = { session.discardEditorAttachment(attachment.id) },
                            modifier = Modifier.testTag("editor-remove-pending:${attachment.id}"),
                        ) { Text(tr("Remove")) }
                    }
                }
            }
            if (totalEditorAttachments < 16) {
                add {
                    Column(Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 4.dp)) {
                        TextButton(
                            onClick = {
                                session.beginFilePicker()
                                attachPicker.launch(arrayOf("*/*"))
                            },
                            modifier = Modifier.fillMaxWidth().testTag("editor-attach-file"),
                        ) { Text(tr("Attach file")) }
                        if (totalEditorAttachments == 0) {
                            Text(
                                tr("Up to 10 MiB per file · 16 per item"),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                            )
                        }
                    }
                }
            }
        }
        if (editorAttachmentRows.isNotEmpty()) {
            CardRows(editorAttachmentRows)
        }
        EditField(fields.tagsText, { fields.tagsText = it }, tr("Tags (comma-separated)"), "edit-tags")
        OutlinedTextField(
            value = fields.notes,
            onValueChange = { fields.notes = it },
            label = { Text(tr("Notes")) },
            minLines = if (fields.kind == ItemKind.SECURE_NOTE) 6 else 3,
            modifier = Modifier.fillMaxWidth().testTag("edit-notes"),
        )
        Card {
            val favoriteLabel = tr("Favorite")
            Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = fields.favorite,
                    onCheckedChange = { fields.favorite = it },
                    modifier = Modifier.semantics { contentDescription = favoriteLabel }.testTag("edit-favorite"),
                )
                Text(favoriteLabel, style = MaterialTheme.typography.bodyLarge)
            }
        }
        Spacer(Modifier.height(16.dp))
    }
}

/** Extra write-only custom fields editor shared across item kinds. */
@Composable
private fun CustomFieldsEditor(fields: EditorFields) {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(tr("Custom fields"), style = MaterialTheme.typography.titleSmall, modifier = Modifier.semantics { heading() })
        TextButton(
            onClick = { fields.addCustomField() },
            modifier = Modifier.testTag("add-custom-field"),
        ) { Text(tr("+ Add field")) }
    }
    fields.customFields.forEachIndexed { index, row ->
        Card {
            Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (row.existing) {
                    Text(row.name, style = MaterialTheme.typography.titleSmall)
                } else {
                    OutlinedTextField(
                        value = row.name,
                        onValueChange = { next -> fields.updateCustomField(row.id) { it.copy(name = next) } },
                        label = { Text(tr("Field name")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth().testTag("edit-custom-field-name-$index"),
                    )
                }
                OutlinedTextField(
                    value = row.value,
                    onValueChange = { next -> fields.updateCustomField(row.id) { it.copy(value = next) } },
                    label = { Text(if (row.existing) tr("Value (unchanged if blank)") else tr("Value")) },
                    placeholder = { Text(if (row.existing) tr("Unchanged") else tr("Value")) },
                    singleLine = true,
                    visualTransformation = if (row.showValue) VisualTransformation.None else PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth().testTag("edit-custom-field-value-$index"),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { fields.updateCustomField(row.id) { it.copy(showValue = !it.showValue) } }) {
                        Text(if (row.showValue) tr("Hide") else tr("Show"))
                    }
                    TextButton(
                        onClick = { fields.removeCustomField(row.id) },
                        modifier = Modifier.testTag("remove-custom-field-$index"),
                    ) { Text(tr("Remove")) }
                }
            }
        }
    }
}

/** A card's own fields in the editor. */
@Composable
private fun CardEditor(fields: EditorFields, detail: ItemDetail?) {
    val stored = detail?.card
    val check = remember(fields.number) { checkCardNumber(fields.number) }
    EditField(fields.cardholder, { fields.cardholder = it }, tr("Cardholder name"), "edit-cardholder")
    OutlinedTextField(
        value = fields.number,
        onValueChange = { fields.number = it },
        label = { Text(tr("Number")) },
        placeholder = {
            if (stored?.hasNumber == true) {
                Text(stored.numberEnding?.let { tr("Unchanged (•••• {ending})", "ending" to it) } ?: tr("Unchanged"))
            }
        },
        supportingText = { if (stored?.hasNumber == true && fields.number.isEmpty()) Text(tr("Left blank, the number stays as it is")) },
        singleLine = true,
        visualTransformation = if (fields.showNumber) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = if (fields.showNumber) KeyboardType.Number else KeyboardType.NumberPassword),
        modifier = Modifier.fillMaxWidth().testTag("edit-number"),
    )
    if (check.complete && !check.passes) {
        Text(
            tr("This number fails a card number's check: a digit may be mistyped. It is saved as typed."),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.error,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }.testTag("number-check"),
        )
    }
    TextButton(onClick = { fields.showNumber = !fields.showNumber }, modifier = Modifier.testTag("show-number")) {
        Text(if (fields.showNumber) tr("Hide") else tr("Show"))
    }
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        OutlinedTextField(
            value = fields.expiryMonth,
            onValueChange = { fields.expiryMonth = it },
            label = { Text(tr("Expiry month")) },
            placeholder = { Text("MM") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            modifier = Modifier.weight(1f).testTag("edit-expiry-month"),
        )
        OutlinedTextField(
            value = fields.expiryYear,
            onValueChange = { fields.expiryYear = it },
            label = { Text(tr("Expiry year")) },
            placeholder = { Text("YYYY") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            modifier = Modifier.weight(1f).testTag("edit-expiry-year"),
        )
    }
    OutlinedTextField(
        value = fields.securityCode,
        onValueChange = { fields.securityCode = it },
        label = { Text(tr("Security code")) },
        placeholder = { if (stored?.hasSecurityCode == true) Text(tr("Unchanged")) },
        supportingText = { if (stored?.hasSecurityCode == true) Text(tr("Left blank, the security code stays as it is")) },
        singleLine = true,
        enabled = !fields.removeSecurityCode,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
        modifier = Modifier.fillMaxWidth().testTag("edit-security-code"),
    )
    if (stored?.hasSecurityCode == true) {
        val removeSecurityCodeLabel = tr("Remove the security code")
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(
                checked = fields.removeSecurityCode,
                onCheckedChange = { fields.removeSecurityCode = it },
                modifier = Modifier.semantics { contentDescription = removeSecurityCodeLabel }.testTag("remove-security-code"),
            )
            Text(removeSecurityCodeLabel)
        }
    }
    // Untouched, the brand is the one a new number names, or else the stored one.
    EditField(
        fields.brand ?: if (fields.number.isNotEmpty()) check.brand.orEmpty() else stored?.brand.orEmpty(),
        { fields.brand = it },
        tr("Brand"),
        "edit-brand",
    )
}

/** An identity's own structured fields in the editor. */
@Composable
private fun IdentityEditor(fields: EditorFields, detail: ItemDetail?) {
    val stored = detail?.identity
    EditField(fields.idTitlePrefix, { fields.idTitlePrefix = it }, tr("Prefix (Mr / Ms / Dr)"), "edit-id-prefix")
    EditField(fields.idFirstName, { fields.idFirstName = it }, tr("First name"), "edit-id-first-name")
    EditField(fields.idMiddleName, { fields.idMiddleName = it }, tr("Middle name"), "edit-id-middle-name")
    EditField(fields.idLastName, { fields.idLastName = it }, tr("Last name"), "edit-id-last-name")
    EditField(fields.idCompany, { fields.idCompany = it }, tr("Company"), "edit-id-company")
    EditField(fields.idEmail, { fields.idEmail = it }, tr("Email"), "edit-id-email", keyboard = KeyboardType.Email)
    EditField(fields.idPhone, { fields.idPhone = it }, tr("Phone"), "edit-id-phone", keyboard = KeyboardType.Phone)
    EditField(fields.idAddress1, { fields.idAddress1 = it }, tr("Address line 1"), "edit-id-address1")
    EditField(fields.idAddress2, { fields.idAddress2 = it }, tr("Address line 2"), "edit-id-address2")
    EditField(fields.idAddress3, { fields.idAddress3 = it }, tr("Address line 3"), "edit-id-address3")
    EditField(fields.idCity, { fields.idCity = it }, tr("City"), "edit-id-city")
    EditField(fields.idState, { fields.idState = it }, tr("State or province"), "edit-id-state")
    EditField(fields.idPostalCode, { fields.idPostalCode = it }, tr("Postal code"), "edit-id-postal")
    EditField(fields.idCountry, { fields.idCountry = it }, tr("Country"), "edit-id-country")
    IdentitySecretField(
        value = fields.idSsn,
        onChange = { fields.idSsn = it },
        label = tr("Social security number"),
        hasStored = stored?.hasSsn == true,
        removing = fields.removeIdSsn,
        onRemovingChange = { fields.removeIdSsn = it },
        fieldTag = "edit-id-ssn",
        removeTag = "remove-id-ssn",
    )
    IdentitySecretField(
        value = fields.idPassport,
        onChange = { fields.idPassport = it },
        label = tr("Passport number"),
        hasStored = stored?.hasPassportNumber == true,
        removing = fields.removeIdPassport,
        onRemovingChange = { fields.removeIdPassport = it },
        fieldTag = "edit-id-passport",
        removeTag = "remove-id-passport",
    )
    IdentitySecretField(
        value = fields.idLicense,
        onChange = { fields.idLicense = it },
        label = tr("License number"),
        hasStored = stored?.hasLicenseNumber == true,
        removing = fields.removeIdLicense,
        onRemovingChange = { fields.removeIdLicense = it },
        fieldTag = "edit-id-license",
        removeTag = "remove-id-license",
    )
}

@Composable
private fun IdentitySecretField(
    value: String,
    onChange: (String) -> Unit,
    label: String,
    hasStored: Boolean,
    removing: Boolean,
    onRemovingChange: (Boolean) -> Unit,
    fieldTag: String,
    removeTag: String,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        placeholder = { if (hasStored) Text(tr("Unchanged")) },
        supportingText = { if (hasStored) Text(tr("Left blank, the stored value stays as it is")) },
        singleLine = true,
        enabled = !removing,
        visualTransformation = PasswordVisualTransformation(),
        modifier = Modifier.fillMaxWidth().testTag(fieldTag),
    )
    if (hasStored) {
        val removeLabel = tr("Remove {label}", "label" to label)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(
                checked = removing,
                onCheckedChange = onRemovingChange,
                modifier = Modifier.semantics { contentDescription = removeLabel }.testTag(removeTag),
            )
            Text(removeLabel)
        }
    }
}

@Composable
private fun EditField(value: String, onChange: (String) -> Unit, label: String, tag: String, keyboard: KeyboardType = KeyboardType.Text) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = keyboard),
        modifier = Modifier.fillMaxWidth().testTag(tag),
    )
}

private fun formatTotp(code: String): String {
    val mid = code.length / 2
    return if (code.length >= 6) "${code.substring(0, mid)} ${code.substring(mid)}" else code
}

/** Shows the live ephemeral TOTP code and countdown without ever reading the Base32 secret into UI state. */
@Composable
private fun OneTimeCodeField(id: String, revision: String, session: VaultSession) {
    var live by remember(id, revision) { mutableStateOf<OneTimeCode?>(null) }
    var remaining by remember(id, revision) { mutableIntStateOf(0) }
    var expiresAt by remember(id, revision) { mutableStateOf(0L) }
    var fetchCount by remember(id, revision) { mutableIntStateOf(0) }

    LaunchedEffect(id, revision, fetchCount) {
        session.oneTimeCodeWithTtl(id) { fetched ->
            live = fetched
            if (fetched != null) {
                val secs = fetched.remainingSeconds.toInt().coerceAtLeast(1)
                remaining = secs
                expiresAt = SystemClock.elapsedRealtime() + secs * 1_000L
            } else {
                remaining = 0
                expiresAt = 0L
            }
        }
    }
    LaunchedEffect(id, revision, expiresAt) {
        if (expiresAt <= 0L) return@LaunchedEffect
        while (true) {
            val left = ((expiresAt - SystemClock.elapsedRealtime() + 999L) / 1_000L).toInt()
            if (left <= 0) {
                fetchCount++
                break
            }
            remaining = left
            delay(500L)
        }
    }

    val current = live
    val period = current?.period?.toInt()?.coerceAtLeast(1) ?: 30
    val progress = (remaining.toFloat() / period.toFloat()).coerceIn(0f, 1f)
    Card {
        Column(Modifier.fillMaxWidth().padding(start = 16.dp, top = 12.dp, bottom = 12.dp, end = 8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(tr("One-time code"), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(
                            current?.let { formatTotp(it.code) } ?: "••• •••",
                            style = MaterialTheme.typography.titleLarge,
                            fontFamily = MaterialTheme.osm.mono,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.testTag("detail-totp-code"),
                        )
                        if (current != null) {
                            Text(
                                tr("{seconds}s", "seconds" to remaining),
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = MaterialTheme.osm.mono,
                                color = if (remaining <= 5) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.testTag("detail-totp-remaining"),
                            )
                        }
                    }
                }
                TextButton(onClick = { session.copyOneTimeCode(id) }, modifier = Modifier.testTag("copy-code")) { Text(tr("Copy")) }
            }
            if (current != null) {
                LinearProgressIndicator(
                    progress = { progress },
                    color = if (remaining <= 5) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
                    modifier = Modifier.fillMaxWidth().padding(end = 8.dp).clearAndSetSemantics { },
                )
            }
        }
    }
}

@Composable
private fun SyncLine(sync: SyncStatus?, session: VaultSession) {
    val dotColor = when (sync?.state) {
        null, SyncState.OFFLINE -> MaterialTheme.colorScheme.onSurfaceVariant
        SyncState.SYNCING -> MaterialTheme.colorScheme.primary
        SyncState.REMOVED, SyncState.ERROR -> MaterialTheme.colorScheme.error
        else -> if (sync.lastSyncedAt != null) MaterialTheme.osm.good else MaterialTheme.colorScheme.onSurfaceVariant
    }
    val text = when (sync?.state) {
        null, SyncState.OFFLINE -> tr("Offline")
        SyncState.SYNCING -> tr("Syncing…")
        SyncState.REMOVED -> tr("Removed from the vault")
        SyncState.ERROR -> tr("Last sync failed") + (sync.message?.let { " · $it" } ?: "")
        else -> sync.lastSyncedAt?.let {
            tr("Synced {when}", "when" to DateUtils.getRelativeTimeSpanString(it.toLong() * 1000).toString().lowercase())
        } ?: tr("Not synced yet")
    }
    val members = sync?.members?.toInt() ?: 0
    val membersSuffix = when {
        members <= 0 -> ""
        members == 1 -> tr(" · {count} other device", "count" to members)
        else -> tr(" · {count} other devices", "count" to members)
    }
    Row(
        Modifier.fillMaxWidth().padding(vertical = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        StatusDot(dotColor)
        Text(
            text + membersSuffix,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f).testTag("sync"),
        )
        TextButton(onClick = session::syncNow) { Text(tr("Sync now")) }
    }
}

/** Track 1 remote browser pairing (`OSM-BROWSER1-` + 6-digit SAS) and revocation screen. */
@Composable
private fun RemoteBrowsersScreen(state: UiState, session: VaultSession) {
    BackHandler(onBack = session::closeRemoteBrowsers)
    var wsUrl by remember(state.relayWsUrl) { mutableStateOf(state.relayWsUrl) }
    var deviceLabel by remember { mutableStateOf(android.os.Build.MODEL ?: "Android") }
    var confirmingRemove by remember { mutableStateOf<PairedBrowserInfo?>(null) }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        TextButton(onClick = session::closeRemoteBrowsers, modifier = Modifier.testTag("back")) { Text(tr("‹ Settings")) }
        Text(
            tr("Pair a browser extension on another computer over your relay so it can ask this phone to fill logins, cards, identities, or passkeys. The browser never receives your vault or item list."),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        val prompt = state.browserPairPrompt
        val start = state.browserPairStart
        if (prompt != null) {
            Surface(
                shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.tertiaryContainer,
                border = BorderStroke(1.dp, MaterialTheme.osm.warnBorder),
                modifier = Modifier.fillMaxWidth().testTag("browser-pair-sas-card"),
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        tr("Compare this code in your browser"),
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onTertiaryContainer,
                    )
                    val formattedSas = if (prompt.sas.length == 6) "${prompt.sas.substring(0, 3)} ${prompt.sas.substring(3)}" else prompt.sas
                    Text(
                        formattedSas,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 28.sp,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onTertiaryContainer,
                        modifier = Modifier.testTag("browser-pair-sas"),
                    )
                    Text(
                        tr("{label} ({kind}) wants to pair with this phone.", "label" to prompt.label, "kind" to prompt.browserKind),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onTertiaryContainer,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Button(
                            onClick = { session.confirmBrowserPairing(true) },
                            enabled = state.busy == null,
                            modifier = Modifier.weight(1f).testTag("browser-pair-approve"),
                        ) { Text(tr("Approve")) }
                        OutlinedButton(
                            onClick = { session.confirmBrowserPairing(false) },
                            enabled = state.busy == null,
                            modifier = Modifier.weight(1f).testTag("browser-pair-decline"),
                        ) { Text(tr("Decline")) }
                    }
                }
            }
        } else if (start != null) {
            Card {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(tr("Paste this code in your browser extension's Options"), style = MaterialTheme.typography.titleSmall)
                    Text(
                        start.linkCode,
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.testTag("browser-pair-code"),
                    )
                    Text(
                        tr("Waiting for your browser to connect…"),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Button(
                            onClick = { session.copyBrowserPairCode(start.linkCode) },
                            modifier = Modifier.weight(1f).testTag("browser-pair-copy"),
                        ) { Text(tr("Copy code")) }
                        OutlinedButton(
                            onClick = session::cancelBrowserPairing,
                            modifier = Modifier.weight(1f).testTag("browser-pair-cancel"),
                        ) { Text(tr("Cancel")) }
                    }
                }
            }
        } else {
            Card {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = wsUrl,
                        onValueChange = { wsUrl = it },
                        label = { Text(tr("Relay WebSocket URL")) },
                        placeholder = { Text("wss://relay.example/osm-relay") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth().testTag("remote-relay-ws-url"),
                    )
                    OutlinedTextField(
                        value = deviceLabel,
                        onValueChange = { deviceLabel = it },
                        label = { Text(tr("Name for this phone")) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth().testTag("remote-device-label"),
                    )
                    Button(
                        onClick = { session.startBrowserPairing(wsUrl, deviceLabel) },
                        enabled = wsUrl.isNotBlank() && state.busy == null,
                        modifier = Modifier.fillMaxWidth().testTag("browser-pair-start"),
                    ) { Text(tr("Pair a browser")) }
                }
            }
        }

        SectionLabel(tr("Paired browsers"))
        if (state.pairedBrowsers.isEmpty()) {
            Text(
                tr("No remote browsers paired yet."),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        } else {
            CardRows(
                state.pairedBrowsers.map { browser ->
                    {
                        SettingRow(
                            title = browser.label,
                            help = "${browser.browserKind} · ${browser.pinHex.take(12)}",
                            modifier = Modifier.testTag("paired-browser:${browser.pinHex.take(12)}"),
                        ) {
                            TextButton(onClick = { confirmingRemove = browser }) { Text(tr("Remove")) }
                        }
                    }
                },
            )
        }
        Spacer(Modifier.height(24.dp))
    }

    confirmingRemove?.let { target ->
        AlertDialog(
            onDismissRequest = { confirmingRemove = null },
            title = { Text(tr("Remove remote browser?")) },
            text = { Text(tr("Remove {label}? It will no longer be able to request fills from this phone.", "label" to target.label)) },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmingRemove = null
                        session.removePairedBrowser(target.pinHex)
                    },
                ) { Text(tr("Remove")) }
            },
            dismissButton = {
                TextButton(onClick = { confirmingRemove = null }) { Text(tr("Cancel")) }
            },
        )
    }
}

/** Approval dialog shown when a paired Track 1 remote browser asks to fill a page. */
@Composable
private fun RemoteBrowserRequestDialog(
    request: RemoteBrowserRequest,
    vaultName: String?,
    vaultColor: String?,
    session: VaultSession,
) {
    var signupTitle by remember(request.requestId) { mutableStateOf(request.origin.removePrefix("https://")) }
    var signupUsername by remember(request.requestId) { mutableStateOf("") }
    var generatedPassword by remember(request.requestId) {
        mutableStateOf(if (request.kind == RemoteBrowserKind.SIGNUP) session.generatePassword() else "")
    }
    var verifyPassword by remember(request.requestId) { mutableStateOf("") }
    var userVerified by remember(request.requestId) { mutableStateOf(!request.userVerificationRequired) }
    val browserName = request.browserLabel.ifBlank { request.browser }

    AlertDialog(
        onDismissRequest = { session.denyRemoteBrowserRequest(request.requestId) },
        title = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    when (request.kind) {
                        RemoteBrowserKind.LOGIN -> tr("Remote login request")
                        RemoteBrowserKind.SIGNUP -> tr("Remote password request")
                        RemoteBrowserKind.CARD -> tr("Remote card request")
                        RemoteBrowserKind.IDENTITY -> tr("Remote identity request")
                        RemoteBrowserKind.PASSKEY_CREATE -> tr("Remote passkey creation")
                        RemoteBrowserKind.PASSKEY_GET -> tr("Remote passkey sign-in")
                    },
                )
                if (!vaultName.isNullOrBlank()) {
                    VaultBadge(vaultName, vaultColor ?: "cobalt")
                }
            }
        },
        text = {
            Column(
                Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    tr("From {browser} ({kind})", "browser" to browserName, "kind" to request.browser),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    request.origin,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.testTag("remote-request-origin"),
                )
                when (request.kind) {
                    RemoteBrowserKind.LOGIN -> {
                        if (request.logins.isEmpty()) {
                            Text(tr("No matching login saved for this exact site."), style = MaterialTheme.typography.bodyMedium)
                        } else {
                            request.logins.forEach { item ->
                                OutlinedButton(
                                    onClick = { session.approveRemoteLogin(request.requestId, item.id) },
                                    modifier = Modifier.fillMaxWidth().testTag("remote-approve:${item.id}"),
                                ) {
                                    Column(Modifier.fillMaxWidth()) {
                                        Text(item.title, fontWeight = FontWeight.SemiBold)
                                        if (item.username.isNotEmpty()) {
                                            Text(item.username, style = MaterialTheme.typography.bodySmall)
                                        }
                                    }
                                }
                            }
                        }
                    }
                    RemoteBrowserKind.SIGNUP -> {
                        if (request.hasCurrentPassword && request.logins.isNotEmpty()) {
                            Text(tr("Fill existing login or update its password:"), style = MaterialTheme.typography.labelMedium)
                            request.logins.forEach { item ->
                                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedButton(
                                        onClick = { session.approveRemoteLogin(request.requestId, item.id) },
                                        modifier = Modifier.weight(1f),
                                    ) { Text(item.title, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                                    Button(
                                        onClick = {
                                            val pw = generatedPassword.ifEmpty { session.generatePassword() }
                                            session.approveRemoteUpdatePassword(request.requestId, item.id, pw)
                                        },
                                        modifier = Modifier.weight(1f),
                                    ) { Text(tr("Update password")) }
                                }
                            }
                        }
                        OutlinedTextField(
                            value = signupTitle,
                            onValueChange = { signupTitle = it },
                            label = { Text(tr("Title")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = signupUsername,
                            onValueChange = { signupUsername = it },
                            label = { Text(tr("Username")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Button(
                            onClick = {
                                val pw = generatedPassword.ifEmpty { session.generatePassword() }
                                session.approveRemoteNewLogin(request.requestId, signupTitle.trim().ifEmpty { request.origin }, signupUsername.trim(), pw)
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text(tr("Save & fill strong password")) }
                    }
                    RemoteBrowserKind.CARD -> {
                        if (request.cards.isEmpty()) {
                            Text(tr("No cards saved in your vault."), style = MaterialTheme.typography.bodyMedium)
                        } else {
                            request.cards.forEach { card ->
                                OutlinedButton(
                                    onClick = { session.approveRemoteCard(request.requestId, card.id) },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text("${card.title} · ${cardLine(card.brand, card.cardEnding)}")
                                }
                            }
                        }
                    }
                    RemoteBrowserKind.IDENTITY -> {
                        if (request.identities.isEmpty()) {
                            Text(tr("No identities saved in your vault."), style = MaterialTheme.typography.bodyMedium)
                        } else {
                            request.identities.forEach { identity ->
                                OutlinedButton(
                                    onClick = { session.approveRemoteIdentity(request.requestId, identity.id) },
                                    modifier = Modifier.fillMaxWidth(),
                                ) { Text(identity.title) }
                            }
                        }
                    }
                    RemoteBrowserKind.PASSKEY_CREATE, RemoteBrowserKind.PASSKEY_GET -> {
                        request.rpId?.let { rp ->
                            Text(tr("Site: {rp}", "rp" to rp), style = MaterialTheme.typography.bodySmall)
                        }
                        if (!userVerified) {
                            Text(
                                tr("This site requires verifying it is you. Enter this phone's vault password to verify."),
                                style = MaterialTheme.typography.bodySmall,
                            )
                            OutlinedTextField(
                                value = verifyPassword,
                                onValueChange = { verifyPassword = it },
                                label = { Text(tr("Vault password")) },
                                visualTransformation = PasswordVisualTransformation(),
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Button(
                                onClick = {
                                    val candidate = verifyPassword
                                    verifyPassword = ""
                                    session.verifyVaultPassword(candidate) { ok -> if (ok) userVerified = true }
                                },
                                enabled = verifyPassword.isNotEmpty(),
                                modifier = Modifier.fillMaxWidth(),
                            ) { Text(tr("Verify")) }
                        } else if (request.kind == RemoteBrowserKind.PASSKEY_CREATE) {
                            Button(
                                onClick = { session.approveRemotePasskeyCreate(request.requestId, null, request.userVerificationRequired) },
                                modifier = Modifier.fillMaxWidth(),
                            ) { Text(tr("Save new passkey")) }
                            request.logins.forEach { item ->
                                OutlinedButton(
                                    onClick = { session.approveRemotePasskeyCreate(request.requestId, item.id, request.userVerificationRequired) },
                                    modifier = Modifier.fillMaxWidth(),
                                ) { Text(tr("Add to {title}", "title" to item.title)) }
                            }
                        } else {
                            if (request.passkeys.isEmpty()) {
                                Text(tr("No matching passkey for this site."), style = MaterialTheme.typography.bodyMedium)
                            } else {
                                request.passkeys.forEach { pk ->
                                    OutlinedButton(
                                        onClick = { session.approveRemotePasskeyGet(request.requestId, pk.itemId, pk.credentialId, request.userVerificationRequired) },
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Column(Modifier.fillMaxWidth()) {
                                            Text(pk.title, fontWeight = FontWeight.SemiBold)
                                            if (pk.userName.isNotEmpty()) Text(pk.userName, style = MaterialTheme.typography.bodySmall)
                                        }
                                    }
                                }
                            }
                        }
                        TextButton(
                            onClick = { session.useBrowserRemotePasskey(request.requestId) },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text(tr("Use browser's passkey")) }
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(
                onClick = { session.denyRemoteBrowserRequest(request.requestId) },
                modifier = Modifier.testTag("remote-deny"),
            ) { Text(tr("Deny")) }
        },
    )
}

/** Compact horizontal vault switcher strip shown when 2+ vaults are configured. */
@Composable
private fun VaultSwitcherStrip(
    slots: List<VaultSlotUi>,
    onSelect: (VaultSlotUi) -> Unit,
    onManage: (VaultSlotUi) -> Unit,
    onAdd: () -> Unit,
) {
    val active = slots.firstOrNull { it.active }
    Row(
        Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 6.dp)
            .testTag("vault-switcher"),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        slots.forEach { slot ->
            val label = when (slot.screen) {
                Screen.UNLOCKED -> "${slot.name} (${slot.itemCount ?: 0})"
                Screen.LOCKED -> "${slot.name} · ${tr("Locked")}"
                Screen.NO_VAULT, Screen.JOINING -> "${slot.name} · ${tr("Setup")}"
                else -> slot.name
            }
            FilterChip(
                selected = slot.active,
                onClick = { if (slot.active) onManage(slot) else onSelect(slot) },
                leadingIcon = { VaultDot(slot.badgeColor, size = 8.dp) },
                label = { Text(label, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                modifier = Modifier.testTag("vault-chip:${slot.slotId}"),
            )
        }
        if (slots.size < 8) {
            OutlinedButton(
                onClick = onAdd,
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                modifier = Modifier.testTag("add-vault-chip"),
            ) { Text("+ ${tr("Add vault")}") }
        }
        if (active != null) {
            TextButton(
                onClick = { onManage(active) },
                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                modifier = Modifier.testTag("manage-active-vault"),
            ) { Text(tr("Manage")) }
        }
    }
}

@Composable
private fun ColorPaletteRow(selected: String, onSelect: (String) -> Unit) {
    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
        VAULT_BADGE_COLOR_KEYS.forEach { key ->
            val dot = vaultBadgeDotColor(key)
            val isSelected = selected == key
            Box(
                Modifier
                    .size(28.dp)
                    .clip(CircleShape)
                    .background(if (isSelected) dot.copy(alpha = 0.25f) else Color.Transparent)
                    .clickable { onSelect(key) }
                    .testTag("vault-color:$key"),
                contentAlignment = Alignment.Center,
            ) {
                Box(Modifier.size(if (isSelected) 18.dp else 14.dp).background(dot, CircleShape))
            }
        }
    }
}

@Composable
private fun AddVaultDialog(
    existingCount: Int,
    onDismiss: () -> Unit,
    onCreate: (String, String) -> Unit,
) {
    var name by remember { mutableStateOf("") }
    var color by remember { mutableStateOf(VAULT_BADGE_COLOR_KEYS[existingCount % VAULT_BADGE_COLOR_KEYS.size]) }
    val trimmed = name.trim()
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(tr("Add vault")) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    tr("Each vault has its own encrypted file, password, and synced devices. After creating a slot, scan or paste an invitation from your computer to join it."),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = name,
                    onValueChange = { if (it.length <= 64) name = it },
                    label = { Text(tr("Vault name")) },
                    placeholder = { Text(tr("e.g. Work, Finance, Family")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().testTag("vault-name-input"),
                )
                Text(tr("Badge color"), style = MaterialTheme.typography.labelMedium)
                ColorPaletteRow(selected = color, onSelect = { color = it })
            }
        },
        confirmButton = {
            Button(
                onClick = { onCreate(trimmed, color) },
                enabled = trimmed.isNotEmpty(),
                modifier = Modifier.testTag("confirm-add-vault"),
            ) { Text(tr("Create slot")) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(tr("Cancel")) }
        },
    )
}

@Composable
private fun ManageVaultDialog(
    slot: VaultSlotUi,
    canRemove: Boolean,
    onDismiss: () -> Unit,
    onSave: (String, String) -> Unit,
    onLock: () -> Unit,
    onRemove: () -> Unit,
) {
    var name by remember(slot.slotId) { mutableStateOf(slot.name) }
    var color by remember(slot.slotId) { mutableStateOf(slot.badgeColor) }
    var confirmingRemove by remember(slot.slotId) { mutableStateOf(false) }
    val trimmed = name.trim()
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(tr("Manage vault")) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { if (it.length <= 64) name = it },
                    label = { Text(tr("Vault name")) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth().testTag("manage-vault-name"),
                )
                Text(tr("Badge color"), style = MaterialTheme.typography.labelMedium)
                ColorPaletteRow(selected = color, onSelect = { color = it })
                if (slot.screen == Screen.UNLOCKED) {
                    OutlinedButton(
                        onClick = onLock,
                        modifier = Modifier.fillMaxWidth().testTag("lock-this-vault"),
                    ) { Text(tr("Lock this vault")) }
                }
                HorizontalDivider()
                if (!canRemove) {
                    Text(
                        tr("At least one vault must remain on this phone."),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else if (!confirmingRemove) {
                    OutlinedButton(
                        onClick = { confirmingRemove = true },
                        modifier = Modifier.fillMaxWidth().testTag("remove-vault"),
                    ) { Text(tr("Remove vault"), color = MaterialTheme.colorScheme.error) }
                } else {
                    Text(
                        tr("Remove “{name}” from this phone? Your other synced devices keep their own copies.", "name" to slot.name),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = { confirmingRemove = false }, modifier = Modifier.weight(1f)) { Text(tr("Cancel")) }
                        Button(
                            onClick = onRemove,
                            modifier = Modifier.weight(1f).testTag("confirm-remove-vault"),
                        ) { Text(tr("Remove")) }
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onSave(trimmed, color) },
                enabled = trimmed.isNotEmpty(),
                modifier = Modifier.testTag("save-vault-changes"),
            ) { Text(tr("Save")) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(tr("Cancel")) }
        },
    )
}

@Composable
private fun TransferItemDialog(
    detail: ItemDetail,
    sourceSlotId: String,
    slots: List<VaultSlotUi>,
    onDismiss: () -> Unit,
    onConfirm: (String, Boolean) -> Unit,
) {
    val others = slots.filter { it.slotId != sourceSlotId }
    val unlocked = others.filter { it.screen == Screen.UNLOCKED }
    var moveItem by remember(detail.id) { mutableStateOf(false) }
    var destSlotId by remember(detail.id) { mutableStateOf(unlocked.firstOrNull()?.slotId ?: "") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(tr("Move or copy item")) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    tr("Secrets and encrypted attachments are re-encrypted directly inside the native vault for the destination vault."),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = !moveItem,
                        onClick = { moveItem = false },
                        label = { Text(tr("Copy")) },
                        modifier = Modifier.weight(1f).testTag("transfer-mode-copy"),
                    )
                    FilterChip(
                        selected = moveItem,
                        onClick = { moveItem = true },
                        label = { Text(tr("Move")) },
                        modifier = Modifier.weight(1f).testTag("transfer-mode-move"),
                    )
                }
                Text(tr("Destination vault"), style = MaterialTheme.typography.labelMedium)
                others.forEach { slot ->
                    val ready = slot.screen == Screen.UNLOCKED
                    FilterChip(
                        selected = destSlotId == slot.slotId,
                        onClick = { if (ready) destSlotId = slot.slotId },
                        enabled = ready,
                        leadingIcon = { VaultDot(slot.badgeColor, size = 8.dp) },
                        label = {
                            Text(
                                if (ready) slot.name else "${slot.name} · ${tr("Locked")}",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                        modifier = Modifier.fillMaxWidth().testTag("transfer-dest:${slot.slotId}"),
                    )
                }
                if (unlocked.isEmpty()) {
                    Text(
                        tr("Unlock another vault first to copy or move this item into it."),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onConfirm(destSlotId, moveItem) },
                enabled = destSlotId.isNotEmpty(),
                modifier = Modifier.testTag("confirm-transfer-item"),
            ) { Text(if (moveItem) tr("Move item") else tr("Copy item")) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(tr("Cancel")) }
        },
    )
}
