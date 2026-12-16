// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app

import android.content.Context
import android.net.Uri
import android.os.PowerManager
import android.os.SystemClock
import android.provider.OpenableColumns
import androidx.compose.runtime.Composable
import androidx.compose.runtime.State
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import java.io.File
import java.io.RandomAccessFile
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.completeWith
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.opensecretmanager.app.autofill.EarlierAppLogins
import org.opensecretmanager.app.autofill.OtherFieldService
import org.opensecretmanager.app.autofill.PendingSave
import org.opensecretmanager.vault.Asks
import org.opensecretmanager.vault.AttachmentSummary
import org.opensecretmanager.vault.BackupExportSummary
import org.opensecretmanager.vault.BackupVerificationSummary
import org.opensecretmanager.vault.BreachCheckReport
import org.opensecretmanager.vault.BrowserPairingPrompt
import org.opensecretmanager.vault.BrowserPairingStart
import org.opensecretmanager.vault.CardFill
import org.opensecretmanager.vault.CxfExportSummary
import org.opensecretmanager.vault.CxfImportSummary
import org.opensecretmanager.vault.DeletedEntry
import org.opensecretmanager.vault.AndroidKeystore
import org.opensecretmanager.vault.Device
import org.opensecretmanager.vault.DeviceState
import org.opensecretmanager.vault.Filled
import org.opensecretmanager.vault.HistoryEntry
import org.opensecretmanager.vault.IdentityFill
import org.opensecretmanager.vault.ItemDetail
import org.opensecretmanager.vault.PasskeyCaller
import org.opensecretmanager.vault.PasskeyDetail
import org.opensecretmanager.vault.PasskeySignIn
import org.opensecretmanager.vault.ItemDraft
import org.opensecretmanager.vault.ItemSummary
import org.opensecretmanager.vault.MobileException
import org.opensecretmanager.vault.Offer
import org.opensecretmanager.vault.OneTimeCode
import org.opensecretmanager.vault.PairedBrowserInfo
import org.opensecretmanager.vault.RemoteBrowserRequest
import org.opensecretmanager.vault.Requester
import org.opensecretmanager.vault.SaveCandidate
import org.opensecretmanager.vault.SyncStatus
import org.opensecretmanager.vault.VaultSlotInfo
import org.opensecretmanager.vault.copyOrMoveItemBetweenDevices
import org.opensecretmanager.vault.createVaultSlot
import org.opensecretmanager.vault.listVaultSlots
import org.opensecretmanager.vault.removeVaultSlot
import org.opensecretmanager.vault.renameVaultSlot

/** What the app shows. */
enum class Screen { OPENING, NO_VAULT, JOINING, LOCKED, UNLOCKED, REMOVED, UNREADABLE }

/** Non-secret display state for one configured vault slot on this phone. */
data class VaultSlotUi(
    val slotId: String,
    val name: String,
    val badgeColor: String,
    val order: UInt,
    val screen: Screen,
    val active: Boolean,
    val itemCount: Int?,
)

/** One autofill/credential candidate attributed to the unlocked vault slot that holds it. */
data class AttributedItem(
    val slotId: String,
    val vaultName: String,
    val badgeColor: String,
    val item: ItemSummary,
)

/** Unified autofill offer aggregated across all simultaneously unlocked vaults. */
data class AttributedOffer(
    val logins: List<AttributedItem>,
    val suggested: List<AttributedItem>,
    val lockedVaultCount: Int,
)

/** Save-update candidate attributed to its unlocked vault slot. */
data class AttributedSaveCandidate(
    val slotId: String,
    val vaultName: String,
    val badgeColor: String,
    val candidate: SaveCandidate,
)

data class UiState(
    val screen: Screen = Screen.OPENING,
    /** Configured vault workspaces on this phone, in display order (ADR-0005). */
    val slots: List<VaultSlotUi> = emptyList(),
    /** Currently viewed vault slot ID. */
    val activeSlotId: String = BiometricUnlock.DEFAULT_SLOT_ID,
    /** Number of simultaneously unlocked vault slots on this phone. */
    val unlockedSlotCount: Int = 0,
    val items: List<ItemSummary> = emptyList(),
    /** What each login that needs attention is told, by id; cleared where the list is, and kept nowhere else. */
    val attention: Map<String, List<String>> = emptyMap(),
    val detail: ItemDetail? = null,
    val sync: SyncStatus? = null,
    /** The code to compare with the inviting device's, while joining. */
    val joinCode: String? = null,
    /** What is under way, while something takes a while. */
    val busy: String? = null,
    /** The outcome of the last thing the owner did, to show once. */
    val notice: String? = null,
    val unreadable: String? = null,
    /** An item being written, while the editor is open. */
    val editor: Editor? = null,
    /** Files staged in the item editor before saving (metadata only; temp files stay in VaultSession). */
    val pendingEditorAttachments: List<PendingEditorAttachment> = emptyList(),
    /** An item's versions, while its history is open. */
    val history: History? = null,
    /** The items deleted, while that list is open. */
    val deleted: List<DeletedEntry>? = null,
    /** The last unlock found records taken out of the vault's file. */
    val rowsChanged: Boolean = false,
    /** Total encrypted attachment bytes stored locally for the active unlocked vault (null when locked). */
    val attachmentStorageBytes: ULong? = null,
    /** Count of active item attachments missing local encrypted blobs (awaiting peer sync). */
    val missingAttachmentCount: UInt = 0u,
    /** Ephemeral in-memory result of an opt-in HIBP k-Anonymity check; cleared on lock or edits. */
    val breachReport: BreachCheckReport? = null,
    /** True while an opt-in HIBP k-Anonymity check is running. */
    val breachChecking: Boolean = false,
    /** The screen that changes this phone's password is open. */
    val passwordChange: Boolean = false,
    /** The FIDO CXF import screen is open. */
    val cxfImport: Boolean = false,
    /** Non-secret preview of a chosen FIDO CXF file awaiting confirmation. */
    val importPreview: CxfImportSummary? = null,
    /** The FIDO CXF export screen is open. */
    val cxfExport: Boolean = false,
    /** Non-secret summary of the last completed FIDO CXF export. */
    val lastExport: CxfExportSummary? = null,
    /** The encrypted `.osmbackup` export and offline verification screen is open. */
    val backupScreen: Boolean = false,
    /** Whether the active unlocked vault holds the recovery wrapper needed to write `.osmbackup` archives. */
    val recoveryEnabled: Boolean = false,
    /** Non-secret summary of the last completed `.osmbackup` export on this screen. */
    val lastBackupExport: BackupExportSummary? = null,
    /** Non-secret summary of the last read-only `.osmbackup` verification on this screen. */
    val lastBackupVerify: BackupVerificationSummary? = null,
    /** The Track 1 remote browsers settings screen is open. */
    val remoteBrowsers: Boolean = false,
    /** Optional WebSocket relay URL recorded in the vault. */
    val relayWsUrl: String = "",
    /** Paired remote thin browsers stored in isolated `browsers.sqlite3`. */
    val pairedBrowsers: List<PairedBrowserInfo> = emptyList(),
    /** Active `OSM-BROWSER1-` link code awaiting a browser connection. */
    val browserPairStart: BrowserPairingStart? = null,
    /** Incoming remote browser awaiting 6-digit SAS confirmation. */
    val browserPairPrompt: BrowserPairingPrompt? = null,
    /** Incoming Track 1 remote browser fill/passkey request awaiting approval. */
    val remoteRequest: RemoteBrowserRequest? = null,
    /** Slot ID, display name, and badge color of the vault that received [remoteRequest]. */
    val remoteRequestSlotId: String? = null,
    val remoteRequestVaultName: String? = null,
    val remoteRequestBadgeColor: String? = null,
    /**
     * How many times the vault was locked since the app started: what the
     * screens keep of it, a search for one, is let go of at each, even one
     * that came and went while the app was not on the screen.
     */
    val locks: Int = 0,
)

/** The versions of [detail], newest first. */
data class History(val detail: ItemDetail, val versions: List<HistoryEntry>)

/**
 * An item being made (`detail` null) or edited. After a save met a change
 * made elsewhere, [draft] holds what the owner typed put on top of the item
 * as it is now, and [changedElsewhere] names what the other device changed.
 * A new item comes with a password made for it, [generated], kept here so
 * that the screen made again, as when the phone turns, shows the same.
 */
data class Editor(
    val detail: ItemDetail?,
    val draft: ItemDraft? = null,
    val changedElsewhere: List<String> = emptyList(),
    val generated: String? = null,
)

/** Non-secret metadata for a file staged in the item editor until Save. */
data class PendingEditorAttachment(
    val id: String,
    val filename: String,
    val mimeType: String?,
    val size: ULong,
)

/**
 * The device of the vault, as the screens use it. Every call to it runs off
 * the main thread, one at a time ([calls]), but for two kinds: going online
 * and offline and syncing, which wait on the network and take their own
 * turn ([online]), and what the system's list under another app's field
 * reads, which waits for neither ([offer]). The screens follow [state].
 */
class VaultSession(private val context: Context, private val folder: File) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    /** Strictly FIFO queue for device calls so lock/unlock/lifecycle transitions cannot reorder. */
    private val calls = Channel<suspend () -> Unit>(Channel.UNLIMITED)
    /** Protects [unlockedNow], [lockAt], and [lockEpoch] transitions across threads. */
    private val stateLock = Any()
    private val lockEpoch = AtomicLong(0)
    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state
    /** Protects [slotInfos], [slotDevices], [slotUnreadable], and [currentSlotId]. */
    private val slotLock = Any()
    private val slotInfos = LinkedHashMap<String, VaultSlotInfo>()
    private val slotDevices = LinkedHashMap<String, Device>()
    private val slotUnreadable = HashMap<String, String>()
    @Volatile private var currentSlotId: String = BiometricUnlock.DEFAULT_SLOT_ID

    val activeSlotId: String get() = currentSlotId

    fun biometricForActive(): BiometricUnlock = BiometricUnlock(context, currentSlotId)

    private val device: Device?
        get() = synchronized(slotLock) { slotDevices[currentSlotId] }

    private fun deviceFor(slotId: String?): Device? =
        synchronized(slotLock) { slotDevices[slotId ?: currentSlotId] }

    private fun allSlotsSnapshot(): List<Pair<VaultSlotInfo, Device?>> =
        synchronized(slotLock) { slotInfos.values.map { it to slotDevices[it.slotId] } }

    private fun allDevicesSnapshot(): List<Device> =
        synchronized(slotLock) { slotDevices.values.toList() }

    private fun anySlotUnlocked(): Boolean =
        allDevicesSnapshot().any { runCatching { it.state() == DeviceState.UNLOCKED }.getOrDefault(false) }
    private var foreground: Job? = null
    private var remotePollJob: Job? = null
    private var browserPairJob: Job? = null
    /** The app is on the screen, where it takes part and syncs anyway. */
    @Volatile private var inFront = false
    /**
     * While the vault stays unlocked after the app left the screen: when it
     * locks, by [SystemClock.elapsedRealtime]. Written under [stateLock].
     */
    @Volatile private var lockAt: Long? = null
    /**
     * Whether the check of the passwords is owed: at an unlock, after what the
     * owner did (a save, a delete, a restore), when the list changed, and
     * otherwise once a [HEALTH_EVERY_MS] at most, since each check decrypts every
     * item and holds the vault's lock that autofill waits for. Under [calls].
     */
    private var healthStale = true
    private var healthAt = 0L
    /** How many times [Device.passwordHealth] ran since the last [reopenForTests]: for tests. */
    internal val healthChecksForTests = AtomicInteger(0)
    /** Last local password-health map (without opt-in HIBP breach lines). */
    private var baseAttention: Map<String, List<String>> = emptyMap()
    /** Locks the vault once the time it stays unlocked for has run out. */
    private var lockLater: Job? = null
    /** Protects the private staged CXF or attachment export file while Android's system file picker is open. */
    private val pendingExportLock = Any()
    private var pendingExportFile: File? = null
    private var pendingExportSummary: CxfExportSummary? = null
    private var pendingBackupFile: File? = null
    private var pendingBackupSummary: BackupExportSummary? = null
    private var pendingAttachmentExportFile: File? = null
    private var pendingAttachmentExportName: String? = null
    private val pendingEditorFiles = mutableMapOf<String, File>()
    /** True while this app is waiting for Android's SAF file picker to return. */
    @Volatile private var awaitingFilePicker = false
    /**
     * The same for a vault that became unlocked while the app was away from
     * the screen ([lockIfUnlockedAway]). Under [calls].
     */
    private var lockAway: Job? = null
    /**
     * Whether the next locked vault shown asks for a fingerprint at once:
     * when the app starts or comes back, or a fill, save, or passkey screen
     * opens ([askAtOnceNext]); not after the owner's own Lock. The first
     * unlock screen shown takes it ([takeAskAtOnce]).
     */
    private val askAtOnce = AtomicBoolean(true)

    /**
     * Whether the vault is unlocked, as [refresh] last read it, and cleared
     * as it locks: what the system's list goes by ([offer]), which does not
     * wait for [calls].
     */
    @Volatile private var unlockedNow = false

    /**
     * How many locks asked for at once ([lock], [onScreenOff],
     * [onBackground]) have not run yet: while any has not, the system's list
     * names nothing, as if it had.
     */
    private val locksAsked = AtomicInteger()

    /**
     * Going online and offline, and syncs, one at a time and in the order
     * asked for ([online]). They wait on the network, for seconds at times,
     * so they are not among [calls]: an unlock or a fill does not wait for
     * them.
     */
    private val network = Channel<suspend () -> Unit>(Channel.UNLIMITED)

    /** The device was opened, or failed to be: [network]'s work waits for it. */
    private val opened = CompletableDeferred<Unit>()

    init {
        cleanupStaleCxfTemps()
        scope.launch {
            for (work in calls) runCatching { work() }
        }
        openDevice()
        scope.launch {
            opened.await()
            for (work in network) runCatching { work() }
        }
    }

    private fun enqueueCall(work: suspend () -> Unit): Job {
        val done = CompletableDeferred<Unit>()
        val result = calls.trySend {
            try {
                work()
            } finally {
                done.complete(Unit)
            }
        }
        if (result.isFailure) done.complete(Unit)
        return done
    }

    private fun openDevice() = run(null) {
        try {
            val loaded = listVaultSlots(folder.path)
            val infos = LinkedHashMap<String, VaultSlotInfo>()
            val devs = LinkedHashMap<String, Device>()
            val unreadable = HashMap<String, String>()
            for (slot in loaded) {
                infos[slot.slotId] = slot
                try {
                    val openedDev = Device.open(slot.folderPath, AndroidKeystore)
                    devs[slot.slotId] = openedDev
                    if (slot.slotId == BiometricUnlock.DEFAULT_SLOT_ID) {
                        // The logins an earlier build kept as chosen for each app, which
                        // the device keeps from now on; tried again at the next open if
                        // it fails.
                        runCatching { EarlierAppLogins.moveInto(context, openedDev) }
                    }
                } catch (error: MobileException.UnreadableVault) {
                    unreadable[slot.slotId] = error.reason
                } catch (error: Exception) {
                    unreadable[slot.slotId] = error.message ?: "could not open vault"
                }
            }
            synchronized(slotLock) {
                slotInfos.clear()
                slotInfos.putAll(infos)
                slotDevices.clear()
                slotDevices.putAll(devs)
                slotUnreadable.clear()
                slotUnreadable.putAll(unreadable)
                if (!slotInfos.containsKey(currentSlotId)) {
                    currentSlotId = slotInfos.keys.firstOrNull() ?: BiometricUnlock.DEFAULT_SLOT_ID
                }
            }
            refresh()
        } finally {
            opened.complete(Unit)
        }
    }

    /**
     * Closes all devices and opens the folder again: for tests, which put a
     * vault there first. In [network]'s turn, so that nothing goes online or
     * offline on a device as it closes.
     */
    internal fun reopenForTests(prepare: (File) -> Unit) = runBlocking {
        val reopened = CompletableDeferred<Unit>()
        network.send {
            reopened.completeWith(
                runCatching {
                    enqueueCall {
                        val toClose = synchronized(slotLock) {
                            val list = slotDevices.values.toList()
                            slotDevices.clear()
                            slotInfos.clear()
                            slotUnreadable.clear()
                            currentSlotId = BiometricUnlock.DEFAULT_SLOT_ID
                            list
                        }
                        toClose.forEach {
                            runCatching { it.goOffline() }
                            runCatching { it.close() }
                        }
                        synchronized(stateLock) {
                            unlockedNow = false
                            lockAt = null
                            lockEpoch.incrementAndGet()
                        }
                        _state.value = UiState()
                        healthStale = true
                        healthAt = 0L
                        healthChecksForTests.set(0)
                        folder.deleteRecursively()
                        folder.mkdirs()
                        prepare(folder)
                    }.join()
                    openDevice().join()
                },
            )
        }
        reopened.await()
    }

    /**
     * Holds [calls] until the function returned is called, or a minute has
     * passed, as a long call would: for tests.
     */
    internal fun holdCallsForTests(): () -> Unit {
        val release = CompletableDeferred<Unit>()
        run(null) { withTimeoutOrNull(60_000) { release.await() } }
        return { release.complete(Unit) }
    }

    /** As [holdCallsForTests], for [network]'s turn, as a slow going online would hold it. */
    internal fun holdNetworkForTests(): () -> Unit {
        val release = CompletableDeferred<Unit>()
        network.trySend { withTimeoutOrNull(60_000) { release.await() } }
        return { release.complete(Unit) }
    }

    /**
     * Runs [work] off the main thread in FIFO order, showing [busy] meanwhile, and any failure.
     * Pass [invalidatesHealth] only for calls that unlock the vault or write items, so reads and
     * app switches do not trigger a full password-health scan.
     */
    private fun run(
        busy: String?,
        invalidatesHealth: Boolean = false,
        work: suspend () -> Unit,
    ): Job =
        enqueueCall {
            if (busy != null) _state.update { it.copy(busy = busy, notice = null) }
            if (invalidatesHealth) healthStale = true
            try {
                work()
            } catch (error: Exception) {
                report(error)
                runCatching { refresh() }
            } finally {
                if (busy != null) _state.update { it.copy(busy = null) }
            }
        }

    /**
     * Runs [work] with the device in [network]'s turn, after what was asked
     * for there before, showing [busy] meanwhile, and any failure; then reads
     * where the device stands, among [calls]. Nothing without a device.
     */
    private fun online(
        busy: String? = null,
        invalidatesHealth: Boolean = false,
        checkHealth: Boolean = true,
        work: suspend (Device) -> Unit,
    ): Job {
        val finished = CompletableDeferred<Unit>()
        network.trySend {
            try {
                device?.let { device ->
                    if (busy != null) _state.update { it.copy(busy = busy, notice = null) }
                    try {
                        work(device)
                    } catch (error: Exception) {
                        report(error)
                    } finally {
                        if (busy != null) _state.update { it.copy(busy = null) }
                    }
                    enqueueCall {
                        if (invalidatesHealth) healthStale = true
                        runCatching { refresh(checkHealth = checkHealth) }
                    }.join()
                }
            } finally {
                finished.complete(Unit)
            }
        }
        return finished
    }

    /**
     * Runs [work] with every open device in [network]'s turn.
     */
    private fun onlineAll(
        busy: String? = null,
        invalidatesHealth: Boolean = false,
        checkHealth: Boolean = true,
        work: suspend (Device) -> Unit,
    ): Job {
        val finished = CompletableDeferred<Unit>()
        network.trySend {
            try {
                val devs = allDevicesSnapshot()
                if (devs.isNotEmpty()) {
                    if (busy != null) _state.update { it.copy(busy = busy, notice = null) }
                    try {
                        for (dev in devs) {
                            runCatching { work(dev) }
                        }
                    } finally {
                        if (busy != null) _state.update { it.copy(busy = null) }
                    }
                    enqueueCall {
                        if (invalidatesHealth) healthStale = true
                        runCatching { refresh(checkHealth = checkHealth) }
                    }.join()
                }
            } finally {
                finished.complete(Unit)
            }
        }
        return finished
    }

    /**
     * A vault that became unlocked while the app is away from the screen, as
     * one a join that finished after the owner left the app leaves: the rule
     * for leaving the screen ([onBackground]) applies to it from now, so it
     * locks at once, or once the time the owner chose has passed; and, as
     * the screen turning off does ([onScreenOff]), at once with the screen
     * off on a phone without a lock screen. A vault that was unlocked when
     * the app left already has its time ([lockAt]). Under [calls].
     */
    private fun lockIfUnlockedAway() {
        if (inFront || !anySlotUnlocked()) return
        val stay = StayUnlocked.millis(context)
        val screenOff = context.getSystemService(PowerManager::class.java)?.isInteractive == false
        if (stay <= 0 || (screenOff && !StayUnlocked.throughScreenOff(context))) {
            synchronized(stateLock) { lockAt = null }
            lockAllVaults()
            return
        }
        val epoch = synchronized(stateLock) {
            if (lockAt != null) return
            lockAt = SystemClock.elapsedRealtime() + stay
            lockEpoch.get()
        }
        lockAway?.cancel()
        lockAway = scope.launch {
            delay(stay)
            run(null) {
                if (inFront || lockEpoch.get() != epoch) return@run
                synchronized(stateLock) { lockAt = null }
                lockAllIfUnlocked()
                refresh(checkHealth = false)
            }
        }
    }

    /** Shows what went wrong: an unreadable vault as a screen of its own, anything else once. */
    private fun report(error: Exception) {
        when (error) {
            is MobileException.UnreadableVault -> _state.update { it.copy(screen = Screen.UNREADABLE, unreadable = error.reason) }
            is MobileException -> _state.update { it.copy(notice = describe(error)) }
            else -> _state.update { it.copy(notice = trText("Something went wrong on this phone · {detail}", "detail" to (error.message ?: ""))) }
        }
    }

    private fun screenOf(state: DeviceState): Screen = when (state) {
        DeviceState.NO_VAULT -> Screen.NO_VAULT
        DeviceState.JOINING -> Screen.JOINING
        DeviceState.LOCKED -> Screen.LOCKED
        DeviceState.UNLOCKED -> Screen.UNLOCKED
        DeviceState.REMOVED -> Screen.REMOVED
    }

    private fun findPendingRemoteRequest(): Pair<VaultSlotInfo, RemoteBrowserRequest>? {
        val snapshot = allSlotsSnapshot()
        // Check active slot first, then all other slots in registry order.
        val ordered = snapshot.sortedBy { if (it.first.slotId == currentSlotId) 0 else 1 }
        for ((info, dev) in ordered) {
            if (dev == null) continue
            val req = runCatching { dev.remoteBrowserRequest() }.getOrNull()
            if (req != null) return info to req
        }
        return null
    }

    /** Reads where every vault slot stands, and what the active unlocked vault holds. */
    private fun refresh(checkHealth: Boolean = true) {
        lockIfDue()
        lockIfUnlockedAway()
        val snapshot = allSlotsSnapshot()
        val activeId = currentSlotId
        val activeDevice = device
        val unreadableReason = synchronized(slotLock) { slotUnreadable[activeId] }
        val activeScreen = when {
            unreadableReason != null -> Screen.UNREADABLE
            activeDevice == null -> Screen.OPENING
            else -> screenOf(activeDevice.state())
        }
        val activeItems = if (activeScreen == Screen.UNLOCKED && activeDevice != null) {
            activeDevice.items().sortedBy { it.title.lowercase() }
        } else {
            emptyList()
        }
        var unlockedCount = 0
        val slotUiList = snapshot.map { (info, dev) ->
            val bad = synchronized(slotLock) { slotUnreadable[info.slotId] }
            val slotScreen = when {
                bad != null -> Screen.UNREADABLE
                dev == null -> Screen.OPENING
                else -> screenOf(dev.state())
            }
            if (slotScreen == Screen.UNLOCKED) unlockedCount += 1
            val count = if (slotScreen == Screen.UNLOCKED) {
                if (info.slotId == activeId) activeItems.size
                else runCatching { dev?.items()?.size }.getOrNull()
            } else {
                null
            }
            VaultSlotUi(
                slotId = info.slotId,
                name = info.name,
                badgeColor = info.badgeColor,
                order = info.order,
                screen = slotScreen,
                active = info.slotId == activeId,
                itemCount = count,
            )
        }
        synchronized(stateLock) {
            val wasUnlocked = unlockedNow
            unlockedNow = unlockedCount > 0
            if (!unlockedNow) {
                lockAt = null
                if (wasUnlocked) lockEpoch.incrementAndGet()
            }
        }
        // Checked again when owed (healthStale), as a password edited alone leaves the list as it was.
        val before = _state.value
        val now = SystemClock.elapsedRealtime()
        val itemsChanged = activeScreen != Screen.UNLOCKED || activeId != before.activeSlotId || activeItems != before.items
        val keptBreach = if (itemsChanged) null else before.breachReport
        val localAttention = when {
            activeScreen != Screen.UNLOCKED || activeDevice == null -> emptyMap<String, List<String>>().also { healthStale = true }
            !checkHealth -> baseAttention
            healthStale || now - healthAt >= HEALTH_EVERY_MS || activeItems != before.items ->
                // A failed check keeps the marks as they were and is tried again at the next read.
                runCatching {
                    healthChecksForTests.incrementAndGet()
                    attentionOf(activeDevice.passwordHealth())
                }
                    .onSuccess {
                        healthStale = false
                        healthAt = now
                    }
                    .getOrDefault(baseAttention)
            else -> baseAttention
        }
        baseAttention = localAttention
        val attention = mergeBreachAttention(localAttention, keptBreach)
        val pairedBrowsers = activeDevice?.let { runCatching { it.pairedBrowsers() }.getOrDefault(emptyList()) } ?: emptyList()
        val relayWsUrl = if (activeScreen == Screen.UNLOCKED && activeDevice != null) {
            runCatching { activeDevice.relayWsUrl().orEmpty() }.getOrDefault("")
        } else {
            ""
        }
        val attachmentStorageBytes = if (activeScreen == Screen.UNLOCKED && activeDevice != null) {
            runCatching { activeDevice.attachmentStorageBytes() }.getOrNull()
        } else {
            null
        }
        val missingAttachmentCount = if (activeScreen == Screen.UNLOCKED && activeDevice != null) {
            runCatching { activeDevice.missingAttachmentCount() }.getOrDefault(0u)
        } else {
            0u
        }
        val recoveryEnabled = if (activeScreen == Screen.UNLOCKED && activeDevice != null) {
            runCatching { activeDevice.recoveryEnabled() }.getOrDefault(false)
        } else {
            false
        }
        val remotePair = findPendingRemoteRequest()
        _state.update { current ->
            current.copy(
                screen = activeScreen,
                slots = slotUiList,
                activeSlotId = activeId,
                unlockedSlotCount = unlockedCount,
                items = activeItems,
                attention = attention,
                unreadable = unreadableReason,
                // A detail stays open only while its item does.
                detail = current.detail?.takeIf { detail -> activeScreen == Screen.UNLOCKED && activeItems.any { it.id == detail.id } },
                sync = activeDevice?.syncStatus(),
                joinCode = current.joinCode.takeIf { activeScreen == Screen.JOINING },
                editor = current.editor.takeIf { activeScreen == Screen.UNLOCKED },
                history = current.history.takeIf { activeScreen == Screen.UNLOCKED },
                deleted = current.deleted.takeIf { activeScreen == Screen.UNLOCKED },
                passwordChange = current.passwordChange && activeScreen == Screen.UNLOCKED,
                cxfImport = current.cxfImport && activeScreen == Screen.UNLOCKED,
                importPreview = current.importPreview.takeIf { activeScreen == Screen.UNLOCKED },
                cxfExport = current.cxfExport && activeScreen == Screen.UNLOCKED,
                lastExport = current.lastExport.takeIf { activeScreen == Screen.UNLOCKED },
                backupScreen = current.backupScreen && activeScreen == Screen.UNLOCKED,
                recoveryEnabled = recoveryEnabled,
                lastBackupExport = current.lastBackupExport.takeIf { activeScreen == Screen.UNLOCKED },
                lastBackupVerify = current.lastBackupVerify.takeIf { activeScreen == Screen.UNLOCKED },
                remoteBrowsers = current.remoteBrowsers && activeScreen == Screen.UNLOCKED,
                relayWsUrl = relayWsUrl.ifEmpty { if (current.activeSlotId == activeId) current.relayWsUrl else "" },
                pairedBrowsers = pairedBrowsers,
                browserPairStart = current.browserPairStart.takeIf { activeScreen == Screen.UNLOCKED },
                browserPairPrompt = current.browserPairPrompt.takeIf { activeScreen == Screen.UNLOCKED },
                remoteRequest = remotePair?.second,
                remoteRequestSlotId = remotePair?.first?.slotId,
                remoteRequestVaultName = remotePair?.first?.name,
                remoteRequestBadgeColor = remotePair?.first?.badgeColor,
                rowsChanged = activeScreen == Screen.UNLOCKED && activeDevice?.rowsChanged() == true,
                attachmentStorageBytes = attachmentStorageBytes,
                missingAttachmentCount = missingAttachmentCount,
                breachReport = keptBreach,
            )
        }
    }

    private fun mergeBreachAttention(
        local: Map<String, List<String>>,
        breach: BreachCheckReport?,
    ): Map<String, List<String>> {
        if (breach == null || breach.breached.isEmpty()) return local
        val merged = LinkedHashMap<String, MutableList<String>>(local.size + breach.breached.size)
        for ((id, lines) in local) merged[id] = lines.toMutableList()
        for (hit in breach.breached) {
            val line = if (hit.count == 1uL) {
                trText("Found in 1 known data breach.")
            } else {
                trText("Found in {count} known data breaches.", "count" to hit.count.toString())
            }
            merged.getOrPut(hit.id) { mutableListOf() }.add(0, line)
        }
        return merged
    }

    /** Opt-in manual HIBP k-Anonymity check of unlocked login passwords (never runs automatically). */
    fun checkBreachedPasswords() {
        if (_state.value.breachChecking) return
        val slotId = currentSlotId
        _state.update { it.copy(breachChecking = true, notice = null) }
        scope.launch {
            var activeDev: Device? = null
            try {
                val plan = CompletableDeferred<org.opensecretmanager.vault.BreachCheckPlan>()
                enqueueCall {
                    try {
                        val dev = deviceFor(slotId) ?: throw MobileException.Locked()
                        activeDev = dev
                        plan.complete(dev.startBreachCheck())
                    } catch (error: Exception) {
                        plan.completeExceptionally(error)
                    }
                }
                val started = plan.await()
                if (started.prefixes.isEmpty()) {
                    val empty = BreachCheckReport(emptyList(), 0u, false)
                    _state.update {
                        if (it.activeSlotId != slotId || it.screen != Screen.UNLOCKED) it.copy(breachChecking = false)
                        else it.copy(breachChecking = false, breachReport = empty, notice = trText("No login passwords to check"))
                    }
                    return@launch
                }
                val ranges = BreachChecker.fetchRanges(started.prefixes)
                val finished = CompletableDeferred<BreachCheckReport>()
                enqueueCall {
                    try {
                        val dev = activeDev ?: throw MobileException.Locked()
                        finished.complete(dev.finishBreachCheck(ranges))
                    } catch (error: Exception) {
                        finished.completeExceptionally(error)
                    }
                }
                val report = finished.await()
                val summaryNotice = when {
                    report.checkedLogins == 0u -> trText("No login passwords to check")
                    report.breached.isEmpty() -> trText("No breached passwords found ({checked} checked)", "checked" to report.checkedLogins)
                    report.breached.size == 1 -> trText("Checked {checked} logins · 1 breached", "checked" to report.checkedLogins)
                    else -> trText("Checked {checked} logins · {count} breached", "checked" to report.checkedLogins, "count" to report.breached.size)
                }
                _state.update { current ->
                    if (current.activeSlotId != slotId || current.screen != Screen.UNLOCKED) {
                        current.copy(breachChecking = false)
                    } else {
                        current.copy(
                            breachChecking = false,
                            breachReport = report,
                            attention = mergeBreachAttention(baseAttention, report),
                            notice = summaryNotice,
                        )
                    }
                }
            } catch (error: Exception) {
                activeDev?.let { dev -> enqueueCall { runCatching { dev.cancelBreachCheck() } } }
                val message = when (error) {
                    is MobileException -> describe(error)
                    else -> trText("Could not complete breached password check")
                }
                _state.update { it.copy(breachChecking = false, notice = message) }
            }
        }
    }

    /** The owner has seen that records were taken out of the vault's file. */
    fun confirmRowsChanged() = run(null) {
        device?.confirmRowsChanged()
        refresh()
    }

    private suspend fun finishUnlock(onUnlocked: (suspend () -> Unit)? = null) {
        // Show unlocked items immediately without blocking UI transition on passwordHealth().
        refresh(checkHealth = false)
        online { runCatching { it.goOnline() } }
        if (onUnlocked != null) withContext(Dispatchers.Main) { onUnlocked() }
        // Compute weak/reused password badges in a follow-up turn once unlocked.
        enqueueCall { runCatching { refresh(checkHealth = true) } }
    }

    /**
     * Unlocks with [password]; then, on the main thread, [onUnlocked]. It
     * takes part again if it had stopped, in [network]'s turn.
     */
    fun unlock(password: String, onUnlocked: (() -> Unit)? = null) = run("Unlocking…", invalidatesHealth = true) {
        device?.let { opened ->
            opened.unlock(password)
            runCatching { EarlierAppLogins.moveInto(context, opened) }
        }
        finishUnlock(onUnlocked?.let { cb -> { cb() } })
    }

    /**
     * Unlocks with [password] (running Argon2id once) and hands the derived
     * 32-byte wrapping key to [onUnlocked] on the main thread so it can be
     * sealed in Android Keystore for instant subsequent biometric unlocks.
     */
    fun unlockForBiometric(password: String, onUnlocked: (ByteArray) -> Unit) = run("Unlocking…", invalidatesHealth = true) {
        val opened = device ?: return@run
        val wrappingKey = opened.unlockForBiometric(password)
        runCatching { EarlierAppLogins.moveInto(context, opened) }
        try {
            finishUnlock { onUnlocked(wrappingKey) }
        } catch (error: Throwable) {
            wrappingKey.fill(0)
            throw error
        }
    }

    /**
     * Unlocks with a 32-byte wrapping key decrypted from Android Keystore
     * after strong biometric verification, skipping Argon2id while wiping
     * [wrappingKey] immediately after use.
     */
    fun unlockWithKey(wrappingKey: ByteArray, onUnlocked: (() -> Unit)? = null) = run("Unlocking…", invalidatesHealth = true) {
        try {
            device?.let { opened ->
                opened.unlockWithKey(wrappingKey)
                runCatching { EarlierAppLogins.moveInto(context, opened) }
            }
        } finally {
            wrappingKey.fill(0)
        }
        finishUnlock(onUnlocked?.let { cb -> { cb() } })
    }

    /**
     * Re-verifies this phone's vault password while already unlocked (for
     * passkey user verification when strong biometrics are unavailable or
     * declined). Locks and immediately re-unlocks inside [calls] so an
     * incorrect password fails closed and leaves the vault locked.
     */
    fun verifyVaultPassword(password: String, done: (Boolean) -> Unit): Job = enqueueCall {
        val dev = device
        if (dev == null) {
            withContext(Dispatchers.Main) { done(false) }
            return@enqueueCall
        }
        _state.update { it.copy(busy = trText("Verifying…"), notice = null) }
        val verified = try {
            if (dev.state() == DeviceState.UNLOCKED) dev.lock()
            dev.unlock(password)
            refresh(checkHealth = false)
            true
        } catch (error: MobileException.InvalidCredentials) {
            synchronized(stateLock) {
                unlockedNow = false
                lockAt = null
                lockEpoch.incrementAndGet()
            }
            _state.update { it.copy(notice = describe(error)) }
            runCatching { refresh() }
            false
        } catch (error: Exception) {
            synchronized(stateLock) {
                unlockedNow = false
                lockAt = null
                lockEpoch.incrementAndGet()
            }
            report(error)
            runCatching { refresh() }
            false
        } finally {
            _state.update { it.copy(busy = null) }
        }
        withContext(Dispatchers.Main) { done(verified) }
    }

    /** Locks ALL unlocked vaults on this phone simultaneously (ADR-0005 lock-all invariant). */
    fun lock(): Job {
        OtherFieldService.cancel()
        PendingSave.clear()
        SecretClipboard.clearNow(context)
        askAtOnce.set(false)
        locksAsked.incrementAndGet()
        lockLater?.cancel()
        lockLater = null
        synchronized(stateLock) {
            unlockedNow = false
            lockAt = null
            lockEpoch.incrementAndGet()
        }
        return run(null) {
            try {
                lockAllVaults()
                refresh()
            } finally {
                locksAsked.decrementAndGet()
            }
        }
    }

    /** Locks only [slotId], leaving any other simultaneously unlocked vaults open. */
    fun lockSlot(slotId: String): Job {
        SecretClipboard.clearNow(context)
        askAtOnce.set(false)
        return run(null) {
            deviceFor(slotId)?.let { dev ->
                runCatching { dev.cancelBrowserPairing() }
                dev.lock()
            }
            if (slotId == currentSlotId) {
                clearPendingExport()
                browserPairJob?.cancel()
                browserPairJob = null
                _state.update {
                    it.copy(
                        detail = null, editor = null, history = null, deleted = null, passwordChange = false,
                        cxfImport = false, importPreview = null, cxfExport = false, lastExport = null,
                        backupScreen = false, recoveryEnabled = false, lastBackupExport = null, lastBackupVerify = null,
                        remoteBrowsers = false, browserPairStart = null, browserPairPrompt = null,
                        locks = it.locks + 1,
                    )
                }
            }
            refresh()
        }
    }

    /** Switches the active displayed vault slot without locking any other unlocked vault. */
    fun selectSlot(slotId: String): Job = run(null, invalidatesHealth = true) {
        val exists = synchronized(slotLock) { slotInfos.containsKey(slotId) }
        if (!exists || slotId == currentSlotId) return@run
        clearPendingExport()
        browserPairJob?.cancel()
        browserPairJob = null
        currentSlotId = slotId
        _state.update {
            it.copy(
                detail = null, editor = null, history = null, deleted = null, passwordChange = false,
                cxfImport = false, importPreview = null, cxfExport = false, lastExport = null,
                backupScreen = false, recoveryEnabled = false, lastBackupExport = null, lastBackupVerify = null,
                remoteBrowsers = false, browserPairStart = null, browserPairPrompt = null,
                joinCode = null,
            )
        }
        refresh(checkHealth = true)
    }

    /** Creates a new isolated vault slot (0700 directory) and switches to it so the owner can join a vault. */
    fun createSlot(name: String, badgeColor: String?): Job = run(trText("Creating vault…")) {
        val created = createVaultSlot(folder.path, name, badgeColor)
        val openedDev = Device.open(created.folderPath, AndroidKeystore)
        synchronized(slotLock) {
            slotInfos[created.slotId] = created
            slotDevices[created.slotId] = openedDev
            slotUnreadable.remove(created.slotId)
            currentSlotId = created.slotId
        }
        clearPendingExport()
        browserPairJob?.cancel()
        browserPairJob = null
        _state.update {
            it.copy(
                detail = null, editor = null, history = null, deleted = null, passwordChange = false,
                cxfImport = false, importPreview = null, cxfExport = false, lastExport = null,
                backupScreen = false, recoveryEnabled = false, lastBackupExport = null, lastBackupVerify = null,
                remoteBrowsers = false, browserPairStart = null, browserPairPrompt = null,
                joinCode = null,
                notice = trText("Added vault {name}", "name" to created.name),
            )
        }
        refresh(checkHealth = false)
    }

    /** Renames and/or recolors a configured vault slot in `vaults.json`. */
    fun renameSlot(slotId: String, name: String, badgeColor: String?): Job = run(null) {
        val updated = renameVaultSlot(folder.path, slotId, name, badgeColor)
        synchronized(slotLock) {
            slotInfos[updated.slotId] = updated
        }
        _state.update { it.copy(notice = trText("Vault updated")) }
        refresh(checkHealth = false)
    }

    /** Removes a vault slot from this phone (refuses removing the last remaining vault). */
    fun removeSlot(slotId: String): Job {
        val finished = CompletableDeferred<Unit>()
        network.trySend {
            try {
                enqueueCall {
                    val count = synchronized(slotLock) { slotInfos.size }
                    if (count <= 1) {
                        _state.update { it.copy(notice = trText("At least one vault must remain on this phone")) }
                        return@enqueueCall
                    }
                    val removedDev = synchronized(slotLock) { slotDevices.remove(slotId) }
                    removedDev?.let {
                        runCatching { it.cancelBrowserPairing() }
                        runCatching { it.goOffline() }
                        runCatching { it.lock() }
                        runCatching { it.close() }
                    }
                    runCatching { BiometricUnlock(context, slotId).disable() }
                    val remaining = removeVaultSlot(folder.path, slotId)
                    synchronized(slotLock) {
                        slotInfos.clear()
                        remaining.forEach { slotInfos[it.slotId] = it }
                        slotUnreadable.remove(slotId)
                        if (currentSlotId == slotId) {
                            currentSlotId = remaining.firstOrNull()?.slotId ?: BiometricUnlock.DEFAULT_SLOT_ID
                        }
                    }
                    clearPendingExport()
                    _state.update {
                        it.copy(
                            detail = null, editor = null, history = null, deleted = null, passwordChange = false,
                            cxfImport = false, importPreview = null, cxfExport = false, lastExport = null,
                            backupScreen = false, recoveryEnabled = false, lastBackupExport = null, lastBackupVerify = null,
                            remoteBrowsers = false, browserPairStart = null, browserPairPrompt = null,
                            joinCode = null,
                            notice = trText("Vault removed"),
                        )
                    }
                    refresh(checkHealth = true)
                }.join()
            } catch (error: Exception) {
                report(error)
                enqueueCall { runCatching { refresh(checkHealth = false) } }.join()
            } finally {
                finished.complete(Unit)
            }
        }
        return finished
    }

    /**
     * Zero-plaintext cross-vault Copy or Move between two simultaneously unlocked vaults.
     * Re-encrypts item secrets, passkeys, and ADR-0004 attachments directly inside Rust.
     */
    fun copyOrMoveItem(detail: ItemDetail, destSlotId: String, moveItem: Boolean): Job =
        run(if (moveItem) trText("Moving…") else trText("Copying…"), invalidatesHealth = true) {
            val srcDev = device ?: throw MobileException.NoVault()
            val dstDev = deviceFor(destSlotId) ?: throw MobileException.NoVault()
            val destName = synchronized(slotLock) { slotInfos[destSlotId]?.name } ?: destSlotId
            copyOrMoveItemBetweenDevices(srcDev, dstDev, detail.id, detail.revision, moveItem)
            _state.update {
                it.copy(
                    detail = if (moveItem) null else it.detail,
                    notice = if (moveItem) {
                        trText("Moved {title} to {vault}", "title" to detail.title, "vault" to destName)
                    } else {
                        trText("Copied {title} to {vault}", "title" to detail.title, "vault" to destName)
                    },
                )
            }
            refresh(checkHealth = true)
        }

    /** A fill, save, or passkey screen opened: its unlock asks for a fingerprint at once. */
    fun askAtOnceNext() = askAtOnce.set(true)

    /**
     * Whether the unlock screen now shown asks for a fingerprint at once;
     * the one shown after it does not, unless the app left the screen or
     * another request opened meanwhile.
     */
    fun takeAskAtOnce(): Boolean = askAtOnce.getAndSet(false)

    /** Locks ALL vaults, and lets go of what the screens held of them. Under [calls]. */
    private fun lockAllVaults() {
        PendingSave.clear()
        awaitingFilePicker = false
        clearPendingExport()
        browserPairJob?.cancel()
        browserPairJob = null
        allDevicesSnapshot().forEach { dev ->
            runCatching { dev.cancelBrowserPairing() }
            runCatching { dev.lock() }
        }
        synchronized(stateLock) {
            unlockedNow = false
            lockAt = null
            lockEpoch.incrementAndGet()
        }
        _state.update {
            it.copy(
                detail = null, editor = null, history = null, deleted = null, passwordChange = false,
                cxfImport = false, importPreview = null, cxfExport = false, lastExport = null,
                backupScreen = false, recoveryEnabled = false, lastBackupExport = null, lastBackupVerify = null,
                remoteBrowsers = false, browserPairStart = null, browserPairPrompt = null,
                locks = it.locks + 1,
            )
        }
    }

    /** Locks all unlocked vaults (leaving any slot currently joining alone). Under [calls]. */
    private fun lockAllIfUnlocked() {
        if (anySlotUnlocked()) lockAllVaults()
    }

    /**
     * Locks all vaults if the time they stay unlocked for after the app left
     * has run out: [lockLater] may not have run, as its clock stops while
     * the phone sleeps. Under [calls].
     */
    private fun lockIfDue() {
        if (!lockDue()) return
        synchronized(stateLock) { lockAt = null }
        lockAllIfUnlocked()
    }

    /** Whether the time the vault stays unlocked for after the app left has run out. */
    private fun lockDue(): Boolean = lockAt?.let { SystemClock.elapsedRealtime() >= it } == true

    /**
     * Shows the vault locked at once if that time has run out, ahead of the
     * lock itself, which waits for its turn among the [calls]: the app's
     * screen, coming back, then shows nothing of the vault meanwhile. On the
     * main thread.
     */
    private fun showLockedIfDue() {
        if (!lockDue()) return
        _state.update {
            it.copy(
                screen = Screen.LOCKED, items = emptyList(), attention = emptyMap(), detail = null, editor = null, history = null,
                deleted = null, passwordChange = false, cxfImport = false, importPreview = null,
                cxfExport = false, lastExport = null, backupScreen = false, recoveryEnabled = false,
                lastBackupExport = null, lastBackupVerify = null, remoteBrowsers = false,
                browserPairStart = null, browserPairPrompt = null, rowsChanged = false,
            )
        }
    }

    // A join reaches other devices, in [network]'s turn: going offline there
    // can then see a join under way, and leave it alone.

    fun joinStart(invitation: String) = online("Reaching the inviting device…") { device ->
        val code = device.joinStart(invitation.trim())
        _state.update { it.copy(joinCode = code) }
    }

    fun joinFinish(password: String) = online(trText("Waiting for your other devices to add this phone…"), invalidatesHealth = true) { device ->
        device.joinFinish(password)
        _state.update { it.copy(joinCode = null, notice = trText("Joined · the vault arrives as it syncs")) }
    }

    fun cancelJoin() = online { device ->
        device.cancelJoin()
        _state.update { it.copy(joinCode = null) }
    }

    fun syncNow(): Job = online(trText("Syncing…"), invalidatesHealth = true) { it.syncNow() }

    fun open(id: String) = run(null) {
        val detail = device!!.item(id)
        _state.update { it.copy(detail = detail) }
    }

    fun close() {
        _state.update { it.copy(detail = null) }
    }

    fun startNew() {
        clearPendingEditorAttachments()
        _state.update { it.copy(editor = Editor(null, generated = runCatching { generatePassword() }.getOrNull())) }
    }

    fun startEdit(detail: ItemDetail) {
        clearPendingEditorAttachments()
        _state.update { it.copy(editor = Editor(detail)) }
    }

    fun closeEditor() {
        clearPendingEditorAttachments()
        _state.update { it.copy(editor = null) }
    }

    /** Copies a SAF [uri] (bounded to 10 MiB) into a private temp file staged for the open editor. */
    fun stageEditorAttachment(uri: Uri?) {
        awaitingFilePicker = false
        if (uri == null) return
        run(trText("Staging file…")) {
            val currentEditor = _state.value.editor ?: return@run
            val temp = File(context.cacheDir, "att-stage-${UUID.randomUUID()}.bin")
            val name = displayNameOf(uri) ?: "attachment"
            val mime = runCatching { context.contentResolver.getType(uri) }.getOrNull()
            var kept = false
            try {
                if (!copyBoundedFromUri(uri, temp, MAX_ATTACHMENT_BYTES)) {
                    _state.update { it.copy(notice = trText("That file is larger than the 10 MiB limit")) }
                    return@run
                }
                val id = UUID.randomUUID().toString()
                val staged = PendingEditorAttachment(
                    id = id,
                    filename = name,
                    mimeType = mime,
                    size = temp.length().coerceAtLeast(0L).toULong(),
                )
                val stillOpen = _state.value.editor == currentEditor &&
                    _state.value.pendingEditorAttachments.size < 16
                if (stillOpen) {
                    synchronized(pendingExportLock) { pendingEditorFiles[id] = temp }
                    _state.update { it.copy(pendingEditorAttachments = it.pendingEditorAttachments + staged) }
                    kept = true
                }
            } finally {
                if (!kept) wipeAndDelete(temp)
            }
        }
    }

    /** Discards a staged editor attachment and securely wipes its private temp file. */
    fun discardEditorAttachment(id: String) {
        val file = synchronized(pendingExportLock) { pendingEditorFiles.remove(id) }
        _state.update {
            it.copy(pendingEditorAttachments = it.pendingEditorAttachments.filterNot { row -> row.id == id })
        }
        if (file != null) scope.launch { wipeAndDelete(file) }
    }

    private fun clearPendingEditorAttachments() {
        val files = synchronized(pendingExportLock) {
            val list = pendingEditorFiles.values.toList()
            pendingEditorFiles.clear()
            list
        }
        _state.update {
            if (it.pendingEditorAttachments.isEmpty()) it else it.copy(pendingEditorAttachments = emptyList())
        }
        if (files.isNotEmpty()) scope.launch { files.forEach(::wipeAndDelete) }
    }

    /** Saves the editor's draft: a new item, or an edit of the item as it was read,
     * plus any attachment removals or staged files queued in the editor. */
    fun save(draft: ItemDraft, removeAttachmentIds: List<String> = emptyList()) = run(trText("Saving…"), invalidatesHealth = true) {
        val device = device!!
        val editing = _state.value.editor?.detail
        try {
            val id = if (editing == null) {
                device.createItem(draft)
            } else {
                device.updateItem(editing.id, editing.revision, draft)
                editing.id
            }
            val pendingMeta = _state.value.pendingEditorAttachments
            val pendingFiles = synchronized(pendingExportLock) {
                pendingMeta.mapNotNull { meta -> pendingEditorFiles.remove(meta.id)?.let { file -> meta to file } }
            }
            _state.update { it.copy(pendingEditorAttachments = emptyList()) }

            var current = device.item(id)
            var attachmentNotice: String? = null
            try {
                for (attId in removeAttachmentIds) {
                    if (current.attachments.any { it.id == attId }) {
                        device.removeAttachment(id, current.revision, attId)
                        current = device.item(id)
                    }
                }
                for ((meta, file) in pendingFiles) {
                    try {
                        device.attachFile(id, current.revision, file.path, meta.filename, meta.mimeType)
                        current = device.item(id)
                    } catch (_: Exception) {
                        if (attachmentNotice == null) {
                            attachmentNotice = trText("Item saved, but {filename} could not be attached", "filename" to meta.filename)
                        }
                    } finally {
                        wipeAndDelete(file)
                    }
                }
            } finally {
                pendingFiles.forEach { (_, file) -> wipeAndDelete(file) }
            }
            val saved = device.item(id)
            _state.update {
                it.copy(
                    editor = null,
                    detail = saved,
                    notice = attachmentNotice ?: if (editing == null) trText("Item created") else trText("Changes saved"),
                )
            }
        } catch (error: MobileException.ChangedElsewhere) {
            // What was read is out of date. What the owner typed is kept, put
            // on top of the item as it is now, for the owner to look at and
            // save again; failing that, the item is shown as it is now. The
            // item is read before the edit is moved, so a change between the
            // two is refused again rather than undone.
            val rebased = editing?.let { read ->
                runCatching {
                    val current = device.item(read.id)
                    val edit = device.rebaseEdit(read.id, read.revision, draft)
                    Editor(current, edit.draft, edit.changedElsewhere)
                }.getOrNull()
            }
            if (rebased != null) {
                _state.update { it.copy(editor = rebased, notice = trText("Changed on another device meanwhile · your changes are kept")) }
            } else {
                clearPendingEditorAttachments()
                val current = editing?.let { runCatching { device.item(it.id) }.getOrNull() }
                _state.update { it.copy(editor = null, detail = current, notice = describe(error)) }
            }
        }
        refresh()
    }

    /** Deletes the item as it was read, on every device. */
    fun delete(detail: ItemDetail) = run(null, invalidatesHealth = true) {
        device!!.deleteItem(detail.id, detail.revision)
        _state.update { it.copy(detail = null, notice = trText("Item deleted")) }
        refresh()
    }

    /** Removes [passkey] of the login [detail] shows, on every device, and shows the login as it is then. */
    fun removePasskey(detail: ItemDetail, passkey: PasskeyDetail) = run(null) {
        val device = device!!
        device.removePasskey(detail.id, detail.revision, passkey.credentialId)
        _state.update { it.copy(detail = device.item(detail.id), notice = trText("Passkey removed")) }
        refresh()
    }

    /** Streams a SAF [uri] (bounded to 10 MiB) into a private cache file, encrypts and attaches it in Rust,
     * and securely wipes the temporary file unconditionally. */
    fun attachFile(detail: ItemDetail, uri: Uri?) {
        awaitingFilePicker = false
        if (uri == null) return
        run(trText("Attaching file…")) {
            val dev = device ?: throw MobileException.NoVault()
            val temp = File(context.cacheDir, "att-attach-${UUID.randomUUID()}.bin")
            val name = displayNameOf(uri) ?: "attachment"
            val mime = runCatching { context.contentResolver.getType(uri) }.getOrNull()
            try {
                if (!copyBoundedFromUri(uri, temp, MAX_ATTACHMENT_BYTES)) {
                    _state.update { it.copy(notice = trText("That file is larger than the 10 MiB limit")) }
                    return@run
                }
                val summary = dev.attachFile(detail.id, detail.revision, temp.path, name, mime)
                _state.update {
                    it.copy(
                        detail = dev.item(detail.id),
                        notice = trText("{filename} attached", "filename" to summary.filename),
                    )
                }
                refresh()
            } finally {
                wipeAndDelete(temp)
            }
        }
    }

    /** Decrypts and verifies [attachment] directly in Rust to a private temporary file before
     * launching Android's SAF CreateDocument picker. */
    fun prepareAttachmentExport(
        detail: ItemDetail,
        attachment: AttachmentSummary,
        onReady: (String) -> Unit,
    ) = run(trText("Preparing file…")) {
        val dev = device ?: throw MobileException.NoVault()
        clearPendingExport()
        val temp = File(context.cacheDir, "att-export-${UUID.randomUUID()}.bin")
        try {
            dev.exportAttachmentToFile(detail.id, attachment.id, temp.path)
            synchronized(pendingExportLock) {
                pendingAttachmentExportFile = temp
                pendingAttachmentExportName = attachment.filename
            }
            awaitingFilePicker = true
            withContext(Dispatchers.Main) { onReady(attachment.filename) }
        } catch (error: Exception) {
            wipeAndDelete(temp)
            throw error
        }
    }

    /** Copies the staged decrypted attachment to the SAF [uri] chosen by the owner (or discards if cancelled)
     * and wipes the private temporary file immediately. */
    fun finishAttachmentExport(uri: Uri?) {
        awaitingFilePicker = false
        val staged: Pair<File, String>? = synchronized(pendingExportLock) {
            val file = pendingAttachmentExportFile
            val name = pendingAttachmentExportName
            pendingAttachmentExportFile = null
            pendingAttachmentExportName = null
            if (file != null && name != null) file to name else null
        }
        if (staged == null) return
        val (temp, filename) = staged
        if (uri == null) {
            scope.launch { wipeAndDelete(temp) }
            return
        }
        run(trText("Saving file…")) {
            val buffer = ByteArray(8192)
            try {
                val out = context.contentResolver.openOutputStream(uri, "wt")
                    ?: throw IllegalStateException("could not open destination file")
                out.use { output ->
                    temp.inputStream().use { input ->
                        while (true) {
                            val read = input.read(buffer)
                            if (read <= 0) break
                            output.write(buffer, 0, read)
                        }
                        output.flush()
                    }
                }
                _state.update {
                    it.copy(
                        notice = trText(
                            "Saved unencrypted copy of {filename} · delete it when you are done",
                            "filename" to filename,
                        ),
                    )
                }
            } finally {
                buffer.fill(0)
                wipeAndDelete(temp)
            }
        }
    }

    /** Copies a small valid UTF-8 text attachment (`<= 64 KiB`) to the concealed 30-second clipboard. */
    fun copyAttachmentText(detail: ItemDetail, attachment: AttachmentSummary) = run(null) {
        val text = device!!.readAttachmentText(detail.id, attachment.id)
        SecretClipboard.copy(context, attachment.filename, text, secret = true)
        _state.update {
            it.copy(notice = trText("{filename} copied · cleared in 30 seconds", "filename" to attachment.filename))
        }
    }

    /** Removes [attachment] from [detail] on all devices and runs local GC. */
    fun removeAttachment(detail: ItemDetail, attachment: AttachmentSummary) = run(null) {
        val dev = device!!
        dev.removeAttachment(detail.id, detail.revision, attachment.id)
        _state.update { it.copy(detail = dev.item(detail.id), notice = trText("Attachment removed")) }
        refresh()
    }

    fun openHistory(detail: ItemDetail) = run(null) {
        val versions = device!!.history(detail.id)
        _state.update { it.copy(history = History(detail, versions)) }
    }

    fun closeHistory() {
        _state.update { it.copy(history = null) }
    }

    /**
     * Brings back what [version] held, as the newest version, following the
     * current versions the history showed. If the item changed since, the
     * history is read again.
     */
    fun restoreVersion(version: HistoryEntry) = run(trText("Restoring…"), invalidatesHealth = true) {
        val device = device!!
        val history = _state.value.history ?: return@run
        val heads = history.versions.filter { it.current }.map { it.revision }
        try {
            device.restore(history.detail.id, version.revision, heads)
            val now = device.item(history.detail.id)
            _state.update { it.copy(history = null, detail = now, notice = trText("Version restored")) }
        } catch (error: MobileException.ChangedElsewhere) {
            val versions = device.history(history.detail.id)
            _state.update { it.copy(history = history.copy(versions = versions), notice = describe(error)) }
        }
        refresh()
    }

    fun openDeleted() = run(null) {
        val deleted = device!!.deletedItems()
        _state.update { it.copy(deleted = deleted) }
    }

    fun closeDeleted() {
        _state.update { it.copy(deleted = null) }
    }

    fun openPasswordChange() {
        _state.update { it.copy(passwordChange = true) }
    }

    fun closePasswordChange() {
        _state.update { it.copy(passwordChange = false) }
    }

    /**
     * Makes [new] this phone's password from now on, given [current]. The
     * password kept for unlocking with a fingerprint is the old one, so that
     * is turned off, to be turned on again at an unlock. A wrong current
     * password changes nothing, and the screen stays open.
     */
    fun changePassword(current: String, new: String) = run(trText("Changing the password…")) {
        try {
            device!!.changePassword(current, new)
        } catch (error: MobileException.InvalidCredentials) {
            _state.update { it.copy(notice = trText("That is not this phone's current password · nothing was changed")) }
            return@run
        }
        val biometric = BiometricUnlock(context, currentSlotId)
        val hadFingerprint = biometric.enabled
        biometric.disable()
        _state.update {
            it.copy(
                passwordChange = false,
                notice = if (hadFingerprint) trText("Password changed · turn on the fingerprint again at the next unlock") else trText("Password changed"),
            )
        }
    }

    /** Brings back a deleted item as it was before it was deleted. */
    fun restoreDeleted(entry: DeletedEntry) = run(trText("Restoring…"), invalidatesHealth = true) {
        val device = device!!
        device.restore(entry.id, entry.last, entry.heads)
        val now = device.item(entry.id)
        _state.update { it.copy(deleted = null, detail = now, notice = trText("{title} restored", "title" to entry.title)) }
        refresh()
    }

    /** Removes a deleted item from Recently deleted across devices. */
    fun dismissDeleted(entry: DeletedEntry) = run(trText("Removing…")) {
        val device = device!!
        device.dismissDeleted(entry.id, entry.heads)
        val remaining = device.deletedItems()
        _state.update { it.copy(deleted = remaining, notice = trText("{title} removed from Recently deleted", "title" to entry.title)) }
    }

    /** Removes every item currently shown in Recently deleted across devices. */
    fun emptyTrash() = run(trText("Emptying trash…")) {
        val device = device!!
        val removed = device.emptyTrash()
        val remaining = device.deletedItems()
        val message = if (removed == 0u) {
            trText("Recently deleted is already empty")
        } else {
            val items = if (removed == 1u) trText("{count} item", "count" to removed) else trText("{count} items", "count" to removed)
            trText("{items} removed from Recently deleted", "items" to items)
        }
        _state.update { it.copy(deleted = remaining, notice = message) }
    }

    fun openCxfImport() {
        _state.update { it.copy(cxfImport = true, importPreview = null) }
    }

    fun closeCxfImport() {
        awaitingFilePicker = false
        _state.update { it.copy(cxfImport = false, importPreview = null) }
        run(null) { device?.cancelImport() }
    }

    fun beginFilePicker() {
        awaitingFilePicker = true
    }

    fun endFilePicker() {
        awaitingFilePicker = false
    }

    /** Copies a chosen SAF document into a private cache file (bounded to 128 MiB),
     * parses it inside Rust without keeping plaintext in Kotlin, wipes the temp copy,
     * and publishes only the non-secret summary for confirmation. */
    fun previewCxfImport(uri: Uri) = run("Reading FIDO CXF file…") {
        awaitingFilePicker = false
        val dev = device ?: throw MobileException.NoVault()
        val displayName = displayNameOf(uri) ?: "export.cxf.json"
        val temp = File(context.cacheDir, "cxf-import-${UUID.randomUUID()}.json")
        try {
            val copied = copyBoundedFromUri(uri, temp, MAX_IMPORT_BYTES)
            if (!copied) {
                _state.update { it.copy(notice = trText("That file is too large to import (maximum 128 MiB)")) }
                return@run
            }
            val summary = dev.previewFidoCxfFile(temp.path, displayName)
            _state.update { it.copy(cxfImport = true, importPreview = summary) }
        } finally {
            wipeAndDelete(temp)
        }
    }

    fun cancelCxfImportPreview() {
        _state.update { it.copy(importPreview = null) }
        run(null) { device?.cancelImport() }
    }

    fun confirmCxfImport() = run(trText("Importing…"), invalidatesHealth = true) {
        val dev = device ?: throw MobileException.NoVault()
        val added = dev.confirmImport()
        val items = if (added == 1u) trText("{count} item", "count" to added) else trText("{count} items", "count" to added)
        _state.update {
            it.copy(
                cxfImport = false,
                importPreview = null,
                notice = trText("Imported {items}", "items" to items),
            )
        }
        refresh()
    }

    fun openCxfExport() {
        clearPendingExport()
        _state.update { it.copy(cxfExport = true, lastExport = null) }
    }

    fun closeCxfExport() {
        awaitingFilePicker = false
        clearPendingExport()
        _state.update { it.copy(cxfExport = false, lastExport = null) }
    }

    /** Verifies [currentPassword] and writes FIDO CXF JSON directly from Rust to a private
     * temp file before launching Android's SAF CreateDocument picker. */
    fun prepareCxfExport(
        currentPassword: String,
        includePasskeys: Boolean,
        onReady: (String) -> Unit,
    ) = run(trText("Preparing export…")) {
        val dev = device ?: throw MobileException.NoVault()
        clearPendingExport()
        val temp = File(context.cacheDir, "cxf-export-${UUID.randomUUID()}.json")
        try {
            val summary = dev.exportFidoCxfToFile(currentPassword, temp.path, includePasskeys)
            synchronized(pendingExportLock) {
                pendingExportFile = temp
                pendingExportSummary = summary
            }
            awaitingFilePicker = true
            val suggestedName = "Open Secret Manager ${todayUtc()}.cxf.json"
            withContext(Dispatchers.Main) { onReady(suggestedName) }
        } catch (error: MobileException.InvalidCredentials) {
            wipeAndDelete(temp)
            _state.update { it.copy(notice = trText("That is not this phone's current password · nothing was exported")) }
        } catch (error: Exception) {
            wipeAndDelete(temp)
            throw error
        }
    }

    /** Copies the staged private CXF export file to the SAF [uri] chosen by the owner
     * (or discards it if cancelled), then immediately wipes and deletes the temp file. */
    fun finishCxfExport(uri: Uri?) {
        awaitingFilePicker = false
        val staged: Pair<File, CxfExportSummary>? = synchronized(pendingExportLock) {
            val file = pendingExportFile
            val summary = pendingExportSummary
            pendingExportFile = null
            pendingExportSummary = null
            if (file != null && summary != null) file to summary else null
        }
        if (staged == null) return
        val (temp, summary) = staged
        if (uri == null) {
            scope.launch { wipeAndDelete(temp) }
            return
        }
        run(trText("Writing export…")) {
            val buffer = ByteArray(8192)
            try {
                val out = context.contentResolver.openOutputStream(uri, "wt")
                    ?: throw IllegalStateException("could not open destination file")
                out.use { output ->
                    temp.inputStream().use { input ->
                        while (true) {
                            val read = input.read(buffer)
                            if (read <= 0) break
                            output.write(buffer, 0, read)
                        }
                        output.flush()
                    }
                }
                val items = if (summary.items == 1u) trText("{count} item", "count" to summary.items) else trText("{count} items", "count" to summary.items)
                _state.update {
                    it.copy(
                        lastExport = summary,
                        notice = trText("Exported {items} as FIDO CXF", "items" to items),
                    )
                }
            } finally {
                buffer.fill(0)
                wipeAndDelete(temp)
            }
        }
    }

    fun openBackup() {
        clearPendingExport()
        _state.update { it.copy(backupScreen = true, lastBackupExport = null, lastBackupVerify = null) }
    }

    fun closeBackup() {
        awaitingFilePicker = false
        clearPendingExport()
        _state.update { it.copy(backupScreen = false, lastBackupExport = null, lastBackupVerify = null) }
    }

    /** Enables encrypted `.osmbackup` export on this phone by verifying the vault's recovery key once. */
    fun enableBackupRecovery(recoveryKey: String, onEnabled: () -> Unit) = run(trText("Enabling backups…")) {
        val dev = device ?: throw MobileException.NoVault()
        try {
            dev.enableRecovery(recoveryKey)
            _state.update {
                it.copy(
                    recoveryEnabled = true,
                    notice = trText("Encrypted backups enabled on this phone"),
                )
            }
            withContext(Dispatchers.Main) { onEnabled() }
        } catch (error: MobileException.InvalidCredentials) {
            _state.update { it.copy(notice = trText("That recovery key was rejected · nothing was changed")) }
        }
    }

    /** Writes and cryptographically verifies an encrypted `.osmbackup` archive (v5 when attachments
     * exist, v4 otherwise) into a private cache file before launching Android's SAF CreateDocument picker. */
    fun prepareBackupExport(onReady: (String) -> Unit) = run(trText("Preparing encrypted backup…")) {
        val dev = device ?: throw MobileException.NoVault()
        clearPendingExport()
        val temp = File(context.cacheDir, "osm-backup-${UUID.randomUUID()}.osmbackup")
        try {
            val summary = dev.exportBackupToFile(temp.path)
            synchronized(pendingExportLock) {
                pendingBackupFile = temp
                pendingBackupSummary = summary
            }
            awaitingFilePicker = true
            val suggestedName = "Open Secret Manager backup ${todayUtc()}.osmbackup"
            withContext(Dispatchers.Main) { onReady(suggestedName) }
        } catch (error: Exception) {
            wipeAndDelete(temp)
            throw error
        }
    }

    /** Copies the staged encrypted `.osmbackup` archive to the SAF [uri] chosen by the owner
     * (or discards it if cancelled), then immediately wipes and deletes the temp copy. */
    fun finishBackupExport(uri: Uri?) {
        awaitingFilePicker = false
        val staged: Pair<File, BackupExportSummary>? = synchronized(pendingExportLock) {
            val file = pendingBackupFile
            val summary = pendingBackupSummary
            pendingBackupFile = null
            pendingBackupSummary = null
            if (file != null && summary != null) file to summary else null
        }
        if (staged == null) return
        val (temp, summary) = staged
        if (uri == null) {
            scope.launch { wipeAndDelete(temp) }
            return
        }
        run(trText("Saving backup…")) {
            val buffer = ByteArray(8192)
            try {
                val out = context.contentResolver.openOutputStream(uri, "wt")
                    ?: throw IllegalStateException("could not open destination file")
                out.use { output ->
                    temp.inputStream().use { input ->
                        while (true) {
                            val read = input.read(buffer)
                            if (read <= 0) break
                            output.write(buffer, 0, read)
                        }
                        output.flush()
                    }
                }
                val items = if (summary.items == 1u) trText("{count} item", "count" to summary.items) else trText("{count} items", "count" to summary.items)
                _state.update {
                    it.copy(
                        lastBackupExport = summary,
                        notice = trText("Saved encrypted backup ({items})", "items" to items),
                    )
                }
            } finally {
                buffer.fill(0)
                wipeAndDelete(temp)
            }
        }
    }

    /** Streams a chosen SAF `.osmbackup` document into a private bounded cache file (max 512 MiB),
     * verifies cryptographic integrity read-only inside Rust against either the active vault or
     * [recoveryKey], and immediately wipes and deletes the temp copy. */
    fun verifyBackupUri(uri: Uri, recoveryKey: String?) = run(trText("Verifying backup…")) {
        awaitingFilePicker = false
        val dev = device ?: throw MobileException.NoVault()
        val displayName = displayNameOf(uri) ?: "backup.osmbackup"
        val temp = File(context.cacheDir, "osm-verify-${UUID.randomUUID()}.osmbackup")
        try {
            val copied = copyBoundedFromUri(uri, temp, MAX_BACKUP_BYTES)
            if (!copied) {
                _state.update { it.copy(notice = trText("That backup file exceeds the 512 MiB limit")) }
                return@run
            }
            val cleanedKey = recoveryKey?.trim()?.takeIf { it.isNotEmpty() }
            val result = dev.verifyBackupFile(temp.path, displayName, cleanedKey)
            _state.update {
                it.copy(
                    lastBackupVerify = result,
                    notice = trText("Backup verified (v{version})", "version" to result.formatVersion),
                )
            }
        } finally {
            wipeAndDelete(temp)
        }
    }

    private fun displayNameOf(uri: Uri): String? = runCatching {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (index >= 0) cursor.getString(index)?.trim()?.takeIf { it.isNotEmpty() } else null
            } else {
                null
            }
        }
    }.getOrNull()

    private fun copyBoundedFromUri(uri: Uri, destination: File, maxBytes: Long): Boolean {
        val input = context.contentResolver.openInputStream(uri)
            ?: throw MobileException.InvalidImport("the chosen file could not be opened")
        val buffer = ByteArray(8192)
        var total = 0L
        try {
            input.use { stream ->
                destination.outputStream().use { output ->
                    while (true) {
                        val read = stream.read(buffer)
                        if (read <= 0) break
                        total += read
                        if (total > maxBytes) return false
                        output.write(buffer, 0, read)
                    }
                    output.flush()
                }
            }
            return true
        } finally {
            buffer.fill(0)
        }
    }

    private fun clearPendingExport() {
        val files = synchronized(pendingExportLock) {
            val cxf = pendingExportFile
            val backup = pendingBackupFile
            val att = pendingAttachmentExportFile
            val editorFiles = pendingEditorFiles.values.toList()
            pendingExportFile = null
            pendingExportSummary = null
            pendingBackupFile = null
            pendingBackupSummary = null
            pendingAttachmentExportFile = null
            pendingAttachmentExportName = null
            pendingEditorFiles.clear()
            listOfNotNull(cxf, backup, att) + editorFiles
        }
        _state.update {
            if (it.pendingEditorAttachments.isEmpty()) it else it.copy(pendingEditorAttachments = emptyList())
        }
        files.forEach(::wipeAndDelete)
    }

    private fun cleanupStaleCxfTemps() {
        runCatching {
            context.cacheDir.listFiles()?.forEach { file ->
                if (file.isFile && (
                    file.name.startsWith("cxf-export-") ||
                        file.name.startsWith("cxf-import-") ||
                        file.name.startsWith("att-attach-") ||
                        file.name.startsWith("att-stage-") ||
                        file.name.startsWith("att-export-")
                    )
                ) {
                    wipeAndDelete(file)
                }
            }
        }
    }

    private fun wipeAndDelete(file: File) {
        runCatching {
            if (file.exists() && file.isFile) {
                val zeros = ByteArray(8192)
                RandomAccessFile(file, "rw").use { raf ->
                    var remaining = raf.length()
                    raf.seek(0)
                    while (remaining > 0) {
                        val chunk = minOf(remaining, zeros.size.toLong()).toInt()
                        raf.write(zeros, 0, chunk)
                        remaining -= chunk
                    }
                    raf.fd.sync()
                }
            }
        }
        runCatching { file.delete() }
    }

    private fun todayUtc(): String {
        val formatter = SimpleDateFormat("yyyy-MM-dd", Locale.US)
        formatter.timeZone = TimeZone.getTimeZone("UTC")
        return formatter.format(Date())
    }

    /** A new password or passphrase from the shared generator, as the owner chose ([Generator]). */
    fun generatePassword(): String = Generator.generate(context)

    fun copyUsername(detail: ItemDetail) {
        SecretClipboard.copy(context, trText("Username"), detail.username, secret = false)
        _state.update { it.copy(notice = trText("Username copied")) }
    }

    fun copySshPublicKey(publicKey: String) {
        SecretClipboard.copy(context, trText("SSH public key"), publicKey, secret = false)
        _state.update { it.copy(notice = trText("SSH public key copied")) }
    }

    fun copyPassword(id: String) = run(null) {
        SecretClipboard.copy(context, trText("Password"), device!!.password(id), secret = true)
        _state.update { it.copy(notice = trText("Password copied · cleared in 30 seconds")) }
    }

    fun copyOneTimeCode(id: String) = run(null) {
        SecretClipboard.copy(context, trText("One-time code"), device!!.oneTimeCode(id), secret = true)
        _state.update { it.copy(notice = trText("Code copied · cleared in 30 seconds")) }
    }

    /** Reads the current short-lived TOTP code and countdown without altering busy/health state. */
    fun oneTimeCodeWithTtl(id: String, done: (OneTimeCode?) -> Unit) {
        enqueueCall {
            val code = runCatching {
                lockIfDue()
                device?.takeIf { it.state() == DeviceState.UNLOCKED }?.oneTimeCodeWithTtl(id)
            }.getOrNull()
            withContext(Dispatchers.Main) { done(code) }
        }
    }

    /** Copies the value of one of the item's other fields, as a secret. */
    fun copyField(id: String, name: String) = run(null) {
        val label = trText(name)
        SecretClipboard.copy(context, label, device!!.field(id, name), secret = true)
        _state.update { it.copy(notice = trText("{name} copied · cleared in 30 seconds", "name" to label)) }
    }

    fun offering(requester: Requester, asks: Asks, done: (Offer) -> Unit) = run(null) {
        val offer = device!!.offer(requester, asks).let { offer ->
            offer.copy(logins = offer.logins.byTitle(), suggested = offer.suggested.byTitle())
        }
        withContext(Dispatchers.Main) { done(offer) }
    }

    /**
     * Unified multi-vault offer aggregated across ALL simultaneously unlocked vaults,
     * plus the count of configured locked vaults not searched (ADR-0005 M2/M4).
     */
    fun offeringAll(requester: Requester, asks: Asks, done: (AttributedOffer) -> Unit) = run(null) {
        val logins = mutableListOf<AttributedItem>()
        val suggested = mutableListOf<AttributedItem>()
        var lockedCount = 0
        for ((info, dev) in allSlotsSnapshot()) {
            if (dev == null) continue
            when (dev.state()) {
                DeviceState.UNLOCKED -> {
                    val offer = dev.offer(requester, asks)
                    offer.logins.forEach { logins += AttributedItem(info.slotId, info.name, info.badgeColor, it) }
                    offer.suggested.forEach { suggested += AttributedItem(info.slotId, info.name, info.badgeColor, it) }
                }
                DeviceState.LOCKED -> lockedCount += 1
                else -> Unit
            }
        }
        val result = AttributedOffer(
            logins = logins.sortedBy { it.item.title.lowercase() },
            suggested = suggested.sortedBy { it.item.title.lowercase() },
            lockedVaultCount = lockedCount,
        )
        withContext(Dispatchers.Main) { done(result) }
    }

    fun loginsToChoose(asks: Asks, done: (List<ItemSummary>) -> Unit) = run(null) {
        val logins = device!!.loginsToChoose(asks).byTitle()
        withContext(Dispatchers.Main) { done(logins) }
    }

    fun loginsToChooseAll(asks: Asks, done: (Pair<List<AttributedItem>, Int>) -> Unit) = run(null) {
        val items = mutableListOf<AttributedItem>()
        var lockedCount = 0
        for ((info, dev) in allSlotsSnapshot()) {
            if (dev == null) continue
            when (dev.state()) {
                DeviceState.UNLOCKED -> dev.loginsToChoose(asks).forEach {
                    items += AttributedItem(info.slotId, info.name, info.badgeColor, it)
                }
                DeviceState.LOCKED -> lockedCount += 1
                else -> Unit
            }
        }
        withContext(Dispatchers.Main) { done(items.sortedBy { it.item.title.lowercase() } to lockedCount) }
    }

    fun cardsToChooseAll(done: (Pair<List<AttributedItem>, Int>) -> Unit) = run(null) {
        val items = mutableListOf<AttributedItem>()
        var lockedCount = 0
        for ((info, dev) in allSlotsSnapshot()) {
            if (dev == null) continue
            when (dev.state()) {
                DeviceState.UNLOCKED -> dev.offerCards().forEach {
                    items += AttributedItem(info.slotId, info.name, info.badgeColor, it)
                }
                DeviceState.LOCKED -> lockedCount += 1
                else -> Unit
            }
        }
        withContext(Dispatchers.Main) { done(items.sortedBy { it.item.title.lowercase() } to lockedCount) }
    }

    fun identitiesToChooseAll(done: (Pair<List<AttributedItem>, Int>) -> Unit) = run(null) {
        val items = mutableListOf<AttributedItem>()
        var lockedCount = 0
        for ((info, dev) in allSlotsSnapshot()) {
            if (dev == null) continue
            when (dev.state()) {
                DeviceState.UNLOCKED -> dev.offerIdentities().forEach {
                    items += AttributedItem(info.slotId, info.name, info.badgeColor, it)
                }
                DeviceState.LOCKED -> lockedCount += 1
                else -> Unit
            }
        }
        withContext(Dispatchers.Main) { done(items.sortedBy { it.item.title.lowercase() } to lockedCount) }
    }

    fun fill(requester: Requester, id: String, asks: Asks, chosenNow: Boolean, done: (Filled) -> Unit) =
        fillInSlot(null, requester, id, asks, chosenNow, done)

    fun fillInSlot(
        slotId: String?,
        requester: Requester,
        id: String,
        asks: Asks,
        chosenNow: Boolean,
        done: (Filled) -> Unit,
    ) = run(null) {
        val target = deviceFor(slotId) ?: throw MobileException.NoVault()
        val filled = if (chosenNow) target.fillChosen(requester, id, asks) else target.fill(requester, id, asks)
        withContext(Dispatchers.Main) { done(filled) }
    }

    fun offered(requester: Requester, asks: Asks, done: (List<ItemSummary>?) -> Unit) =
        offer({ device -> device.offer(requester, asks).logins.byTitle() }, done)

    /**
     * Unified multi-vault autofill lookup across ALL unlocked slots for Android's
     * system AutofillService dropdown/inline strip. Returns null when ZERO slots are unlocked.
     */
    fun offeredWithVault(
        requester: Requester,
        asks: Asks,
        done: (Pair<List<AttributedItem>, Int>?) -> Unit,
    ) = offerAll({ unlocked, lockedCount ->
        val found = unlocked.flatMap { (info, dev) ->
            dev.offer(requester, asks).logins.map { AttributedItem(info.slotId, info.name, info.badgeColor, it) }
        }.sortedBy { it.item.title.lowercase() }
        found to lockedCount
    }, done)

    fun offeredCards(done: (List<ItemSummary>?) -> Unit) =
        offer({ device -> device.offerCards().byTitle() }, done)

    fun offeredCardsWithVault(done: (Pair<List<AttributedItem>, Int>?) -> Unit) =
        offerAll({ unlocked, lockedCount ->
            val found = unlocked.flatMap { (info, dev) ->
                dev.offerCards().map { AttributedItem(info.slotId, info.name, info.badgeColor, it) }
            }.sortedBy { it.item.title.lowercase() }
            found to lockedCount
        }, done)

    fun offeredIdentities(done: (List<ItemSummary>?) -> Unit) =
        offer({ device -> device.offerIdentities().byTitle() }, done)

    fun offeredIdentitiesWithVault(done: (Pair<List<AttributedItem>, Int>?) -> Unit) =
        offerAll({ unlocked, lockedCount ->
            val found = unlocked.flatMap { (info, dev) ->
                dev.offerIdentities().map { AttributedItem(info.slotId, info.name, info.badgeColor, it) }
            }.sortedBy { it.item.title.lowercase() }
            found to lockedCount
        }, done)

    /**
     * Runs [read] across ALL simultaneously unlocked slots without waiting for [calls]
     * or [network]. Returns null at once if zero slots are unlocked, a lock was asked for,
     * or the stay-unlocked timeout expired.
     */
    private fun <T> offerAll(read: (List<Pair<VaultSlotInfo, Device>>, Int) -> T, done: (T?) -> Unit) {
        val snapshot = allSlotsSnapshot()
        val due = lockDue()
        if (due) run(null) { lockIfDue(); refresh(checkHealth = false) }
        val epoch = synchronized(stateLock) {
            if (snapshot.isEmpty() || !unlockedNow || locksAsked.get() > 0 || due) null else lockEpoch.get()
        }
        if (epoch == null) {
            scope.launch(Dispatchers.Main.immediate) { done(null) }
            return
        }
        fun stillValid(): Boolean = synchronized(stateLock) {
            lockEpoch.get() == epoch && unlockedNow && locksAsked.get() == 0 && !lockDue()
        }
        val reading = scope.async {
            if (!stillValid()) return@async null
            val result = runCatching {
                val unlocked = mutableListOf<Pair<VaultSlotInfo, Device>>()
                var lockedCount = 0
                for ((info, dev) in snapshot) {
                    if (dev == null) continue
                    when (dev.state()) {
                        DeviceState.UNLOCKED -> unlocked += info to dev
                        DeviceState.LOCKED -> lockedCount += 1
                        else -> Unit
                    }
                }
                if (unlocked.isEmpty()) null else read(unlocked, lockedCount)
            }.getOrNull()
            if (stillValid()) result else null
        }
        scope.launch {
            val found = withTimeoutOrNull(OFFER_MILLIS) { reading.await() }
            withContext(Dispatchers.Main) {
                done(if (stillValid()) found else null)
            }
        }
    }

    private fun <T> offer(read: (Device) -> T, done: (T?) -> Unit) {
        offerAll({ unlocked, _ ->
            val target = unlocked.firstOrNull { it.first.slotId == currentSlotId }?.second ?: unlocked.first().second
            read(target)
        }, done)
    }

    fun fillCard(id: String, done: (CardFill) -> Unit) = fillCardInSlot(null, id, done)

    fun fillCardInSlot(slotId: String?, id: String, done: (CardFill) -> Unit) = run(null) {
        val card = (deviceFor(slotId) ?: throw MobileException.NoVault()).fillCard(id)
        withContext(Dispatchers.Main) { done(card) }
    }

    fun fillCardChosen(id: String, done: (CardFill?) -> Unit) = fillCardChosenInSlot(null, id, done)

    fun fillCardChosenInSlot(slotId: String?, id: String, done: (CardFill?) -> Unit) {
        enqueueCall {
            val filled = runCatching {
                lockIfDue()
                deviceFor(slotId)?.takeIf { it.state() == DeviceState.UNLOCKED }?.fillCard(id)
            }.getOrNull()
            withContext(Dispatchers.Main) { done(filled) }
        }
    }

    fun fillIdentity(id: String, done: (IdentityFill) -> Unit) = fillIdentityInSlot(null, id, done)

    fun fillIdentityInSlot(slotId: String?, id: String, done: (IdentityFill) -> Unit) = run(null) {
        val identity = (deviceFor(slotId) ?: throw MobileException.NoVault()).fillIdentity(id)
        withContext(Dispatchers.Main) { done(identity) }
    }

    fun fillIdentityChosen(id: String, done: (IdentityFill?) -> Unit) = fillIdentityChosenInSlot(null, id, done)

    fun fillIdentityChosenInSlot(slotId: String?, id: String, done: (IdentityFill?) -> Unit) {
        enqueueCall {
            val filled = runCatching {
                lockIfDue()
                deviceFor(slotId)?.takeIf { it.state() == DeviceState.UNLOCKED }?.fillIdentity(id)
            }.getOrNull()
            withContext(Dispatchers.Main) { done(filled) }
        }
    }

    fun offeredPasskeys(asked: List<Pair<String, PasskeyCaller>>, done: (List<PasskeySignIn?>?) -> Unit) =
        offer({ device ->
            asked.map { (options, caller) -> runCatching { device.passkeySignIn(options, caller) }.getOrNull() }
        }, done)

    fun <T> offeredCredentials(read: (Device) -> T, done: (T?) -> Unit) = offer(read, done)

    /** Unified Credential Manager lookup across ALL unlocked vaults. */
    fun <T> offeredCredentialsAll(read: (List<Pair<VaultSlotInfo, Device>>, Int) -> T, done: (T?) -> Unit) =
        offerAll(read, done)

    fun <T> forPasskey(work: (Device) -> T, done: (Result<T>) -> Unit) = forPasskeyInSlot(null, work, done)

    fun <T> forPasskeyInSlot(slotId: String?, work: (Device) -> T, done: (Result<T>) -> Unit) {
        enqueueCall {
            val result = runCatching {
                lockIfDue()
                work(deviceFor(slotId) ?: throw MobileException.NoVault())
            }.also { runCatching { refresh(checkHealth = false) } }
            withContext(Dispatchers.Main) { done(result) }
        }
    }

    fun fillListed(requester: Requester, id: String, asks: Asks, done: (Filled?) -> Unit) =
        fillListedInSlot(null, requester, id, asks, done)

    fun fillListedInSlot(slotId: String?, requester: Requester, id: String, asks: Asks, done: (Filled?) -> Unit) {
        enqueueCall {
            val filled = runCatching {
                lockIfDue()
                deviceFor(slotId)?.takeIf { it.state() == DeviceState.UNLOCKED }?.fill(requester, id, asks)
            }.getOrNull()
            withContext(Dispatchers.Main) { done(filled) }
        }
    }

    fun saveCandidates(
        requester: Requester,
        username: String,
        password: String,
        done: (List<SaveCandidate>) -> Unit,
    ) = run(null) {
        val candidates = device!!.saveCandidatesFor(requester, username, password).sortedBy { it.title.lowercase() }
        withContext(Dispatchers.Main) { done(candidates) }
    }

    /** Unified save-update candidates across ALL unlocked vaults (tagged with vault info). */
    fun saveCandidatesAll(
        requester: Requester,
        username: String,
        password: String,
        done: (List<AttributedSaveCandidate>) -> Unit,
    ) = run(null) {
        val found = mutableListOf<AttributedSaveCandidate>()
        for ((info, dev) in allSlotsSnapshot()) {
            if (dev == null || dev.state() != DeviceState.UNLOCKED) continue
            dev.saveCandidatesFor(requester, username, password).forEach { candidate ->
                found += AttributedSaveCandidate(info.slotId, info.name, info.badgeColor, candidate)
            }
        }
        withContext(Dispatchers.Main) { done(found.sortedBy { it.candidate.title.lowercase() }) }
    }

    fun saveNew(requester: Requester, title: String, username: String, password: String, done: (String) -> Unit) =
        saveNewInSlot(null, requester, title, username, password, done)

    fun saveNewInSlot(
        slotId: String?,
        requester: Requester,
        title: String,
        username: String,
        password: String,
        done: (String) -> Unit,
    ) = run("Saving…", invalidatesHealth = true) {
        val target = deviceFor(slotId) ?: throw MobileException.NoVault()
        val id = target.saveNew(requester, title, username, password)
        refresh(checkHealth = false)
        withContext(Dispatchers.Main) { done(id) }
    }

    fun updateSaved(requester: Requester, candidate: SaveCandidate, username: String, password: String, done: (Boolean) -> Unit) =
        updateSavedInSlot(null, requester, candidate, username, password, done)

    fun updateSavedInSlot(
        slotId: String?,
        requester: Requester,
        candidate: SaveCandidate,
        username: String,
        password: String,
        done: (Boolean) -> Unit,
    ) = run("Saving…", invalidatesHealth = true) {
        val target = deviceFor(slotId) ?: throw MobileException.NoVault()
        val saved = try {
            target.updateSaved(requester, candidate.id, candidate.revision, username, password)
            true
        } catch (error: MobileException.ChangedElsewhere) {
            _state.update { it.copy(notice = trText("That login changed since this screen read it · choose again")) }
            false
        }
        refresh(checkHealth = false)
        withContext(Dispatchers.Main) { done(saved) }
    }

    // Track 1 remote browsers (paired thin extensions over osm-relay `b'B'`).

    fun openRemoteBrowsers() {
        _state.update { it.copy(remoteBrowsers = true, browserPairStart = null, browserPairPrompt = null) }
        run(null) {
            val dev = device ?: return@run
            val paired = runCatching { dev.pairedBrowsers() }.getOrDefault(emptyList())
            val wsUrl = runCatching { dev.relayWsUrl().orEmpty() }.getOrDefault("")
            _state.update { it.copy(pairedBrowsers = paired, relayWsUrl = wsUrl.ifEmpty { it.relayWsUrl }) }
        }
    }

    fun closeRemoteBrowsers() {
        cancelBrowserPairing()
        _state.update { it.copy(remoteBrowsers = false) }
    }

    fun startBrowserPairing(relayWsUrl: String, deviceLabel: String) {
        val url = relayWsUrl.trim()
        val label = deviceLabel.trim().ifEmpty { android.os.Build.MODEL ?: "Android" }
        browserPairJob?.cancel()
        browserPairJob = null
        run(trText("Starting browser pairing…")) {
            val dev = device ?: return@run
            val start = dev.startBrowserPairing(url, label)
            _state.update {
                it.copy(
                    relayWsUrl = url,
                    browserPairStart = start,
                    browserPairPrompt = null,
                    notice = null,
                )
            }
            val job = scope.launch(Dispatchers.IO) {
                try {
                    val prompt = dev.awaitBrowserPairing()
                    _state.update { it.copy(browserPairPrompt = prompt) }
                } catch (error: Exception) {
                    if (isActive) {
                        _state.update { it.copy(browserPairStart = null, browserPairPrompt = null) }
                        report(error)
                    }
                }
            }
            browserPairJob = job
        }
    }

    fun copyBrowserPairCode(code: String) {
        SecretClipboard.copy(context, trText("Browser pairing code"), code, secret = true)
        _state.update { it.copy(notice = trText("Pairing code copied · cleared in 30 seconds")) }
    }

    fun confirmBrowserPairing(approve: Boolean) = run(if (approve) trText("Pairing browser…") else null) {
        val dev = device ?: return@run
        browserPairJob?.cancel()
        browserPairJob = null
        val paired = dev.confirmBrowserPairing(approve)
        val list = runCatching { dev.pairedBrowsers() }.getOrDefault(emptyList())
        _state.update {
            it.copy(
                pairedBrowsers = list,
                browserPairStart = null,
                browserPairPrompt = null,
                notice = if (paired != null) trText("Paired remote browser {label}", "label" to paired.label) else trText("Browser pairing declined"),
            )
        }
    }

    fun cancelBrowserPairing() {
        browserPairJob?.cancel()
        browserPairJob = null
        _state.update { it.copy(browserPairStart = null, browserPairPrompt = null) }
        scope.launch(Dispatchers.IO) {
            runCatching { device?.cancelBrowserPairing() }
        }
    }

    fun removePairedBrowser(pinHex: String) = run(null) {
        val dev = device ?: return@run
        dev.removePairedBrowser(pinHex)
        val list = runCatching { dev.pairedBrowsers() }.getOrDefault(emptyList())
        _state.update { it.copy(pairedBrowsers = list, notice = trText("Remote browser removed")) }
    }

    private fun remoteTargetDevice(): Device =
        deviceFor(_state.value.remoteRequestSlotId) ?: throw MobileException.NoVault()

    private fun clearRemoteRequestState(notice: String? = null) {
        _state.update {
            it.copy(
                remoteRequest = null,
                remoteRequestSlotId = null,
                remoteRequestVaultName = null,
                remoteRequestBadgeColor = null,
                notice = notice ?: it.notice,
            )
        }
    }

    fun approveRemoteLogin(requestId: String, itemId: String) = run(null) {
        remoteTargetDevice().approveRemoteLogin(requestId, itemId)
        clearRemoteRequestState(trText("Filled login on remote browser"))
    }

    fun approveRemoteNewLogin(requestId: String, title: String, username: String, password: String) =
        run(trText("Saving…"), invalidatesHealth = true) {
            remoteTargetDevice().approveRemoteNewLogin(requestId, title, username, password)
            clearRemoteRequestState(trText("Saved and filled new login on remote browser"))
            refresh()
        }

    fun approveRemoteUpdatePassword(requestId: String, itemId: String, password: String) =
        run(trText("Saving…"), invalidatesHealth = true) {
            remoteTargetDevice().approveRemoteUpdatePassword(requestId, itemId, password)
            clearRemoteRequestState(trText("Updated password on remote browser"))
            refresh()
        }

    fun approveRemoteCard(requestId: String, itemId: String) = run(null) {
        remoteTargetDevice().approveRemoteCard(requestId, itemId)
        clearRemoteRequestState(trText("Filled card on remote browser"))
    }

    fun approveRemoteIdentity(requestId: String, itemId: String) = run(null) {
        remoteTargetDevice().approveRemoteIdentity(requestId, itemId)
        clearRemoteRequestState(trText("Filled identity on remote browser"))
    }

    fun approveRemotePasskeyCreate(requestId: String, intoItemId: String?, verified: Boolean) =
        run(trText("Saving…"), invalidatesHealth = true) {
            remoteTargetDevice().approveRemotePasskeyCreate(requestId, intoItemId, verified)
            clearRemoteRequestState(trText("Saved passkey on remote browser"))
            refresh()
        }

    fun approveRemotePasskeyGet(requestId: String, itemId: String, credentialId: String, verified: Boolean) = run(null) {
        remoteTargetDevice().approveRemotePasskeyGet(requestId, itemId, credentialId, verified)
        clearRemoteRequestState(trText("Signed in on remote browser"))
    }

    fun useBrowserRemotePasskey(requestId: String) = run(null) {
        deviceFor(_state.value.remoteRequestSlotId)?.useBrowserRemotePasskey(requestId)
        clearRemoteRequestState()
    }

    fun denyRemoteBrowserRequest(requestId: String) = run(null) {
        deviceFor(_state.value.remoteRequestSlotId)?.denyRemoteBrowserRequest(requestId)
        clearRemoteRequestState()
    }

    fun notify(text: String) {
        _state.update { it.copy(notice = text) }
    }

    fun dismissNotice() {
        _state.update { it.copy(notice = null) }
    }

    /** Shows `notice`, as the session's own notices show. */
    fun tell(notice: String) {
        _state.update { it.copy(notice = notice) }
    }

    /**
     * The app came to the front, a fill, save, or passkey screen as well:
     * take part again across all enrolled slots, in [network]'s turn, and keep
     * the list current.
     */
    fun onForeground() {
        inFront = true
        SecretClipboard.clearIfDue(context)
        showLockedIfDue()
        lockLater?.cancel()
        lockLater = null
        run(null) {
            lockIfDue()
            synchronized(stateLock) { lockAt = null }
            lockAway?.cancel()
            lockAway = null
            refresh()
        }
        onlineAll { dev ->
            val state = dev.state()
            if (state == DeviceState.LOCKED || state == DeviceState.UNLOCKED) runCatching { dev.goOnline() }
        }
        foreground?.cancel()
        foreground = scope.launch {
            while (isActive) {
                delay(5_000)
                enqueueCall { runCatching { refresh() } }.join()
            }
        }
        remotePollJob?.cancel()
        remotePollJob = scope.launch(Dispatchers.IO) {
            while (isActive) {
                delay(800)
                val pair = findPendingRemoteRequest()
                val req = pair?.second
                val slotId = pair?.first?.slotId
                if (req != _state.value.remoteRequest || slotId != _state.value.remoteRequestSlotId) {
                    _state.update {
                        it.copy(
                            remoteRequest = req,
                            remoteRequestSlotId = slotId,
                            remoteRequestVaultName = pair?.first?.name,
                            remoteRequestBadgeColor = pair?.first?.badgeColor,
                        )
                    }
                }
            }
        }
    }

    /**
     * The app left the screen: stop taking part across all non-joining slots,
     * and schedule unified lock-all across every unlocked vault.
     */
    fun onBackground() {
        inFront = false
        askAtOnce.set(true)
        foreground?.cancel()
        foreground = null
        remotePollJob?.cancel()
        remotePollJob = null
        val stay = maxOf(
            StayUnlocked.millis(context),
            if (awaitingFilePicker) FILE_PICKER_GRACE_MS else 0L,
        )
        val atOnce = stay <= 0
        val deadline = if (stay > 0) SystemClock.elapsedRealtime() + stay else null
        val bgEpoch = synchronized(stateLock) {
            if (atOnce) {
                unlockedNow = false
                lockAt = null
                lockEpoch.incrementAndGet()
            } else {
                if (unlockedNow) lockAt = deadline
                lockEpoch.get()
            }
        }
        if (atOnce) locksAsked.incrementAndGet()
        lockLater?.cancel()
        lockLater = if (stay > 0) {
            scope.launch {
                delay(stay)
                run(null) {
                    if (inFront || lockEpoch.get() != bgEpoch) return@run
                    synchronized(stateLock) { lockAt = null }
                    lockAllIfUnlocked()
                    refresh(checkHealth = false)
                }
            }
        } else {
            null
        }
        run(null) {
            try {
                val anyUnlocked = anySlotUnlocked()
                if (stay > 0 && anyUnlocked) {
                    if (!inFront && lockEpoch.get() == bgEpoch) {
                        synchronized(stateLock) {
                            if (lockAt == null) lockAt = deadline
                        }
                    }
                } else if (anyUnlocked) {
                    synchronized(stateLock) { lockAt = null }
                    lockAllIfUnlocked()
                }
                refresh(checkHealth = false)
            } finally {
                if (atOnce) locksAsked.decrementAndGet()
            }
        }
        onlineAll(checkHealth = false) { dev ->
            if (dev.state() != DeviceState.JOINING) dev.goOffline()
        }
    }

    fun onScreenOff() {
        OtherFieldService.cancel()
        awaitingFilePicker = false
        clearPendingExport()
        askAtOnce.set(true)
        if (StayUnlocked.throughScreenOff(context)) return
        PendingSave.clear()
        SecretClipboard.clearNow(context)
        locksAsked.incrementAndGet()
        lockLater?.cancel()
        lockLater = null
        synchronized(stateLock) {
            unlockedNow = false
            lockAt = null
            lockEpoch.incrementAndGet()
        }
        run(null) {
            try {
                lockAllIfUnlocked()
                refresh(checkHealth = false)
            } finally {
                locksAsked.decrementAndGet()
            }
        }
    }

    fun onScreenOn() {
        SecretClipboard.clearIfDue(context)
        if (lockAt == null) return
        showLockedIfDue()
        run(null) { refresh(checkHealth = false) }
    }

    /**
     * Background sync across ALL enrolled slots on this phone without unlocking any vault.
     */
    fun syncInBackground(): Job = onlineAll(invalidatesHealth = true, checkHealth = false) { dev ->
        if (inFront) return@onlineAll
        val state = dev.state()
        if (state != DeviceState.LOCKED && state != DeviceState.UNLOCKED) return@onlineAll
        runCatching { dev.syncInBackground() }
    }

    private companion object {
        /** How long the system's list waits for [offer]: the system gives an answer some 5 seconds. */
        const val OFFER_MILLIS = 3_000L

        /** The most often the passwords are checked again with nothing the owner did and no change of the list. */
        const val HEALTH_EVERY_MS = 60_000L

        /** Bounded grace period while Android's system SAF file picker covers MainActivity. */
        const val FILE_PICKER_GRACE_MS = 60_000L

        /** Maximum size of an imported FIDO CXF JSON file (128 MiB), matching desktop. */
        const val MAX_IMPORT_BYTES = 128L * 1024L * 1024L

        /** Maximum size of an encrypted file attachment (10 MiB, ADR-0004). */
        const val MAX_ATTACHMENT_BYTES = 10L * 1024L * 1024L

        /** Maximum size of a verified `.osmbackup` archive (512 MiB), matching vault-core. */
        const val MAX_BACKUP_BYTES = 512L * 1024L * 1024L
    }

    private fun describe(error: MobileException): String = when (error) {
        is MobileException.Locked -> trText("The vault is locked")
        is MobileException.InvalidCredentials -> trText("That password was rejected")
        is MobileException.NotFound -> trText("That item is no longer in the vault")
        is MobileException.NoVault -> trText("This phone has no vault yet")
        is MobileException.VaultExists -> trText("This phone already has a vault")
        is MobileException.UnreadableVault -> trText("The vault on this phone cannot be opened")
        is MobileException.NotJoining -> trText("Start again with an invitation")
        is MobileException.PasswordTooShort -> trText("Use at least {min} characters", "min" to error.minimum)
        is MobileException.NotConfirmed -> trText("The other device did not confirm · nothing was changed")
        is MobileException.EnrollmentTimeout -> trText("Your other devices did not add this phone in time · cancel on the computer and try again")
        is MobileException.Removed -> trText("This phone was removed from the vault")
        is MobileException.InvalidInvitation -> trText("That is not an invitation · copy it again from your computer")
        is MobileException.NoOneTimeCode -> trText("This item has no one-time code")
        is MobileException.NoSuchField -> trText("This item no longer has that field · open it again")
        is MobileException.InvalidOrigin -> trText("Logins are filled only into https pages")
        is MobileException.NotForThisPage -> trText("That login is not saved for this page")
        is MobileException.NotALogin -> trText("Only a login can be filled")
        is MobileException.NotACard -> trText("Only a card can be filled into a card form")
        is MobileException.NotAnIdentity -> trText("Only an identity can be filled into an identity form")
        is MobileException.NotChosen -> trText("That login was not chosen for this app · choose it on this screen")
        is MobileException.NotForThisForm -> trText("That login is not one this form could be saved into")
        is MobileException.InvalidRequester -> trText("Open Secret Manager cannot tell who asks, so it fills nothing")
        is MobileException.PasskeyRefused -> trText("The site's request cannot be answered here · {reason}", "reason" to error.reason)
        is MobileException.PasskeyExists -> trText("Your vault already has a passkey for this account on this site")
        is MobileException.NotVerified -> trText("The site asks to verify it is you, which did not happen")
        is MobileException.InvalidItem -> error.reason
        is MobileException.ChangedElsewhere -> trText("This item changed since you opened it · open it again")
        is MobileException.InConflict -> trText("Two devices changed this item at once · choose a version on your computer")
        is MobileException.NotEditableHere -> trText("Identities are edited on your computer")
        is MobileException.InvalidImport -> error.reason
        is MobileException.NoImport -> trText("Choose an export file first")
        is MobileException.FileExists -> trText("A file of that name is already there")
        is MobileException.Network -> trText("Could not reach your other devices · {reason}", "reason" to error.reason)
        is MobileException.Storage -> trText("Something went wrong on this phone · {detail}", "detail" to error.reason)
        is MobileException.KeystoreUnavailable -> trText("This phone's keystore did not answer · try again")
        is MobileException.KeystoreLost -> trText("This phone no longer holds its network key · remove it on your computer and join again")
        is MobileException.UpdateVerificationFailed -> error.reason
        is MobileException.RecoveryNotEnabled -> trText("Enable backups with your vault recovery key first")
        is MobileException.InvalidBackup -> error.reason
    }
}

/**
 * The session's state as a screen reads it, collected on the main thread,
 * where screens are drawn: the session changes it from its own threads.
 * Collected in the screen's own context instead, a test's screen was once
 * redrawn on the thread that changed it, which Android refuses, and the
 * app then crashed when the screen closed.
 */
@Composable
fun VaultSession.screenState(): State<UiState> =
    state.collectAsStateWithLifecycle(context = Dispatchers.Main.immediate)

/** As the fill and save screens list logins and cards: by title. */
private fun List<ItemSummary>.byTitle() = sortedBy { it.title.lowercase() }
