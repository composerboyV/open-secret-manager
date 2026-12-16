// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import Foundation
import UIKit
import UniformTypeIdentifiers

/// What the app shows.
enum Screen: Equatable { case opening, noVault, joining, locked, unlocked, removed, unreadable }

/// An item being written: a new one when `detail` is nil, otherwise that
/// item as it was read. A save refused because the item changed elsewhere
/// opens it again with `draft`, what was typed put on top of the item as it
/// is now, and names what changed in `changedElsewhere`. A new item comes
/// with a password made for it, `generated`.
struct Editor: Hashable {
    let detail: ItemDetail?
    var draft: ItemDraft? = nil
    var changedElsewhere: [String] = []
    var generated: String? = nil
}

/// Non-secret metadata for a file staged in the item editor until Save.
struct PendingEditorAttachment: Identifiable, Hashable {
    let id: String
    let filename: String
    let mimeType: String?
    let size: UInt64
}

/// An item's versions, newest first, while its history is open.
struct History: Equatable {
    let detail: ItemDetail
    let versions: [HistoryEntry]
}

/// Non-secret display state for one configured vault slot on this iPhone.
struct VaultSlotUi: Identifiable, Equatable {
    var id: String { slotId }
    let slotId: String
    let name: String
    let badgeColor: String
    let order: UInt32
    let screen: Screen
    let active: Bool
    let itemCount: Int?
}

/// The device of the vault, as the screens use it. Every call to it runs off
/// the main thread, one at a time; the screens follow what is published.
@MainActor
final class VaultModel: ObservableObject {
    @Published private(set) var screen: Screen = .opening
    /// Configured vault workspaces on this phone, in display order (ADR-0005).
    @Published private(set) var slots: [VaultSlotUi] = []
    /// Currently viewed vault slot ID.
    @Published private(set) var activeSlotId: String = BiometricUnlock.defaultSlotId
    /// Number of simultaneously unlocked vault slots on this phone.
    @Published private(set) var unlockedSlotCount: Int = 0
    @Published private(set) var items: [ItemSummary] = []
    /// What each login that needs attention is told, by id; cleared when the vault locks, and kept nowhere else.
    @Published private(set) var attention: [String: [String]] = [:]
    /// Whether the check of the passwords is owed: at an unlock, after what the
    /// owner did (a save, a delete, a restore), when the list changed, and
    /// otherwise once a minute at most, since each check decrypts every item
    /// and holds the queue the device is used on.
    private var healthStale = true
    /// Counts what the owner has asked for: a check that began before the latest ask has not seen its effect and does not settle the debt.
    private var healthAsked = 0
    private var healthAt: TimeInterval?  // the device's uptime, which a changed clock does not move
    @Published private(set) var detail: ItemDetail?
    @Published private(set) var sync: SyncStatus?
    /// The code to compare with the inviting device's, while joining.
    @Published private(set) var joinCode: String?
    /// What is under way, while something takes a while.
    @Published private(set) var busy: String?
    /// The outcome of the last thing the owner did, to show once.
    @Published var notice: String?
    @Published private(set) var unreadable: String?
    /// While the editor is open.
    @Published private(set) var editor: Editor?
    /// Files staged in the item editor before Save (metadata only; temp URLs stay private).
    @Published private(set) var editorPendingAttachments: [PendingEditorAttachment] = []
    private var pendingEditorAttachmentURLs: [String: URL] = [:]
    /// While an item's history is open.
    @Published private(set) var history: History?
    /// The items deleted, while that list is open.
    @Published private(set) var deleted: [DeletedEntry]?
    /// The last unlock found records taken out of the vault's file.
    @Published private(set) var rowsChanged = false
    /// Total encrypted attachment bytes stored locally for the active unlocked vault (nil when locked).
    @Published private(set) var attachmentStorageBytes: UInt64? = nil
    /// Count of active item attachments missing local encrypted blobs (awaiting peer sync).
    @Published private(set) var missingAttachmentCount: UInt32 = 0
    /// Ephemeral in-memory result of an opt-in HIBP k-Anonymity check; cleared on lock or edits.
    @Published private(set) var breachReport: BreachCheckReport? = nil
    /// True while an opt-in HIBP k-Anonymity check is running.
    @Published private(set) var breachChecking = false
    /// Last local password-health map (without opt-in HIBP breach lines).
    private var baseAttention: [String: [String]] = [:]
    /// The screen that changes this phone's password is open.
    @Published private(set) var passwordChange = false
    /// The encrypted `.osmbackup` export and verification screen is open.
    @Published private(set) var backupScreen = false
    /// Whether this phone holds the vault recovery wrapper needed to write `.osmbackup` archives.
    @Published private(set) var recoveryEnabled = false
    /// Non-secret summary of the last completed encrypted `.osmbackup` export.
    @Published private(set) var lastBackupExport: BackupExportSummary?
    /// Non-secret summary of the last verified `.osmbackup` archive.
    @Published private(set) var lastBackupVerify: BackupVerificationSummary?
    /// Temporary private `.osmbackup` file staged for iOS's document exporter sheet; wiped on completion, cancel, or lock.
    @Published private(set) var backupExportFileURL: URL?
    /// The FIDO CXF import screen is open.
    @Published private(set) var cxfImport = false
    /// Non-secret preview of a chosen FIDO CXF file awaiting confirmation.
    @Published private(set) var importPreview: CxfImportSummary?
    /// The FIDO CXF export screen is open.
    @Published private(set) var cxfExport = false
    /// Non-secret summary of the last completed FIDO CXF export.
    @Published private(set) var lastExport: CxfExportSummary?
    /// Temporary private file staged for iOS's document exporter sheet; wiped on completion, cancel, or lock.
    @Published private(set) var exportFileURL: URL?
    /// Temporary decrypted attachment staged for iOS's document exporter sheet; wiped on completion, cancel, or lock.
    @Published private(set) var attachmentExportURL: URL?
    /// The settings list is open: what is not about one item.
    @Published private(set) var settings = false
    /// Standalone password & passphrase generator screen is open.
    @Published private(set) var generator = false
    /// Track 1 remote browsers management & pairing screen is open.
    @Published private(set) var remoteBrowsers = false
    /// Optional WebSocket relay URL recorded in the vault.
    @Published private(set) var relayWsUrl = ""
    /// Paired Track 1 remote thin browsers stored in isolated `browsers.sqlite3`.
    @Published private(set) var pairedBrowsers: [PairedBrowserInfo] = []
    /// Active `OSM-BROWSER1-` link code awaiting a browser connection.
    @Published private(set) var browserPairStart: BrowserPairingStart?
    /// Incoming remote browser awaiting 6-digit SAS confirmation.
    @Published private(set) var browserPairPrompt: BrowserPairingPrompt?
    /// Incoming Track 1 remote browser fill/passkey request awaiting approval.
    @Published private(set) var remoteRequest: RemoteBrowserRequest?
    /// Slot ID, display name, and badge color of the vault that received `remoteRequest`.
    @Published private(set) var remoteRequestSlotId: String?
    @Published private(set) var remoteRequestVaultName: String?
    @Published private(set) var remoteRequestBadgeColor: String?
    /// Opt-in 24-hour periodic update check preference (default OFF).
    @Published var periodicUpdateCheckEnabled: Bool = UpdateChecker.isPeriodicEnabled() {
        didSet {
            if oldValue != periodicUpdateCheckEnabled {
                UpdateChecker.setPeriodicEnabled(periodicUpdateCheckEnabled)
            }
        }
    }
    /// Latest manual or periodic 2-of-2 update check result shown in Settings.
    @Published private(set) var updateResult: UpdateCheckResult?
    /// Quiet notice shown on the unlocked items list when a periodic check finds a newer release.
    @Published private(set) var periodicUpdate: UpdateCheckResult?
    /// True while a manual update check is in flight.
    @Published private(set) var checkingUpdates = false
    /// Error message from the last manual update check.
    @Published private(set) var updateError: String?
    /// Slot-scoped Face ID / Touch ID storage (default slot uses legacy `"device"` account tag).
    var biometric: BiometricUnlock { BiometricUnlock(slotId: activeSlotId) }

    private let queue = DispatchQueue(label: "org.opensecretmanager.device")
    private var dataDirURL: URL?
    private var slotInfos: [VaultSlotInfo] = []
    private var slotDevices: [String: Device] = [:]
    private var slotUnreadable: [String: String] = [:]
    private var device: Device? { slotDevices[activeSlotId] }
    private var refresher: Task<Void, Never>?
    private var remotePoller: Task<Void, Never>?
    private var browserPairTask: Task<Void, Never>?
    private var postUnlockTask: Task<Void, Never>?
    private var updateCheckTask: Task<Void, Never>?
    private var deferredHealthPending = false
    private var pendingExportDir: URL?
    private var pendingExportSummary: CxfExportSummary?
    private var pendingBackupExportDir: URL?
    private var pendingBackupExportSummary: BackupExportSummary?
    private var pendingAttachmentExportDir: URL?
    private var pendingAttachmentExportName: String?
    /// Whether the vault, shown locked when the app opens or comes back,
    /// asks for a face or a finger at once: not after the owner's own Lock,
    /// and once only, so that a cancel leaves the button.
    private var askAtOnce = true
    /// A face or a finger is being asked for: a second ask would cancel it.
    private var asking = false

    private func onQueue<T>(_ work: @escaping () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            queue.async { continuation.resume(with: Result { try work() }) }
        }
    }

    private func markHealthStale() {
        healthStale = true
        healthAsked += 1
    }

    /// Runs `work` with the device, showing `busy` meanwhile and any failure,
    /// then reads where the device stands. Pass `invalidatesHealth: true` only
    /// for calls that unlock, sync, or write items, so reads and `goOnline` do
    /// not trigger a full password-health scan. Pass `checkHealth: false` to
    /// publish updated state immediately and defer `passwordHealth()`.
    @discardableResult
    private func call<T>(
        _ busy: String? = nil,
        invalidatesHealth: Bool = false,
        checkHealth: Bool = true,
        _ work: @escaping (Device) throws -> T
    ) async -> T? {
        guard let device else { return nil }
        if invalidatesHealth { markHealthStale() }
        if let busy {
            self.busy = busy
            notice = nil
        }
        defer { if busy != nil { self.busy = nil } }
        do {
            let result = try await onQueue { try work(device) }
            // A refresh that ran meanwhile saw the vault as it was.
            if invalidatesHealth { markHealthStale() }
            await refresh(checkHealth: checkHealth)
            return result
        } catch MobileError.UnreadableVault(let reason) {
            screen = .unreadable
            unreadable = reason
        } catch {
            notice = describe(error)
            if invalidatesHealth { markHealthStale() }
            await refresh(checkHealth: checkHealth)
        }
        return nil
    }

    private static func screenOf(_ state: DeviceState) -> Screen {
        switch state {
        case .noVault: .noVault
        case .joining: .joining
        case .locked: .locked
        case .unlocked: .unlocked
        case .removed: .removed
        }
    }

    /// Reads where every vault slot stands, and what the active unlocked vault holds.
    private func refresh(checkHealth: Bool = true) async {
        let activeId = activeSlotId
        let infos = slotInfos
        let devices = slotDevices
        let unreadableMap = slotUnreadable
        let activeDevice = devices[activeId]
        let asked = healthAsked
        let (stale, checkedAt, shown) = (healthStale, healthAt, self.items)

        struct RefreshSnapshot {
            let activeScreen: Screen
            let activeUnreadable: String?
            let slotUis: [VaultSlotUi]
            let unlockedCount: Int
            let items: [ItemSummary]
            let attention: [String: [String]]?
            let sync: SyncStatus?
            let rowsChanged: Bool
            let attachmentBytes: UInt64?
            let missingAttachments: UInt32
            let recoveryEnabled: Bool
            let paired: [PairedBrowserInfo]
            let wsUrl: String?
            let remote: (VaultSlotInfo, RemoteBrowserRequest)?
        }

        guard let snap = try? await onQueue({ () -> RefreshSnapshot in
            let activeBad = unreadableMap[activeId]
            let activeState = activeDevice?.state()
            let activeScreen: Screen = if activeBad != nil {
                .unreadable
            } else if let activeState {
                Self.screenOf(activeState)
            } else {
                .opening
            }
            let items = activeScreen == .unlocked && activeDevice != nil
                ? ((try? activeDevice!.items()) ?? []).sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
                : []
            var unlockedCount = 0
            let slotUis: [VaultSlotUi] = infos.map { info in
                let bad = unreadableMap[info.slotId]
                let dev = devices[info.slotId]
                let slotScreen: Screen = if bad != nil {
                    .unreadable
                } else if let dev {
                    Self.screenOf(dev.state())
                } else {
                    .opening
                }
                if slotScreen == .unlocked { unlockedCount += 1 }
                let count: Int? = if slotScreen == .unlocked {
                    info.slotId == activeId ? items.count : (try? dev?.items().count)
                } else {
                    nil
                }
                return VaultSlotUi(
                    slotId: info.slotId,
                    name: info.name,
                    badgeColor: info.badgeColor,
                    order: info.order,
                    screen: slotScreen,
                    active: info.slotId == activeId,
                    itemCount: count
                )
            }
            var attention: [String: [String]]? = nil
            if activeScreen != .unlocked || activeDevice == nil {
                attention = [:]
            } else if checkHealth && (stale || checkedAt.map({ ProcessInfo.processInfo.systemUptime - $0 >= 60 }) != false
                        || items != shown) {
                #if DEBUG
                TestSupport.noteHealthCheck()
                #endif
                attention = (try? activeDevice!.passwordHealth()).map(attentionOf)
            }
            let paired = activeDevice?.pairedBrowsers() ?? []
            let wsUrl = activeScreen == .unlocked ? (try? activeDevice?.relayWsUrl()) ?? nil : nil
            let attachmentBytes: UInt64? = activeScreen == .unlocked ? (try? activeDevice?.attachmentStorageBytes()) : nil
            let missingAttachments: UInt32 = activeScreen == .unlocked ? ((try? activeDevice?.missingAttachmentCount()) ?? 0) : 0
            let recoveryEnabled: Bool = activeScreen == .unlocked ? ((try? activeDevice?.recoveryEnabled()) ?? false) : false
            let orderedInfos = infos.sorted { ($0.slotId == activeId ? 0 : 1) < ($1.slotId == activeId ? 0 : 1) }
            var foundRemote: (VaultSlotInfo, RemoteBrowserRequest)? = nil
            for info in orderedInfos {
                if let dev = devices[info.slotId], let req = (try? dev.remoteBrowserRequest()) ?? nil {
                    foundRemote = (info, req)
                    break
                }
            }
            return RefreshSnapshot(
                activeScreen: activeScreen,
                activeUnreadable: activeBad,
                slotUis: slotUis,
                unlockedCount: unlockedCount,
                items: items,
                attention: attention,
                sync: activeDevice?.syncStatus(),
                rowsChanged: activeScreen == .unlocked && activeDevice?.rowsChanged() == true,
                attachmentBytes: attachmentBytes,
                missingAttachments: missingAttachments,
                recoveryEnabled: recoveryEnabled,
                paired: paired,
                wsUrl: wsUrl,
                remote: foundRemote
            )
        }) else { return }

        guard activeId == activeSlotId else { return }
        screen = snap.activeScreen
        unreadable = snap.activeUnreadable
        slots = snap.slotUis
        unlockedSlotCount = snap.unlockedCount
        let itemsChanged = snap.activeScreen != .unlocked || snap.items != self.items
        if itemsChanged {
            self.breachReport = nil
        }
        self.items = snap.items
        if let attention = snap.attention {
            self.baseAttention = attention
            if asked == healthAsked { healthStale = snap.activeScreen != .unlocked }
            healthAt = snap.activeScreen == .unlocked ? ProcessInfo.processInfo.systemUptime : nil
        }
        self.attention = Self.mergeBreachAttention(baseAttention, breach: breachReport)
        self.sync = snap.sync
        self.rowsChanged = snap.rowsChanged
        self.attachmentStorageBytes = snap.attachmentBytes
        self.missingAttachmentCount = snap.missingAttachments
        self.recoveryEnabled = snap.recoveryEnabled
        self.pairedBrowsers = snap.paired
        if let wsUrl = snap.wsUrl, !wsUrl.isEmpty { self.relayWsUrl = wsUrl }
        if self.remoteRequest != snap.remote?.1 || self.remoteRequestSlotId != snap.remote?.0.slotId {
            self.remoteRequest = snap.remote?.1
            self.remoteRequestSlotId = snap.remote?.0.slotId
            self.remoteRequestVaultName = snap.remote?.0.name
            self.remoteRequestBadgeColor = snap.remote?.0.badgeColor
        }
        if let detail, !(screen == .unlocked && items.contains { $0.id == detail.id }) { self.detail = nil }
        if screen != .joining { joinCode = nil }
        if screen != .unlocked {
            breachReport = nil
            baseAttention = [:]
            editor = nil
            history = nil
            deleted = nil
            passwordChange = false
            backupScreen = false
            recoveryEnabled = false
            lastBackupExport = nil
            lastBackupVerify = nil
            cxfImport = false
            importPreview = nil
            cxfExport = false
            lastExport = nil
            clearPendingExport()
            settings = false
            generator = false
            remoteBrowsers = false
            browserPairStart = nil
            browserPairPrompt = nil
            browserPairTask?.cancel()
            browserPairTask = nil
        }
    }

    private static func mergeBreachAttention(
        _ local: [String: [String]],
        breach: BreachCheckReport?
    ) -> [String: [String]] {
        guard let breach, !breach.breached.isEmpty else { return local }
        var merged = local
        for hit in breach.breached {
            let line = hit.count == 1
                ? L("Found in 1 known data breach.")
                : L("Found in %llu known data breaches.", hit.count)
            var existing = merged[hit.id] ?? []
            existing.insert(line, at: 0)
            merged[hit.id] = existing
        }
        return merged
    }

    /// Opt-in manual HIBP k-Anonymity check of unlocked login passwords (never runs automatically).
    func checkBreachedPasswords() {
        guard !breachChecking, screen == .unlocked, let activeDev = device else { return }
        let slotId = activeSlotId
        breachChecking = true
        notice = nil
        Task {
            do {
                let plan = try await onQueue { try activeDev.startBreachCheck() }
                if plan.prefixes.isEmpty {
                    let empty = BreachCheckReport(breached: [], checkedLogins: 0, truncated: false)
                    if activeSlotId == slotId && screen == .unlocked {
                        breachReport = empty
                        notice = L("No login passwords to check")
                    }
                    breachChecking = false
                    return
                }
                let ranges = try await BreachChecker.fetchRanges(prefixes: plan.prefixes)
                let report = try await onQueue { try activeDev.finishBreachCheck(ranges: ranges) }
                if activeSlotId == slotId && screen == .unlocked {
                    breachReport = report
                    attention = Self.mergeBreachAttention(baseAttention, breach: report)
                    if report.checkedLogins == 0 {
                        notice = L("No login passwords to check")
                    } else if report.breached.isEmpty {
                        notice = L("No breached passwords found (%u checked)", report.checkedLogins)
                    } else if report.breached.count == 1 {
                        notice = L("Checked %u logins · 1 breached", report.checkedLogins)
                    } else {
                        notice = L("Checked %u logins · %d breached", report.checkedLogins, report.breached.count)
                    }
                }
            } catch {
                _ = try? await onQueue { activeDev.cancelBreachCheck() }
                if let mobileError = error as? MobileError {
                    notice = describe(mobileError)
                } else {
                    notice = L("Could not complete breached password check")
                }
            }
            breachChecking = false
        }
    }

    private func openDevice() async {
        Self.cleanupStaleCxfTemps()
        do {
            let folder = try DeviceFolder.url()
            dataDirURL = folder
            #if DEBUG
            TestSupport.prepareOnce(folder)
            #endif
            let (infos, devices, unreadableMap) = try await onQueue { () -> ([VaultSlotInfo], [String: Device], [String: String]) in
                let loaded = try listVaultSlots(dataDir: folder.path)
                var devs: [String: Device] = [:]
                var bad: [String: String] = [:]
                for slot in loaded {
                    do {
                        let opened = try Device.open(folder: slot.folderPath, keystore: KeychainKeystore.shared)
                        if slot.slotId == BiometricUnlock.defaultSlotId {
                            EarlierAppLogins.move(into: opened)
                        }
                        devs[slot.slotId] = opened
                    } catch MobileError.UnreadableVault(let reason) {
                        bad[slot.slotId] = reason
                    } catch {
                        bad[slot.slotId] = error.localizedDescription
                    }
                }
                return (loaded, devs, bad)
            }
            slotInfos = infos
            slotDevices = devices
            slotUnreadable = unreadableMap
            if !infos.contains(where: { $0.slotId == activeSlotId }) {
                activeSlotId = infos.first?.slotId ?? BiometricUnlock.defaultSlotId
            }
            await refresh()
        } catch MobileError.UnreadableVault(let reason) {
            screen = .unreadable
            unreadable = reason
        } catch {
            screen = .unreadable
            unreadable = describe(error)
        }
    }

    /// Switches the active displayed vault slot without locking any other unlocked vault.
    func selectSlot(_ slotId: String) {
        guard slotId != activeSlotId, slotInfos.contains(where: { $0.slotId == slotId }) else { return }
        clearActiveSubscreens()
        activeSlotId = slotId
        relayWsUrl = ""
        markHealthStale()
        Task { await refresh(checkHealth: true) }
    }

    /// Creates a new isolated vault slot (`0700` directory) and switches to it so the owner can join a vault.
    func createSlot(name: String, badgeColor: String?) {
        guard let folder = dataDirURL else { return }
        Task {
            busy = L("Creating vault…")
            notice = nil
            defer { busy = nil }
            do {
                let (created, opened) = try await onQueue { () -> (VaultSlotInfo, Device) in
                    let info = try createVaultSlot(dataDir: folder.path, name: name, badgeColor: badgeColor)
                    let dev = try Device.open(folder: info.folderPath, keystore: KeychainKeystore.shared)
                    return (info, dev)
                }
                slotInfos.append(created)
                slotDevices[created.slotId] = opened
                slotUnreadable.removeValue(forKey: created.slotId)
                clearActiveSubscreens()
                activeSlotId = created.slotId
                relayWsUrl = ""
                notice = L("Added vault %@", created.name)
                await refresh(checkHealth: false)
            } catch {
                notice = describe(error)
                await refresh(checkHealth: false)
            }
        }
    }

    /// Renames and/or recolors a configured vault slot in `vaults.json`.
    func renameSlot(_ slotId: String, name: String, badgeColor: String?) {
        guard let folder = dataDirURL else { return }
        Task {
            do {
                let updated = try await onQueue {
                    try renameVaultSlot(dataDir: folder.path, slotId: slotId, name: name, badgeColor: badgeColor)
                }
                if let idx = slotInfos.firstIndex(where: { $0.slotId == updated.slotId }) {
                    slotInfos[idx] = updated
                }
                notice = L("Vault updated")
                await refresh(checkHealth: false)
            } catch {
                notice = describe(error)
            }
        }
    }

    /// Removes a vault slot from this phone (refuses removing the last remaining vault).
    func removeSlot(_ slotId: String) {
        guard let folder = dataDirURL else { return }
        guard slotInfos.count > 1 else {
            notice = L("At least one vault must remain on this phone.")
            return
        }
        Task {
            let removedDevice = slotDevices.removeValue(forKey: slotId)
            do {
                let remaining = try await onQueue { () -> [VaultSlotInfo] in
                    if let removedDevice {
                        removedDevice.cancelBrowserPairing()
                        removedDevice.goOffline()
                        removedDevice.lock()
                    }
                    return try removeVaultSlot(dataDir: folder.path, slotId: slotId)
                }
                BiometricUnlock(slotId: slotId).disable()
                slotInfos = remaining
                slotUnreadable.removeValue(forKey: slotId)
                if activeSlotId == slotId {
                    clearActiveSubscreens()
                    activeSlotId = remaining.first?.slotId ?? BiometricUnlock.defaultSlotId
                    relayWsUrl = ""
                }
                notice = L("Vault removed")
                markHealthStale()
                await refresh(checkHealth: true)
            } catch {
                if let removedDevice { slotDevices[slotId] = removedDevice }
                notice = describe(error)
                await refresh(checkHealth: false)
            }
        }
    }

    /// Locks only `slotId`, leaving any other simultaneously unlocked vaults open.
    func lockSlot(_ slotId: String) {
        askAtOnce = false
        guard let target = slotDevices[slotId] else { return }
        if slotId == activeSlotId {
            clearActiveSubscreens()
        }
        Task {
            _ = try? await onQueue {
                target.cancelBrowserPairing()
                target.lock()
            }
            markHealthStale()
            await refresh(checkHealth: false)
        }
    }

    /// Zero-plaintext cross-vault Copy or Move between two simultaneously unlocked vaults.
    func copyOrMoveItem(_ item: ItemDetail, destSlotId: String, moveItem: Bool) {
        guard let srcDev = device, let dstDev = slotDevices[destSlotId] else { return }
        let destName = slotInfos.first(where: { $0.slotId == destSlotId })?.name ?? destSlotId
        Task {
            busy = moveItem ? L("Moving…") : L("Copying…")
            notice = nil
            defer { busy = nil }
            do {
                _ = try await onQueue {
                    try copyOrMoveItemBetweenDevices(
                        source: srcDev,
                        dest: dstDev,
                        itemId: item.id,
                        expectedRevision: item.revision,
                        moveItem: moveItem
                    )
                }
                if moveItem { detail = nil }
                notice = moveItem
                    ? L("Moved %@ to %@", item.title, destName)
                    : L("Copied %@ to %@", item.title, destName)
                markHealthStale()
                await refresh(checkHealth: true)
            } catch {
                notice = describe(error)
                await refresh(checkHealth: false)
            }
        }
    }

    private func clearActiveSubscreens() {
        detail = nil
        editor = nil
        history = nil
        deleted = nil
        passwordChange = false
        backupScreen = false
        lastBackupExport = nil
        lastBackupVerify = nil
        cxfImport = false
        importPreview = nil
        cxfExport = false
        lastExport = nil
        clearPendingExport()
        settings = false
        generator = false
        remoteBrowsers = false
        browserPairStart = nil
        browserPairPrompt = nil
        browserPairTask?.cancel()
        browserPairTask = nil
    }

    /// Runs deferred password-health scanning, network participation, and any
    /// opt-in 24-hour update check in a follow-up non-blocking turn after
    /// unlocked items have already been published.
    private func schedulePostUnlock() {
        guard screen == .unlocked else { return }
        let activeDevice = device
        postUnlockTask?.cancel()
        deferredHealthPending = true
        postUnlockTask = Task { [weak self] in
            defer { self?.deferredHealthPending = false }
            guard let self, !Task.isCancelled, self.device === activeDevice, self.screen == .unlocked else { return }
            await self.refresh(checkHealth: true)
            guard !Task.isCancelled, self.device === activeDevice, self.screen == .unlocked else { return }
            await self.call(checkHealth: false) { try? $0.goOnline() }
        }
        maybeRunPeriodicUpdateCheck()
    }

    func unlock(password: String, keepForBiometrics: Bool) {
        Task {
            if keepForBiometrics {
                guard var wrappingKey = await call(L("Unlocking…"), invalidatesHealth: true, checkHealth: false, { device -> Data in
                    let key = try device.unlockForBiometric(password: password)
                    EarlierAppLogins.move(into: device)
                    return key
                }) else { return }
                if !biometric.keepWrappingKey(&wrappingKey) {
                    notice = L("Set a passcode on this phone to unlock with %@", biometric.name)
                }
            } else {
                guard await call(L("Unlocking…"), invalidatesHealth: true, checkHealth: false, { device -> Void in
                    try device.unlock(password: password)
                    EarlierAppLogins.move(into: device)
                }) != nil else { return }
            }
            schedulePostUnlock()
        }
    }

    func unlockWithBiometrics() {
        guard !asking else { return }
        asking = true
        Task {
            let biometric = biometric
            let reason = L("Unlock the vault")
            let keyBox: BiometricKeyBuffer?
            let legacyPassword: String?
            do {
                let outcome = await withCheckedContinuation { continuation in
                    DispatchQueue.global().async { continuation.resume(returning: biometric.read(reason: reason)) }
                }
                asking = false
                switch outcome {
                case let .wrappingKey(key):
                    keyBox = BiometricKeyBuffer(key)
                    legacyPassword = nil
                case let .legacyPassword(kept):
                    keyBox = nil
                    legacyPassword = kept
                case .cancelled:
                    return
                case let .failed(reason):
                    notice = reason
                    return
                }
            }
            if let keyBox {
                guard let device else {
                    keyBox.wipe()
                    return
                }
                markHealthStale()
                busy = L("Unlocking…")
                notice = nil
                var unlocked = false
                do {
                    try await onQueue {
                        var key = keyBox.take()
                        defer { BiometricUnlock.zero(&key) }
                        try device.unlockWithKey(wrappingKey: key)
                        EarlierAppLogins.move(into: device)
                    }
                    markHealthStale()
                    await refresh(checkHealth: false)
                    unlocked = true
                } catch MobileError.UnreadableVault(let reason) {
                    keyBox.wipe()
                    screen = .unreadable
                    unreadable = reason
                } catch MobileError.InvalidCredentials {
                    keyBox.wipe()
                    biometric.disable()
                    notice = describe(MobileError.InvalidCredentials)
                    await refresh(checkHealth: false)
                } catch {
                    keyBox.wipe()
                    notice = describe(error)
                    await refresh(checkHealth: false)
                }
                busy = nil
                guard unlocked else { return }
                schedulePostUnlock()
            } else if let kept = legacyPassword {
                guard var upgradedKey = await call(L("Unlocking…"), invalidatesHealth: true, checkHealth: false, { device -> Data in
                    let key = try device.unlockForBiometric(password: kept)
                    EarlierAppLogins.move(into: device)
                    return key
                }) else { return }
                _ = biometric.keepWrappingKey(&upgradedKey)
                schedulePostUnlock()
            }
        }
    }

    /// Runs a manual opt-in 2-of-2 verified update check from Settings.
    func checkForUpdatesNow() {
        guard !checkingUpdates else { return }
        checkingUpdates = true
        updateError = nil
        updateCheckTask?.cancel()
        updateCheckTask = Task { [weak self] in
            guard let self else { return }
            defer { self.checkingUpdates = false }
            do {
                let found = try await UpdateChecker.checkForUpdates()
                guard !Task.isCancelled else { return }
                UpdateChecker.markChecked()
                self.updateResult = found
                self.periodicUpdate = found.available ? found : nil
            } catch is CancellationError {
                return
            } catch {
                guard !Task.isCancelled else { return }
                self.updateResult = nil
                let message = (error as? MobileError).map(describe)
                    ?? (error as? LocalizedError)?.errorDescription
                    ?? error.localizedDescription
                self.updateError = message.isEmpty ? L("Could not check for updates") : message
            }
        }
    }

    /// Runs the optional 24-hour check only when the owner explicitly enabled it.
    private func maybeRunPeriodicUpdateCheck() {
        guard UpdateChecker.shouldRunPeriodicCheck() else { return }
        UpdateChecker.markChecked()
        updateCheckTask?.cancel()
        updateCheckTask = Task { [weak self] in
            guard let self else { return }
            guard let found = try? await UpdateChecker.checkForUpdates(),
                  !Task.isCancelled else { return }
            self.updateResult = found
            if found.available {
                self.periodicUpdate = found
            }
        }
    }

    /// Locks ALL unlocked vaults on this phone simultaneously (ADR-0005 lock-all invariant).
    func lock() {
        askAtOnce = false
        postUnlockTask?.cancel()
        postUnlockTask = nil
        deferredHealthPending = false
        updateCheckTask?.cancel()
        updateCheckTask = nil
        checkingUpdates = false
        let devices = Array(slotDevices.values)
        Task {
            clearActiveSubscreens()
            _ = try? await onQueue {
                for dev in devices {
                    dev.cancelBrowserPairing()
                    dev.lock()
                }
            }
            markHealthStale()
            await refresh(checkHealth: false)
        }
    }

    func joinStart(_ invitation: String) {
        Task {
            let trimmed = invitation.trimmingCharacters(in: .whitespacesAndNewlines)
            if let code = await call(L("Reaching the inviting device…"), { try $0.joinStart(invitation: trimmed) }) {
                joinCode = code
            }
        }
    }

    func joinFinish(_ password: String) {
        Task {
            if await call(L("Waiting for your other devices to add this phone…"), invalidatesHealth: true, { try $0.joinFinish(password: password) }) != nil {
                joinCode = nil
                notice = L("Joined · the vault arrives as it syncs")
            }
        }
    }

    func cancelJoin() {
        Task {
            joinCode = nil
            await call { $0.cancelJoin() }
        }
    }

    func syncNow() {
        Task { await call(L("Syncing…"), invalidatesHealth: true) { _ = try $0.syncNow() } }
    }

    func open(_ id: String) {
        Task {
            if let detail = await call(nil, { try $0.item(id: id) }) { self.detail = detail }
        }
    }

    func close() {
        detail = nil
    }

    func startNew() {
        clearPendingEditorAttachments()
        editor = Editor(detail: nil, generated: generatePassword())
    }

    func startEdit(_ detail: ItemDetail) {
        clearPendingEditorAttachments()
        editor = Editor(detail: detail)
        #if DEBUG
        TestSupport.changeWhileEditing(detail.id)
        #endif
    }

    func closeEditor() {
        clearPendingEditorAttachments()
        editor = nil
    }

    /// Stages a security-scoped file URL (bounded to 10 MiB) into a private temporary file
    /// for the open item editor until Save, Cancel, or Lock.
    func stageEditorAttachment(url: URL) {
        guard let currentEditor = editor else { return }
        let filename = url.lastPathComponent.isEmpty ? "attachment" : url.lastPathComponent
        let mimeType = UTType(filenameExtension: url.pathExtension)?.preferredMIMEType
        Task {
            busy = L("Staging file…")
            notice = nil
            defer { busy = nil }
            let temp = FileManager.default.temporaryDirectory
                .appendingPathComponent("osm-att-stage-\(UUID().uuidString).bin")
            var kept = false
            defer { if !kept { Self.wipeAndRemove(temp) } }
            do {
                let copied = try Self.copyBoundedSecurityScoped(from: url, to: temp, maxBytes: Self.maxAttachmentBytes)
                guard copied else {
                    notice = L("That file is larger than the 10 MiB limit")
                    return
                }
                let attrs = try FileManager.default.attributesOfItem(atPath: temp.path)
                let size = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
                if editor == currentEditor && editorPendingAttachments.count < 16 {
                    let id = UUID().uuidString
                    pendingEditorAttachmentURLs[id] = temp
                    editorPendingAttachments.append(
                        PendingEditorAttachment(id: id, filename: filename, mimeType: mimeType, size: size)
                    )
                    kept = true
                }
            } catch {
                notice = describe(error)
            }
        }
    }

    /// Discards a staged editor attachment and wipes its temporary file.
    func discardEditorAttachment(_ attachment: PendingEditorAttachment) {
        editorPendingAttachments.removeAll { $0.id == attachment.id }
        if let url = pendingEditorAttachmentURLs.removeValue(forKey: attachment.id) {
            Self.wipeAndRemove(url)
        }
    }

    private func clearPendingEditorAttachments() {
        let urls = Array(pendingEditorAttachmentURLs.values)
        pendingEditorAttachmentURLs.removeAll()
        editorPendingAttachments.removeAll()
        for url in urls {
            Self.wipeAndRemove(url)
        }
    }

    /// Saves the editor's draft: a new item, or an edit of the item as it was read,
    /// plus any attachment removals or staged files queued in the editor.
    func save(_ draft: ItemDraft, removeAttachmentIds: [String] = []) {
        guard let device else { return }
        let editing = editor?.detail
        Task {
            busy = L("Saving…")
            notice = nil
            defer { busy = nil }
            do {
                let id = try await onQueue { () -> String in
                    if let editing {
                        try device.updateItem(id: editing.id, revision: editing.revision, draft: draft)
                        return editing.id
                    }
                    return try device.createItem(draft: draft)
                }
                let pending = editorPendingAttachments
                let pendingPairs: [(PendingEditorAttachment, URL)] = pending.compactMap { meta in
                    guard let url = pendingEditorAttachmentURLs.removeValue(forKey: meta.id) else { return nil }
                    return (meta, url)
                }
                editorPendingAttachments.removeAll()
                let (saved, failedAttachmentName) = try await onQueue { () -> (ItemDetail, String?) in
                    defer {
                        for (_, url) in pendingPairs {
                            Self.wipeAndRemove(url)
                        }
                    }
                    var current = try device.item(id: id)
                    var firstFailure: String? = nil
                    for attId in removeAttachmentIds {
                        if current.attachments.contains(where: { $0.id == attId }) {
                            _ = try device.removeAttachment(itemId: id, expectedRevision: current.revision, attachmentId: attId)
                            current = try device.item(id: id)
                        }
                    }
                    for (meta, url) in pendingPairs {
                        defer { Self.wipeAndRemove(url) }
                        do {
                            _ = try device.attachFile(
                                itemId: id,
                                expectedRevision: current.revision,
                                sourcePath: url.path,
                                filename: meta.filename,
                                mimeType: meta.mimeType
                            )
                            current = try device.item(id: id)
                        } catch {
                            if firstFailure == nil { firstFailure = meta.filename }
                        }
                    }
                    return (try device.item(id: id), firstFailure)
                }
                editor = nil
                detail = saved
                if let failedAttachmentName {
                    notice = L("Item saved, but %@ could not be attached", failedAttachmentName)
                } else {
                    notice = editing == nil ? L("Item created") : L("Changes saved")
                }
            } catch MobileError.ChangedElsewhere {
                // What was read is out of date: what was typed is put on top
                // of the item as it is now, and the edit stays open. The
                // item is read before the edit is moved, so a change between
                // the two is refused again rather than undone.
                guard let editing else { return }
                do {
                    let (current, edit) = try await onQueue { () -> (ItemDetail, RebasedEdit) in
                        let current = try device.item(id: editing.id)
                        return (current, try device.rebaseEdit(id: editing.id, revision: editing.revision, draft: draft))
                    }
                    editor = Editor(detail: current, draft: edit.draft, changedElsewhere: edit.changedElsewhere)
                    notice = L("Changed on another device meanwhile · your changes are kept")
                } catch {
                    // It cannot be moved (it is now in conflict, or gone):
                    // show the item as it is now.
                    clearPendingEditorAttachments()
                    editor = nil
                    detail = try? await onQueue { try device.item(id: editing.id) }
                    notice = describe(MobileError.ChangedElsewhere)
                }
            } catch {
                notice = describe(error)
            }
            // A write that does not go through `call` may have changed a password too.
            markHealthStale()
            await refresh()
        }
    }

    /// Deletes the item as it was read, on every device.
    func delete(_ item: ItemDetail) {
        Task {
            if await call(nil, invalidatesHealth: true, { try $0.deleteItem(id: item.id, revision: item.revision) }) != nil {
                detail = nil
                notice = L("Item deleted")
            }
        }
    }

    /// Removes `passkey` of the login `item` shows, on every device, and shows the login as it is then.
    func removePasskey(_ item: ItemDetail, _ passkey: PasskeyDetail) {
        Task {
            if let shown = await call(nil, { device -> ItemDetail in
                try device.removePasskey(id: item.id, revision: item.revision, credentialId: passkey.credentialId)
                return try device.item(id: item.id)
            }) {
                detail = shown
                notice = L("Passkey removed")
            }
        }
    }

    /// Streams a security-scoped file URL (bounded to 10 MiB) into a private temporary file,
    /// encrypts and attaches it in Rust, and wipes the temporary file unconditionally.
    func attachFile(_ item: ItemDetail, url: URL) {
        guard let device else { return }
        let filename = url.lastPathComponent.isEmpty ? "attachment" : url.lastPathComponent
        let mimeType = UTType(filenameExtension: url.pathExtension)?.preferredMIMEType
        Task {
            busy = L("Attaching file…")
            notice = nil
            defer { busy = nil }
            let temp = FileManager.default.temporaryDirectory
                .appendingPathComponent("osm-att-attach-\(UUID().uuidString).bin")
            defer { Self.wipeAndRemove(temp) }
            do {
                let copied = try Self.copyBoundedSecurityScoped(from: url, to: temp, maxBytes: Self.maxAttachmentBytes)
                guard copied else {
                    notice = L("That file is larger than the 10 MiB limit")
                    return
                }
                let result: (AttachmentSummary, ItemDetail) = try await onQueue {
                    let summary = try device.attachFile(
                        itemId: item.id,
                        expectedRevision: item.revision,
                        sourcePath: temp.path,
                        filename: filename,
                        mimeType: mimeType
                    )
                    let updated = try device.item(id: item.id)
                    return (summary, updated)
                }
                detail = result.1
                notice = L("%@ attached", result.0.filename)
                await refresh()
            } catch {
                notice = describe(error)
                await refresh()
            }
        }
    }

    /// Decrypts and verifies `attachment` directly from Rust into a private temporary directory,
    /// then opens iOS's document exporter sheet.
    func prepareAttachmentExport(_ item: ItemDetail, _ attachment: AttachmentSummary) {
        guard let device else { return }
        Task {
            clearPendingExport()
            busy = L("Preparing file…")
            notice = nil
            defer { busy = nil }
            let dir = FileManager.default.temporaryDirectory
                .appendingPathComponent("osm-att-export-\(UUID().uuidString)", isDirectory: true)
            let safeName = attachment.filename.replacingOccurrences(of: "/", with: "_")
            let fileURL = dir.appendingPathComponent(safeName.isEmpty ? "attachment" : safeName)
            do {
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                _ = try await onQueue {
                    try device.exportAttachmentToFile(
                        itemId: item.id,
                        attachmentId: attachment.id,
                        destPath: fileURL.path
                    )
                }
                pendingAttachmentExportDir = dir
                pendingAttachmentExportName = attachment.filename
                attachmentExportURL = fileURL
            } catch {
                Self.wipeAndRemove(dir)
                notice = describe(error)
                await refresh()
            }
        }
    }

    func finishAttachmentExport(completed: Bool) {
        let filename = pendingAttachmentExportName
        clearPendingExport()
        if completed, let filename {
            notice = L("Saved unencrypted copy of %@ · delete it when you are done", filename)
        }
    }

    /// Copies a small valid UTF-8 text attachment (`<= 64 KiB`) to the local-only 30-second pasteboard.
    func copyAttachmentText(_ item: ItemDetail, _ attachment: AttachmentSummary) {
        Task {
            guard let text = await call(nil, { try $0.readAttachmentText(itemId: item.id, attachmentId: attachment.id) }) else {
                return
            }
            SecretPasteboard.copy(text, secret: true)
            notice = L("%@ copied · cleared in 30 seconds", attachment.filename)
        }
    }

    /// Removes `attachment` from `item` on all devices and runs local GC.
    func removeAttachment(_ item: ItemDetail, _ attachment: AttachmentSummary) {
        Task {
            if let shown = await call(nil, { device -> ItemDetail in
                _ = try device.removeAttachment(
                    itemId: item.id,
                    expectedRevision: item.revision,
                    attachmentId: attachment.id
                )
                return try device.item(id: item.id)
            }) {
                detail = shown
                notice = L("Attachment removed")
            }
        }
    }

    func openHistory(_ detail: ItemDetail) {
        Task {
            if let versions = await call(nil, { try $0.history(id: detail.id) }) {
                history = History(detail: detail, versions: versions)
            }
        }
    }

    func closeHistory() {
        history = nil
    }

    /// Brings back what `version` held as the newest version, following the
    /// current versions the history showed. If the item changed since, the
    /// history is read again.
    func restore(_ version: HistoryEntry) {
        guard let device, let shown = history else { return }
        let heads = shown.versions.filter(\.current).map(\.revision)
        Task {
            busy = L("Restoring…")
            notice = nil
            defer { busy = nil }
            do {
                let now = try await onQueue { () -> ItemDetail in
                    try device.restore(id: shown.detail.id, revision: version.revision, heads: heads)
                    return try device.item(id: shown.detail.id)
                }
                history = nil
                detail = now
                notice = L("Version restored")
            } catch MobileError.ChangedElsewhere {
                if let versions = try? await onQueue({ try device.history(id: shown.detail.id) }) {
                    history = History(detail: shown.detail, versions: versions)
                }
                notice = describe(MobileError.ChangedElsewhere)
            } catch {
                notice = describe(error)
            }
            // A write that does not go through `call` may have changed a password too.
            markHealthStale()
            await refresh()
        }
    }

    func openSettings() {
        generator = false
        settings = true
    }

    func closeSettings() {
        settings = false
    }

    func openGenerator() {
        settings = false
        generator = true
    }

    func closeGenerator() {
        generator = false
    }

    func openDeleted() {
        Task {
            if let items = await call(nil, { try $0.deletedItems() }) { deleted = items }
        }
    }

    func closeDeleted() {
        deleted = nil
    }

    func openPasswordChange() {
        passwordChange = true
    }

    func closePasswordChange() {
        passwordChange = false
    }

    /// Makes `newPassword` this phone's password from now on, given
    /// `current`. The password kept for Face ID or Touch ID is the old one,
    /// so that is turned off, to be turned on again at an unlock. A wrong
    /// current password changes nothing, and the screen stays open.
    func changePassword(current: String, newPassword: String) {
        Task {
            guard let device else { return }
            busy = L("Changing the password…")
            notice = nil
            defer { busy = nil }
            do {
                try await onQueue { try device.changePassword(currentPassword: current, newPassword: newPassword) }
            } catch MobileError.InvalidCredentials {
                notice = L("That is not this phone's current password · nothing was changed")
                return
            } catch {
                notice = describe(error)
                await refresh()
                return
            }
            let hadBiometrics = biometric.enabled
            biometric.disable()
            passwordChange = false
            notice = hadBiometrics ? L("Password changed · turn on %@ again at the next unlock", biometric.name) : L("Password changed")
        }
    }

    /// The owner has seen that records were taken out of the vault's file.
    func confirmRowsChanged() {
        Task { _ = await call(nil, { try $0.confirmRowsChanged() }) }
    }

    /// Brings back a deleted item as it was before it was deleted.
    func restoreDeleted(_ entry: DeletedEntry) {
        Task {
            guard let now = await call(L("Restoring…"), invalidatesHealth: true, { device -> ItemDetail in
                try device.restore(id: entry.id, revision: entry.last, heads: entry.heads)
                return try device.item(id: entry.id)
            }) else { return }
            deleted = nil
            // The restored item is shown on its own, and closing it returns to the list.
            settings = false
            generator = false
            detail = now
            notice = L("%@ restored", entry.title)
        }
    }

    /// Removes a deleted item from Recently deleted across devices.
    func dismissDeleted(_ entry: DeletedEntry) {
        Task {
            guard let remaining = await call(L("Removing…"), { device -> [DeletedEntry] in
                try device.dismissDeleted(id: entry.id, heads: entry.heads)
                return try device.deletedItems()
            }) else { return }
            deleted = remaining
            notice = L("%@ removed from Recently deleted", entry.title)
        }
    }

    /// Removes every item currently shown in Recently deleted across devices.
    func emptyTrash() {
        Task {
            guard let result = await call(L("Emptying trash…"), { device -> (UInt32, [DeletedEntry]) in
                let removed = try device.emptyTrash()
                let remaining = try device.deletedItems()
                return (removed, remaining)
            }) else { return }
            deleted = result.1
            notice = result.0 == 0
                ? L("Recently deleted is already empty")
                : result.0 == 1
                    ? L("1 item removed from Recently deleted")
                    : L("%u items removed from Recently deleted", result.0)
        }
    }

    func openCxfImport() {
        cxfImport = true
        importPreview = nil
    }

    func closeCxfImport() {
        cxfImport = false
        importPreview = nil
        Task { await call(nil, { $0.cancelImport() }) }
    }

    /// Reads a chosen FIDO CXF JSON document via a bounded temporary copy (max 128 MiB),
    /// parses it in Rust, immediately wipes the temp copy, and shows only non-secret counts.
    func previewCxfImport(url: URL) {
        Task {
            guard let device else { return }
            busy = L("Reading FIDO CXF file…")
            notice = nil
            defer { busy = nil }
            let fileName = url.lastPathComponent.isEmpty ? "export.cxf.json" : url.lastPathComponent
            let temp = FileManager.default.temporaryDirectory
                .appendingPathComponent("osm-cxf-import-\(UUID().uuidString).json")
            defer { Self.wipeAndRemove(temp) }
            do {
                let copied = try Self.copyBoundedSecurityScoped(from: url, to: temp, maxBytes: Self.maxImportBytes)
                guard copied else {
                    notice = L("That file is too large to import (maximum 128 MiB)")
                    return
                }
                let summary = try await onQueue {
                    try device.previewFidoCxfFile(path: temp.path, fileName: fileName)
                }
                importPreview = summary
            } catch {
                notice = describe(error)
                await refresh()
            }
        }
    }

    func cancelCxfImportPreview() {
        importPreview = nil
        Task { await call(nil, { $0.cancelImport() }) }
    }

    func confirmCxfImport() {
        Task {
            guard let added = await call(L("Importing…"), invalidatesHealth: true, { try $0.confirmImport() }) else {
                return
            }
            importPreview = nil
            cxfImport = false
            notice = added == 1 ? L("Imported 1 item") : L("Imported %u items", added)
        }
    }

    func openCxfExport() {
        clearPendingExport()
        cxfExport = true
        lastExport = nil
    }

    func closeCxfExport() {
        clearPendingExport()
        cxfExport = false
        lastExport = nil
    }

    /// Verifies `currentPassword` and exports live items directly from Rust to a private
    /// temporary file, then triggers iOS's document exporter sheet. Returns true on success
    /// so the caller can clear its password field immediately.
    func startCxfExport(currentPassword: String, includePasskeys: Bool) async -> Bool {
        guard let device else { return false }
        clearPendingExport()
        busy = L("Preparing export…")
        notice = nil
        defer { busy = nil }
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("osm-cxf-export-\(UUID().uuidString)", isDirectory: true)
        let fileURL = dir.appendingPathComponent("Open Secret Manager \(Self.todayUtc()).cxf.json")
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let summary = try await onQueue {
                try device.exportFidoCxfToFile(
                    currentPassword: currentPassword,
                    path: fileURL.path,
                    includePasskeys: includePasskeys
                )
            }
            pendingExportDir = dir
            pendingExportSummary = summary
            exportFileURL = fileURL
            return true
        } catch MobileError.InvalidCredentials {
            Self.wipeAndRemove(dir)
            notice = L("That is not this phone's current password · nothing was exported")
            return false
        } catch {
            Self.wipeAndRemove(dir)
            notice = describe(error)
            await refresh()
            return false
        }
    }

    func finishCxfExport(completed: Bool) {
        let summary = pendingExportSummary
        clearPendingExport()
        if completed, let summary {
            lastExport = summary
            notice = summary.items == 1
                ? L("Exported 1 item as FIDO CXF")
                : L("Exported %u items as FIDO CXF", summary.items)
        }
    }

    func openBackup() {
        clearPendingExport()
        backupScreen = true
        lastBackupExport = nil
        lastBackupVerify = nil
        Task { await refresh(checkHealth: false) }
    }

    func closeBackup() {
        clearPendingExport()
        backupScreen = false
        lastBackupExport = nil
        lastBackupVerify = nil
    }

    /// Enables encrypted `.osmbackup` export on this phone using the vault's printed recovery key.
    /// Returns true on success so the caller can clear its recovery key field immediately.
    func enableBackupRecovery(recoveryKey: String) async -> Bool {
        guard let device else { return false }
        let trimmed = recoveryKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        busy = L("Enabling backups…")
        notice = nil
        defer { busy = nil }
        do {
            try await onQueue { try device.enableRecovery(recoveryKey: trimmed) }
            await refresh(checkHealth: false)
            notice = L("Encrypted backups enabled on this phone")
            return true
        } catch MobileError.InvalidCredentials {
            notice = L("That recovery key was rejected · nothing was changed")
            return false
        } catch {
            notice = describe(error)
            await refresh(checkHealth: false)
            return false
        }
    }

    /// Exports an encrypted `.osmbackup` archive (v4/v5) directly from Rust into a private
    /// temporary directory, verifies it, and triggers iOS's document exporter sheet.
    func startBackupExport() {
        guard let device else { return }
        Task {
            clearPendingExport()
            busy = L("Preparing encrypted backup…")
            notice = nil
            defer { busy = nil }
            let dir = FileManager.default.temporaryDirectory
                .appendingPathComponent("osm-backup-export-\(UUID().uuidString)", isDirectory: true)
            let fileURL = dir.appendingPathComponent("Open Secret Manager \(Self.todayUtc()).osmbackup")
            do {
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                let summary = try await onQueue {
                    try device.exportBackupToFile(path: fileURL.path)
                }
                pendingBackupExportDir = dir
                pendingBackupExportSummary = summary
                backupExportFileURL = fileURL
            } catch {
                Self.wipeAndRemove(dir)
                notice = describe(error)
                await refresh(checkHealth: false)
            }
        }
    }

    func finishBackupExport(completed: Bool) {
        let summary = pendingBackupExportSummary
        clearPendingExport()
        if completed, let summary {
            lastBackupExport = summary
            let itemsText = summary.items == 1 ? L("1 item") : L("%u items", summary.items)
            notice = L("Saved encrypted backup (%@)", itemsText)
        }
    }

    /// Pure read-only cryptographic verification of a chosen `.osmbackup` archive (bounded to 512 MiB).
    /// If `recoveryKey` is blank, verifies against this unlocked vault; otherwise verifies offline with that key.
    func verifyBackup(url: URL, recoveryKey: String?) {
        guard let device else { return }
        let key = recoveryKey?.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveKey = (key?.isEmpty == false) ? key : nil
        let fileName = url.lastPathComponent.isEmpty ? "backup.osmbackup" : url.lastPathComponent
        Task {
            busy = L("Verifying backup…")
            notice = nil
            defer { busy = nil }
            let temp = FileManager.default.temporaryDirectory
                .appendingPathComponent("osm-backup-verify-\(UUID().uuidString).osmbackup")
            defer { Self.wipeAndRemove(temp) }
            do {
                let summary: BackupVerificationSummary? = try await onQueue {
                    let copied = try Self.copyBoundedSecurityScoped(from: url, to: temp, maxBytes: Self.maxBackupBytes)
                    guard copied else { return nil }
                    return try device.verifyBackupFile(path: temp.path, fileName: fileName, recoveryKey: effectiveKey)
                }
                guard let summary else {
                    notice = L("That backup file exceeds the 512 MiB limit")
                    return
                }
                lastBackupVerify = summary
                notice = L("Backup verified (v%u)", summary.formatVersion)
            } catch {
                notice = describe(error)
                await refresh(checkHealth: false)
            }
        }
    }

    private func clearPendingExport() {
        exportFileURL = nil
        pendingExportSummary = nil
        backupExportFileURL = nil
        pendingBackupExportSummary = nil
        attachmentExportURL = nil
        pendingAttachmentExportName = nil
        if let dir = pendingExportDir {
            pendingExportDir = nil
            Self.wipeAndRemove(dir)
        }
        if let dir = pendingBackupExportDir {
            pendingBackupExportDir = nil
            Self.wipeAndRemove(dir)
        }
        if let dir = pendingAttachmentExportDir {
            pendingAttachmentExportDir = nil
            Self.wipeAndRemove(dir)
        }
        clearPendingEditorAttachments()
    }

    private static let maxImportBytes: Int64 = 128 * 1024 * 1024
    private static let maxAttachmentBytes: Int64 = 10 * 1024 * 1024
    private static let maxBackupBytes: Int64 = 512 * 1024 * 1024

    nonisolated private static func copyBoundedSecurityScoped(from source: URL, to destination: URL, maxBytes: Int64) throws -> Bool {
        let accessed = source.startAccessingSecurityScopedResource()
        defer { if accessed { source.stopAccessingSecurityScopedResource() } }
        let input = try FileHandle(forReadingFrom: source)
        defer { try? input.close() }
        FileManager.default.createFile(
            atPath: destination.path,
            contents: nil,
            attributes: [.posixPermissions: 0o600]
        )
        let output = try FileHandle(forWritingTo: destination)
        defer { try? output.close() }
        var total: Int64 = 0
        while true {
            guard var chunk = try input.read(upToCount: 8192), !chunk.isEmpty else { break }
            defer { chunk.resetBytes(in: 0..<chunk.count) }
            total += Int64(chunk.count)
            if total > maxBytes { return false }
            try output.write(contentsOf: chunk)
        }
        try output.synchronize()
        return true
    }

    private static func wipeAndRemove(_ url: URL) {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: url.path, isDirectory: &isDir) else { return }
        if isDir.boolValue {
            if let children = try? fm.contentsOfDirectory(at: url, includingPropertiesForKeys: nil) {
                for child in children { wipeAndRemove(child) }
            }
        } else {
            if let handle = try? FileHandle(forUpdating: url) {
                let length = (try? handle.seekToEnd()) ?? 0
                try? handle.seek(toOffset: 0)
                let zeros = Data(count: 8192)
                var remaining = length
                while remaining > 0 {
                    let count = Int(min(remaining, UInt64(zeros.count)))
                    try? handle.write(contentsOf: zeros.prefix(count))
                    remaining -= UInt64(count)
                }
                try? handle.synchronize()
                try? handle.close()
            }
        }
        try? fm.removeItem(at: url)
    }

    private static func cleanupStaleCxfTemps() {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(
            at: fm.temporaryDirectory,
            includingPropertiesForKeys: nil
        ) else { return }
        for entry in entries {
            let name = entry.lastPathComponent
            if name.hasPrefix("osm-cxf-export-")
                || name.hasPrefix("osm-cxf-import-")
                || name.hasPrefix("osm-backup-export-")
                || name.hasPrefix("osm-backup-verify-")
                || name.hasPrefix("osm-att-attach-")
                || name.hasPrefix("osm-att-export-") {
                wipeAndRemove(entry)
            }
        }
    }

    private static func todayUtc() -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyyy-MM-dd"
        return formatter.string(from: Date())
    }

    /// A new password or passphrase from the shared generator, as the owner chose (`Generator`).
    func generatePassword() -> String {
        Generator.generate()
    }

    func copyGenerated(_ value: String) {
        SecretPasteboard.copy(value, secret: true)
        notice = L("Generated password copied · cleared in 30 seconds")
    }

    func copyUsername(_ detail: ItemDetail) {
        SecretPasteboard.copy(detail.username, secret: false)
        notice = L("Username copied")
    }

    func copySshPublicKey(_ publicKey: String) {
        SecretPasteboard.copy(publicKey, secret: false)
        notice = L("SSH public key copied")
    }

    func copyPassword(_ id: String) {
        Task {
            guard let password = await call(nil, { try $0.password(id: id) }) else { return }
            SecretPasteboard.copy(password, secret: true)
            notice = L("Password copied · cleared in 30 seconds")
        }
    }

    func copyOneTimeCode(_ id: String) {
        Task {
            guard let code = await call(nil, { try $0.oneTimeCode(id: id) }) else { return }
            SecretPasteboard.copy(code, secret: true)
            notice = L("Code copied · cleared in 30 seconds")
        }
    }

    /// Reads the current short-lived TOTP code and countdown without altering busy/health state.
    func fetchOneTimeCode(_ id: String) async -> OneTimeCode? {
        guard let device, screen == .unlocked else { return nil }
        return try? await onQueue { try device.oneTimeCodeWithTtl(id: id) }
    }

    /// Copies the value of one of the item's other fields, as a secret.
    func copyField(_ id: String, _ name: String) {
        Task {
            guard let value = await call(nil, { try $0.field(id: id, name: name) }) else { return }
            SecretPasteboard.copy(value, secret: true)
            notice = L("%@ copied · cleared in 30 seconds", L(name))
        }
    }

    // MARK: - Track 1 remote browsers

    func openRemoteBrowsers() {
        remoteBrowsers = true
        browserPairStart = nil
        browserPairPrompt = nil
        Task { await refresh() }
    }

    func closeRemoteBrowsers() {
        cancelBrowserPairing()
        remoteBrowsers = false
    }

    func startBrowserPairing(relayWsUrl: String, deviceLabel: String) {
        let trimmedUrl = relayWsUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedLabel = deviceLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        let label = trimmedLabel.isEmpty ? UIDevice.current.name : trimmedLabel
        browserPairTask?.cancel()
        browserPairTask = nil
        Task {
            guard let device else { return }
            guard let started = await call(L("Starting browser pairing…"), {
                try $0.startBrowserPairing(relayWsUrl: trimmedUrl, deviceLabel: label)
            }) else { return }
            self.relayWsUrl = trimmedUrl
            self.browserPairStart = started
            self.browserPairPrompt = nil
            browserPairTask = Task {
                do {
                    let prompt = try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<BrowserPairingPrompt, Error>) in
                        DispatchQueue.global(qos: .userInitiated).async {
                            continuation.resume(with: Result { try device.awaitBrowserPairing() })
                        }
                    }
                    guard !Task.isCancelled else { return }
                    self.browserPairPrompt = prompt
                } catch {
                    guard !Task.isCancelled else { return }
                    self.browserPairStart = nil
                    self.browserPairPrompt = nil
                    self.notice = describe(error)
                }
            }
        }
    }

    func copyBrowserPairCode(_ code: String) {
        SecretPasteboard.copy(code, secret: true)
        notice = L("Pairing code copied · cleared in 30 seconds")
    }

    func confirmBrowserPairing(_ approve: Bool) {
        browserPairTask?.cancel()
        browserPairTask = nil
        Task {
            guard let paired = await call(approve ? L("Pairing browser…") : nil, {
                try $0.confirmBrowserPairing(approve: approve)
            }) else {
                browserPairStart = nil
                browserPairPrompt = nil
                return
            }
            browserPairStart = nil
            browserPairPrompt = nil
            if let paired {
                notice = L("Paired remote browser %@", paired.label)
            } else {
                notice = L("Browser pairing declined")
            }
        }
    }

    func cancelBrowserPairing() {
        browserPairTask?.cancel()
        browserPairTask = nil
        browserPairStart = nil
        browserPairPrompt = nil
        guard let device else { return }
        DispatchQueue.global(qos: .userInitiated).async {
            device.cancelBrowserPairing()
        }
    }

    func removePairedBrowser(_ pinHex: String) {
        Task {
            _ = await call(nil, { try $0.removePairedBrowser(pinHex: pinHex) })
            notice = L("Remote browser removed")
        }
    }

    /// Re-verifies this phone's vault password while unlocked (fail-closed) for
    /// remote passkey requests that require user verification.
    func verifyVaultPassword(_ password: String) async -> Bool {
        guard let device else { return false }
        busy = L("Verifying…")
        notice = nil
        defer { busy = nil }
        do {
            try await onQueue {
                if device.state() == .unlocked { device.lock() }
                try device.unlock(password: password)
            }
            await refresh()
            return true
        } catch {
            notice = describe(error)
            await refresh()
            return false
        }
    }

    private var remoteTargetDevice: Device? {
        slotDevices[remoteRequestSlotId ?? activeSlotId] ?? device
    }

    private func clearRemoteRequest() {
        remoteRequest = nil
        remoteRequestSlotId = nil
        remoteRequestVaultName = nil
        remoteRequestBadgeColor = nil
    }

    func approveRemoteLogin(requestId: String, itemId: String) {
        guard let target = remoteTargetDevice else { return }
        Task {
            do {
                try await onQueue { try target.approveRemoteLogin(requestId: requestId, itemId: itemId) }
                clearRemoteRequest()
                notice = L("Filled login on remote browser")
            } catch {
                notice = describe(error)
            }
        }
    }

    func approveRemoteNewLogin(requestId: String, title: String, username: String, password: String) {
        guard let target = remoteTargetDevice else { return }
        Task {
            busy = L("Saving…")
            defer { busy = nil }
            do {
                _ = try await onQueue {
                    try target.approveRemoteNewLogin(requestId: requestId, title: title, username: username, password: password)
                }
                clearRemoteRequest()
                notice = L("Saved and filled new login on remote browser")
                markHealthStale()
                await refresh()
            } catch {
                notice = describe(error)
            }
        }
    }

    func approveRemoteUpdatePassword(requestId: String, itemId: String, password: String) {
        guard let target = remoteTargetDevice else { return }
        Task {
            busy = L("Saving…")
            defer { busy = nil }
            do {
                try await onQueue {
                    try target.approveRemoteUpdatePassword(requestId: requestId, itemId: itemId, password: password)
                }
                clearRemoteRequest()
                notice = L("Updated password on remote browser")
                markHealthStale()
                await refresh()
            } catch {
                notice = describe(error)
            }
        }
    }

    func approveRemoteCard(requestId: String, itemId: String) {
        guard let target = remoteTargetDevice else { return }
        Task {
            do {
                try await onQueue { try target.approveRemoteCard(requestId: requestId, itemId: itemId) }
                clearRemoteRequest()
                notice = L("Filled card on remote browser")
            } catch {
                notice = describe(error)
            }
        }
    }

    func approveRemoteIdentity(requestId: String, itemId: String) {
        guard let target = remoteTargetDevice else { return }
        Task {
            do {
                try await onQueue { try target.approveRemoteIdentity(requestId: requestId, itemId: itemId) }
                clearRemoteRequest()
                notice = L("Filled identity on remote browser")
            } catch {
                notice = describe(error)
            }
        }
    }

    func approveRemotePasskeyCreate(requestId: String, intoItemId: String?, verified: Bool) {
        guard let target = remoteTargetDevice else { return }
        Task {
            busy = L("Saving…")
            defer { busy = nil }
            do {
                try await onQueue {
                    try target.approveRemotePasskeyCreate(requestId: requestId, intoItemId: intoItemId, verified: verified)
                }
                clearRemoteRequest()
                notice = L("Saved passkey on remote browser")
                markHealthStale()
                await refresh()
            } catch {
                notice = describe(error)
            }
        }
    }

    func approveRemotePasskeyGet(requestId: String, itemId: String, credentialId: String, verified: Bool) {
        guard let target = remoteTargetDevice else { return }
        Task {
            do {
                try await onQueue {
                    try target.approveRemotePasskeyGet(requestId: requestId, itemId: itemId, credentialId: credentialId, verified: verified)
                }
                clearRemoteRequest()
                notice = L("Signed in on remote browser")
            } catch {
                notice = describe(error)
            }
        }
    }

    func useBrowserRemotePasskey(requestId: String) {
        guard let target = remoteTargetDevice else { return }
        Task {
            _ = try? await onQueue { _ = target.useBrowserRemotePasskey(requestId: requestId) }
            clearRemoteRequest()
        }
    }

    func denyRemoteBrowserRequest(requestId: String) {
        guard let target = remoteTargetDevice else { return }
        Task {
            _ = try? await onQueue { _ = target.denyRemoteBrowserRequest(requestId: requestId) }
            clearRemoteRequest()
        }
    }

    /// The app came to the front: open all slots again if let go, bring enrolled
    /// slots online, and poll for Track 1 remote browser requests across all slots.
    func becameActive() {
        let enabled = UpdateChecker.isPeriodicEnabled()
        if enabled != periodicUpdateCheckEnabled { periodicUpdateCheckEnabled = enabled }
        refresher?.cancel()
        remotePoller?.cancel()
        refresher = Task {
            if slotDevices.isEmpty { await openDevice() }
            if askAtOnce {
                askAtOnce = false
                if screen == .locked && biometric.available && biometric.enabled { unlockWithBiometrics() }
            }
            let onlineDevices = Array(slotDevices.values)
            if !onlineDevices.isEmpty {
                _ = try? await onQueue {
                    for dev in onlineDevices {
                        let st = dev.state()
                        if st == .locked || st == .unlocked { try? dev.goOnline() }
                    }
                }
                await refresh(checkHealth: !deferredHealthPending)
            }
            remotePoller = Task {
                while !Task.isCancelled {
                    try? await Task.sleep(for: .milliseconds(800))
                    if Task.isCancelled { break }
                    let activeId = self.activeSlotId
                    let pairs: [(VaultSlotInfo, Device)] = self.slotInfos
                        .sorted { ($0.slotId == activeId ? 0 : 1) < ($1.slotId == activeId ? 0 : 1) }
                        .compactMap { info in self.slotDevices[info.slotId].map { (info, $0) } }
                    if pairs.isEmpty { continue }
                    let pending = await withCheckedContinuation { (continuation: CheckedContinuation<(VaultSlotInfo, RemoteBrowserRequest)?, Never>) in
                        DispatchQueue.global(qos: .utility).async {
                            for (info, dev) in pairs {
                                if let req = (try? dev.remoteBrowserRequest()) ?? nil {
                                    continuation.resume(returning: (info, req))
                                    return
                                }
                            }
                            continuation.resume(returning: nil)
                        }
                    }
                    if !Task.isCancelled && (self.remoteRequest != pending?.1 || self.remoteRequestSlotId != pending?.0.slotId) {
                        self.remoteRequest = pending?.1
                        self.remoteRequestSlotId = pending?.0.slotId
                        self.remoteRequestVaultName = pending?.0.name
                        self.remoteRequestBadgeColor = pending?.0.badgeColor
                    }
                }
            }
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(5))
                if Task.isCancelled { break }
                await refresh(checkHealth: !deferredHealthPending)
            }
        }
    }

    /// The app left the screen: lock ALL vaults, stop taking part, end any join,
    /// and release every Device handle so no file in the App Group stays open.
    func wentToBackground() {
        askAtOnce = true
        refresher?.cancel()
        refresher = nil
        remotePoller?.cancel()
        remotePoller = nil
        browserPairTask?.cancel()
        browserPairTask = nil
        postUnlockTask?.cancel()
        postUnlockTask = nil
        deferredHealthPending = false
        updateCheckTask?.cancel()
        updateCheckTask = nil
        checkingUpdates = false
        let devices = Array(slotDevices.values)
        guard !devices.isEmpty else { return }
        slotDevices.removeAll()
        unlockedSlotCount = 0
        attention = [:]
        markHealthStale()
        clearActiveSubscreens()
        clearRemoteRequest()
        if joinCode != nil {
            joinCode = nil
            notice = L("The join stopped when the app left the screen · start again from your computer")
        }
        if screen == .unlocked || screen == .joining { screen = screen == .unlocked ? .locked : .noVault }
        let app = UIApplication.shared
        var task = UIBackgroundTaskIdentifier.invalid
        task = app.beginBackgroundTask { app.endBackgroundTask(task) }
        queue.async {
            for dev in devices {
                if dev.state() == .joining { dev.cancelJoin() }
                dev.cancelBrowserPairing()
                dev.lock()
                dev.goOffline()
            }
            DispatchQueue.main.async { app.endBackgroundTask(task) }
        }
    }
}
