// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import Foundation

/// What a login form submitted, which the system asks to save.
struct Saving {
    let username: String
    let password: String
    /// A name the system suggests for the login, if any.
    let title: String?
}

/// A pending vault-password re-verification for a passkey operation whose
/// initial unlock is no longer fresh and where biometrics were unavailable
/// or declined.
struct PendingPasswordVerification {
    let title: String
    let onVerified: () async -> Void
}

/// Non-secret summary of one configured vault slot inside the AutoFill extension.
struct FillSlotSummary: Identifiable, Equatable {
    var id: String { slotId }
    let slotId: String
    let name: String
    let badgeColor: String
    let unlocked: Bool
    let locked: Bool
}

/// An item attributed to the unlocked vault slot that holds it.
struct AttributedFillItem: Identifiable, Equatable {
    var id: String { "\(slotId):\(item.id)" }
    let slotId: String
    let vaultName: String
    let badgeColor: String
    let item: ItemSummary
}

/// A save-update candidate attributed to its unlocked vault slot.
struct AttributedFillSaveCandidate: Identifiable, Equatable {
    var id: String { "\(slotId):\(candidate.id)" }
    let slotId: String
    let vaultName: String
    let badgeColor: String
    let candidate: SaveCandidate
}

/// A passkey assertion choice attributed to its unlocked vault slot.
struct AttributedFillPasskeyChoice: Identifiable, Equatable {
    var id: String { "\(slotId):\(choice.credentialId)" }
    let slotId: String
    let vaultName: String
    let badgeColor: String
    let rpId: String
    let verification: PasskeyVerification
    let choice: PasskeyChoice
}

/// The fill, passkey, or save screen's state: all configured vault slots opened
/// from the App Group container, never online, unlocked on demand and dropped
/// when the request ends.
@MainActor
final class FillModel: ObservableObject {
    enum Stage: Equatable { case opening, locked, unlocked, noVault, removed, unreadable(String), nothingToFill }

    /// Maximum age (seconds) of an unlock completed inside this request that
    /// satisfies passkey user verification once without a second prompt.
    private static let freshUnlockTTL: TimeInterval = 60

    let requester: FillRequester
    /// Set when the screen saves rather than fills.
    let saving: Saving?
    /// Set when the screen fills a one-time code.
    let oneTimeCode: Bool
    /// Set when the screen gives the text of one field of any item.
    let inserting: Bool
    /// Set when the system asks to register a new passkey.
    let passkeyCreate: IosPasskeyRegistrationRequest?
    /// Set when the system asks to sign in with a passkey (alone or alongside passwords).
    let passkeySignIn: IosPasskeyAssertionRequest?
    /// True when only a passkey ceremony is active (no password login list).
    let passkeyOnly: Bool
    /// Configured vault slots on this phone (ADR-0005).
    @Published private(set) var slots: [FillSlotSummary] = []
    /// Vault slot currently selected for unlocking or default save targeting.
    @Published private(set) var activeSlotId: String = BiometricUnlock.defaultSlotId
    /// Destination vault slot chosen for saving a new login or passkey.
    @Published var targetSlotId: String = BiometricUnlock.defaultSlotId
    /// Number of configured locked vaults not searched during unified autofill.
    @Published private(set) var lockedVaultCount: Int = 0
    /// For text to insert: the item chosen, its vault slot, and what of it can be inserted.
    @Published private(set) var insertingFrom: (entry: AttributedFillItem, fields: [InsertField])?
    @Published private(set) var stage: Stage = .opening
    /// What may be filled across all unlocked vaults: logins for origins, or chosen for app.
    @Published private(set) var offered: [AttributedFillItem] = []
    /// Every login across all unlocked vaults, once the owner asks to choose one for an app.
    @Published private(set) var all: [AttributedFillItem]?
    /// For a save: matching logins across all unlocked vaults.
    @Published private(set) var candidates: [AttributedFillSaveCandidate] = []
    /// Set while the owner is generating a strong password for a sign-up or
    /// password-change form inside AutoFill.
    @Published private(set) var generating = false
    /// Existing logins matching the requester and username while generating a
    /// new password across all unlocked vaults.
    @Published private(set) var generateCandidates: [AttributedFillSaveCandidate] = []
    /// For passkey registration: what the owner is asked and which on-site logins in `targetSlotId` it may attach to.
    @Published private(set) var passkeyCreation: PasskeyCreation?
    /// For passkey sign-in: the passkeys across all unlocked vaults for the relying party.
    @Published private(set) var passkeyAssertion: PasskeySignIn?
    @Published private(set) var attributedPasskeys: [AttributedFillPasskeyChoice] = []
    /// If the passkey request itself was refused by core validation.
    @Published private(set) var passkeyError: String?
    /// Set when a passkey ceremony needs explicit vault-password re-verification.
    @Published private(set) var verifyPasswordPrompt: PendingPasswordVerification?
    @Published private(set) var busy: String?
    @Published var notice: String?

    var biometric: BiometricUnlock { BiometricUnlock(slotId: activeSlotId) }
    var multiVault: Bool { slots.count > 1 }
    var unlockedSlots: [FillSlotSummary] { slots.filter(\.unlocked) }

    private let queue = DispatchQueue(label: "org.opensecretmanager.autofill")
    private var slotInfos: [VaultSlotInfo] = []
    private var slotDevices: [String: Device] = [:]
    private var device: Device? { slotDevices[activeSlotId] }
    /// The request ended: a device still opening is let go at once.
    private var closed = false
    /// A face or a finger was asked for as the screen showed: see `askAtOnce`.
    private var askedAtOnce = false
    /// A face or a finger is being asked for: a second ask would cancel it.
    private var asking = false
    /// Monotonic uptime when the owner explicitly unlocked inside this request.
    private var unlockedInRequestAt: TimeInterval?
    private let onFill: (FillCredentials) -> Void
    private let onCode: (String) -> Void
    private let onSaved: () -> Void
    private let onText: (String) -> Void
    private let onPasskeyCreated: (IosPasskeyRegistration) -> Void
    private let onPasskeyAssertion: (IosPasskeyAssertion) -> Void
    private let onCancel: () -> Void

    init(
        requester: FillRequester,
        saving: Saving? = nil,
        oneTimeCode: Bool = false,
        inserting: Bool = false,
        passkeyCreate: IosPasskeyRegistrationRequest? = nil,
        passkeySignIn: IosPasskeyAssertionRequest? = nil,
        passkeyOnly: Bool = false,
        onFill: @escaping (FillCredentials) -> Void = { _ in },
        onCode: @escaping (String) -> Void = { _ in },
        onSaved: @escaping () -> Void = {},
        onText: @escaping (String) -> Void = { _ in },
        onPasskeyCreated: @escaping (IosPasskeyRegistration) -> Void = { _ in },
        onPasskeyAssertion: @escaping (IosPasskeyAssertion) -> Void = { _ in },
        onCancel: @escaping () -> Void
    ) {
        self.requester = requester
        self.saving = saving
        self.oneTimeCode = oneTimeCode
        self.inserting = inserting
        self.passkeyCreate = passkeyCreate
        self.passkeySignIn = passkeySignIn
        self.passkeyOnly = passkeyOnly
        self.onFill = onFill
        self.onCode = onCode
        self.onSaved = onSaved
        self.onText = onText
        self.onPasskeyCreated = onPasskeyCreated
        self.onPasskeyAssertion = onPasskeyAssertion
        self.onCancel = onCancel
        if case .refused = requester {
            stage = .nothingToFill
            return
        }
        Task { await open() }
    }

    private func call<T>(_ busy: String? = nil, slotId: String? = nil, _ work: @escaping (Device) throws -> T) async -> T? {
        if let busy { self.busy = busy }
        defer { if busy != nil { self.busy = nil } }
        let target = slotDevices[slotId ?? activeSlotId]
        do {
            return try await withCheckedThrowingContinuation { continuation in
                queue.async {
                    guard let target else { return continuation.resume(throwing: MobileError.NoVault) }
                    continuation.resume(with: Result { try work(target) })
                }
            }
        } catch {
            notice = describe(error)
            return nil
        }
    }

    private func refreshSlotSummaries() async {
        let infos = slotInfos
        let devices = slotDevices
        let built: [FillSlotSummary] = await withCheckedContinuation { continuation in
            queue.async {
                let list = infos.map { info -> FillSlotSummary in
                    let st = devices[info.slotId]?.state()
                    return FillSlotSummary(
                        slotId: info.slotId,
                        name: info.name,
                        badgeColor: info.badgeColor,
                        unlocked: st == .unlocked,
                        locked: st == .locked
                    )
                }
                continuation.resume(returning: list)
            }
        }
        slots = built
        lockedVaultCount = built.filter(\.locked).count
        if !built.contains(where: { $0.slotId == targetSlotId && $0.unlocked }) {
            targetSlotId = built.first(where: { $0.slotId == activeSlotId && $0.unlocked })?.slotId
                ?? built.first(where: \.unlocked)?.slotId
                ?? activeSlotId
        }
    }

    /// Switches which vault slot is active inside the AutoFill sheet (allowing
    /// the owner to unlock an additional vault simultaneously).
    func selectSlot(_ slotId: String) {
        guard slotId != activeSlotId, slotInfos.contains(where: { $0.slotId == slotId }) else { return }
        activeSlotId = slotId
        askedAtOnce = false
        Task {
            await refreshSlotSummaries()
            guard let dev = slotDevices[slotId] else {
                stage = .noVault
                return
            }
            let st: DeviceState = await withCheckedContinuation { continuation in
                queue.async { continuation.resume(returning: dev.state()) }
            }
            switch st {
            case .locked:
                stage = .locked
            case .unlocked:
                targetSlotId = slotId
                await listOffered()
            case .removed:
                stage = .removed
            case .noVault, .joining:
                stage = .noVault
            }
        }
    }

    /// Changes the explicit destination vault for saving a new login or passkey.
    func selectTargetSlot(_ slotId: String) {
        guard slots.contains(where: { $0.slotId == slotId && $0.unlocked }) else { return }
        targetSlotId = slotId
        if passkeyCreate != nil {
            Task { await listOffered() }
        }
    }

    private func open() async {
        do {
            let folder = try DeviceFolder.url()
            let (infos, devices) = try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<([VaultSlotInfo], [String: Device]), Error>) in
                queue.async {
                    continuation.resume(with: Result {
                        let loaded = try listVaultSlots(dataDir: folder.path)
                        var devs: [String: Device] = [:]
                        for slot in loaded {
                            if let dev = try? Device.open(folder: slot.folderPath, keystore: KeychainKeystore.shared) {
                                if slot.slotId == BiometricUnlock.defaultSlotId {
                                    EarlierAppLogins.move(into: dev)
                                }
                                devs[slot.slotId] = dev
                            }
                        }
                        if devs.isEmpty, let first = loaded.first {
                            // Propagate the real UnreadableVault error when zero slots open.
                            let dev = try Device.open(folder: first.folderPath, keystore: KeychainKeystore.shared)
                            devs[first.slotId] = dev
                        }
                        return (loaded, devs)
                    })
                }
            }
            guard !closed else { return }
            slotInfos = infos
            slotDevices = devices
            activeSlotId = infos.first?.slotId ?? BiometricUnlock.defaultSlotId
            targetSlotId = activeSlotId
            await refreshSlotSummaries()
            guard let opened = device else {
                stage = .noVault
                return
            }
            switch opened.state() {
            case .locked: stage = .locked
            case .unlocked: await listOffered()
            case .removed: stage = .removed
            case .noVault, .joining: stage = .noVault
            }
        } catch MobileError.UnreadableVault(let reason) {
            stage = .unreadable(reason)
        } catch {
            stage = .unreadable(describe(error))
        }
    }

    func unlock(password: String, keepForBiometrics: Bool) {
        Task {
            if keepForBiometrics {
                guard var wrappingKey = await call(L("Unlocking…"), { device -> Data in
                    let key = try device.unlockForBiometric(password: password)
                    EarlierAppLogins.move(into: device)
                    return key
                }) else { return }
                unlockedInRequestAt = ProcessInfo.processInfo.systemUptime
                _ = biometric.keepWrappingKey(&wrappingKey)
            } else {
                guard await call(L("Unlocking…"), { device -> Void in
                    try device.unlock(password: password)
                    EarlierAppLogins.move(into: device)
                }) != nil else { return }
                unlockedInRequestAt = ProcessInfo.processInfo.systemUptime
            }
            await listOffered()
        }
    }

    /// Asks for a face or a finger as the screen first shows the vault
    /// locked, once per request, if a wrapping key or legacy password is kept.
    func askAtOnce() {
        guard !askedAtOnce else { return }
        askedAtOnce = true
        if biometric.available && biometric.enabled { unlockWithBiometrics() }
    }

    func unlockWithBiometrics() {
        guard !asking else { return }
        asking = true
        Task {
            let biometric = biometric
            let reason: String
            if let create = passkeyCreate {
                reason = L("Unlock the vault to save a passkey for %@", create.rpId)
            } else if let signIn = passkeySignIn {
                reason = L("Unlock the vault to sign in to %@", signIn.rpId)
            } else if saving != nil {
                reason = L("Unlock the vault to save a login")
            } else if inserting {
                reason = L("Unlock the vault to insert text")
            } else {
                reason = L("Unlock the vault to fill a login")
            }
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
                busy = L("Unlocking…")
                var unlocked = false
                do {
                    try await runRaw { device in
                        var key = keyBox.take()
                        defer { BiometricUnlock.zero(&key) }
                        try device.unlockWithKey(wrappingKey: key)
                        EarlierAppLogins.move(into: device)
                    }
                    unlocked = true
                } catch MobileError.InvalidCredentials {
                    keyBox.wipe()
                    biometric.disable()
                    notice = describe(MobileError.InvalidCredentials)
                } catch {
                    keyBox.wipe()
                    notice = describe(error)
                }
                busy = nil
                guard unlocked else { return }
                unlockedInRequestAt = ProcessInfo.processInfo.systemUptime
                await listOffered()
            } else if let kept = legacyPassword {
                guard var upgradedKey = await call(L("Unlocking…"), { device -> Data in
                    let key = try device.unlockForBiometric(password: kept)
                    EarlierAppLogins.move(into: device)
                    return key
                }) else { return }
                unlockedInRequestAt = ProcessInfo.processInfo.systemUptime
                _ = biometric.keepWrappingKey(&upgradedKey)
                await listOffered()
            }
        }
    }

    private func unlockedPairs() -> [(VaultSlotInfo, Device)] {
        slotInfos.compactMap { info in
            guard let dev = slotDevices[info.slotId] else { return nil }
            return (info, dev)
        }
    }

    private func listOffered() async {
        await refreshSlotSummaries()
        let pairs = unlockedPairs()
        if let create = passkeyCreate {
            let targetId = slots.contains(where: { $0.slotId == targetSlotId && $0.unlocked }) ? targetSlotId : activeSlotId
            targetSlotId = targetId
            do {
                let found: PasskeyCreation = try await runRaw(slotId: targetId) { device in
                    try device.iosPasskeyCreation(request: create)
                }
                passkeyCreation = found
                passkeyError = nil
            } catch {
                passkeyCreation = nil
                passkeyError = describe(error)
            }
            stage = .unlocked
            return
        }
        if let signIn = passkeySignIn {
            do {
                let (combined, attributed): (PasskeySignIn?, [AttributedFillPasskeyChoice]) = try await withCheckedThrowingContinuation { continuation in
                    queue.async {
                        continuation.resume(with: Result {
                            var firstSignIn: PasskeySignIn?
                            var allChoices: [AttributedFillPasskeyChoice] = []
                            var lastError: Error?
                            for (info, dev) in pairs where dev.state() == .unlocked {
                                do {
                                    let res = try dev.iosPasskeySignIn(request: signIn)
                                    if firstSignIn == nil { firstSignIn = res }
                                    for choice in res.passkeys {
                                        allChoices.append(
                                            AttributedFillPasskeyChoice(
                                                slotId: info.slotId,
                                                vaultName: info.name,
                                                badgeColor: info.badgeColor,
                                                rpId: res.rpId,
                                                verification: res.verification,
                                                choice: choice
                                            )
                                        )
                                    }
                                } catch {
                                    lastError = error
                                }
                            }
                            if firstSignIn == nil, let lastError { throw lastError }
                            return (firstSignIn, allChoices)
                        })
                    }
                }
                passkeyAssertion = combined
                attributedPasskeys = attributed
                passkeyError = nil
            } catch {
                passkeyAssertion = nil
                attributedPasskeys = []
                passkeyError = describe(error)
            }
            if passkeyOnly {
                stage = .unlocked
                return
            }
        }
        if inserting {
            let found: [AttributedFillItem] = await withCheckedContinuation { continuation in
                queue.async {
                    var list: [AttributedFillItem] = []
                    for (info, dev) in pairs where dev.state() == .unlocked {
                        if let items = try? dev.items() {
                            for item in items where !(item.kind == .card && item.conflict) {
                                list.append(AttributedFillItem(slotId: info.slotId, vaultName: info.name, badgeColor: info.badgeColor, item: item))
                            }
                        }
                    }
                    list.sort { $0.item.title.localizedCaseInsensitiveCompare($1.item.title) == .orderedAscending }
                    continuation.resume(returning: list)
                }
            }
            offered = found
            stage = .unlocked
            return
        }
        let asked = requester.asked
        let asks = asks
        let found: [AttributedFillItem] = await withCheckedContinuation { continuation in
            queue.async {
                guard let asked else { return continuation.resume(returning: []) }
                var list: [AttributedFillItem] = []
                for (info, dev) in pairs where dev.state() == .unlocked {
                    if let offer = try? dev.offer(requester: asked, asks: asks) {
                        for item in offer.logins {
                            list.append(AttributedFillItem(slotId: info.slotId, vaultName: info.name, badgeColor: info.badgeColor, item: item))
                        }
                    }
                }
                list.sort { $0.item.title.localizedCaseInsensitiveCompare($1.item.title) == .orderedAscending }
                continuation.resume(returning: list)
            }
        }
        offered = found
        if saving != nil {
            await listCandidates()
        }
        stage = .unlocked
        if saving == nil, attributedPasskeys.isEmpty, case .unnamed = requester { await chooseAny() }
    }

    private func runRaw<T>(slotId: String? = nil, _ work: @escaping (Device) throws -> T) async throws -> T {
        let target = slotDevices[slotId ?? activeSlotId]
        return try await withCheckedThrowingContinuation { continuation in
            queue.async {
                guard let target else { return continuation.resume(throwing: MobileError.NoVault) }
                continuation.resume(with: Result { try work(target) })
            }
        }
    }

    /// Consumes a fresh unlock completed inside this request once for passkey
    /// user verification.
    private func consumeFreshUnlock() -> Bool {
        guard let at = unlockedInRequestAt else { return false }
        unlockedInRequestAt = nil
        return ProcessInfo.processInfo.systemUptime - at <= Self.freshUnlockTTL
    }

    /// Verifies the owner for a passkey ceremony:
    /// - A fresh explicit unlock in this exact request (<=60s) satisfies UV once.
    /// - Otherwise `.discouraged` proceeds with `verified = false`.
    /// - Otherwise Face ID / Touch ID (biometrics only, never device passcode)
    ///   is asked, falling back to explicit vault-password re-verification when
    ///   required or requested.
    private func verifyOwner(
        for verification: PasskeyVerification,
        title: String,
        onReady: @escaping (Bool) async -> Void
    ) {
        if consumeFreshUnlock() {
            Task { await onReady(true) }
            return
        }
        if verification == .discouraged {
            Task { await onReady(false) }
            return
        }
        guard !asking else { return }
        asking = true
        Task {
            let biometric = biometric
            let outcome = await withCheckedContinuation { continuation in
                DispatchQueue.global().async { continuation.resume(returning: biometric.verify(reason: title)) }
            }
            asking = false
            switch outcome {
            case .verified:
                await onReady(true)
            case .cancelled:
                return
            case .fallback:
                verifyPasswordPrompt = PendingPasswordVerification(title: title) {
                    await onReady(true)
                }
            case .unavailable:
                if verification == .required {
                    verifyPasswordPrompt = PendingPasswordVerification(title: title) {
                        await onReady(true)
                    }
                } else {
                    await onReady(false)
                }
            case let .failed(reason):
                notice = reason
                if verification == .required {
                    verifyPasswordPrompt = PendingPasswordVerification(title: title) {
                        await onReady(true)
                    }
                }
            }
        }
    }

    /// Re-verifies this phone's vault password for passkey UV by locking and
    /// immediately re-unlocking the device; a wrong password fails closed and
    /// returns the screen to `.locked`.
    func submitPasswordVerification(_ password: String) {
        guard let pending = verifyPasswordPrompt else { return }
        Task {
            busy = L("Verifying…")
            do {
                try await runRaw { device -> Void in
                    if device.state() == .unlocked { device.lock() }
                    try device.unlock(password: password)
                }
                busy = nil
                verifyPasswordPrompt = nil
                await pending.onVerified()
            } catch MobileError.InvalidCredentials {
                busy = nil
                verifyPasswordPrompt = nil
                unlockedInRequestAt = nil
                stage = .locked
                notice = describe(MobileError.InvalidCredentials)
            } catch {
                busy = nil
                notice = describe(error)
            }
        }
    }

    func dismissPasswordVerification() {
        verifyPasswordPrompt = nil
    }

    /// Creates and saves the requested passkey into `targetSlotId` (into `loginId` or a new login).
    func createPasskey(into loginId: String?) {
        guard let request = passkeyCreate, let creation = passkeyCreation else { return }
        let destSlot = targetSlotId
        verifyOwner(for: creation.verification, title: L("Save a passkey for %@", creation.rpId)) { [weak self] verified in
            guard let self else { return }
            guard let created: IosPasskeyRegistration = await self.call(L("Saving passkey…"), slotId: destSlot, { device -> IosPasskeyRegistration in
                try device.iosCreatePasskey(request: request, verified: verified, into: loginId)
            }) else { return }
            self.close()
            self.onPasskeyCreated(created)
        }
    }

    /// Signs in with the chosen attributed passkey after verifying the owner as the site asked.
    func signInWithPasskey(_ entry: AttributedFillPasskeyChoice) {
        guard let request = passkeySignIn else { return }
        verifyOwner(for: entry.verification, title: L("Sign in to %@", entry.rpId)) { [weak self] verified in
            guard let self else { return }
            guard let assertion: IosPasskeyAssertion = await self.call(L("Signing in…"), slotId: entry.slotId, { device -> IosPasskeyAssertion in
                try device.iosSignInWithPasskey(
                    request: request,
                    itemId: entry.choice.itemId,
                    credentialId: entry.choice.credentialId,
                    verified: verified
                )
            }) else { return }
            self.close()
            self.onPasskeyAssertion(assertion)
        }
    }

    /// Of the logins the form could be filled with across all unlocked vaults, those its save could go into.
    private func listCandidates() async {
        guard let saving, let asked = requester.asked else { return }
        let pairs = unlockedPairs()
        let found: [AttributedFillSaveCandidate] = await withCheckedContinuation { continuation in
            queue.async {
                var list: [AttributedFillSaveCandidate] = []
                for (info, dev) in pairs where dev.state() == .unlocked {
                    if let items = try? dev.saveCandidatesFor(requester: asked, username: saving.username, password: saving.password) {
                        for item in items {
                            list.append(AttributedFillSaveCandidate(slotId: info.slotId, vaultName: info.name, badgeColor: info.badgeColor, candidate: item))
                        }
                    }
                }
                list.sort { $0.candidate.title.localizedCaseInsensitiveCompare($1.candidate.title) == .orderedAscending }
                continuation.resume(returning: list)
            }
        }
        candidates = found
    }

    /// Every login across all unlocked vaults (with a one-time code, for a code).
    func chooseAny() async {
        let asks = asks
        let pairs = unlockedPairs()
        let found: [AttributedFillItem] = await withCheckedContinuation { continuation in
            queue.async {
                var list: [AttributedFillItem] = []
                for (info, dev) in pairs where dev.state() == .unlocked {
                    if let items = try? dev.loginsToChoose(asks: asks) {
                        for item in items {
                            list.append(AttributedFillItem(slotId: info.slotId, vaultName: info.name, badgeColor: info.badgeColor, item: item))
                        }
                    }
                }
                list.sort { $0.item.title.localizedCaseInsensitiveCompare($1.item.title) == .orderedAscending }
                continuation.resume(returning: list)
            }
        }
        all = found
    }

    /// What the form asks for: a login, or a one-time code.
    private var asks: Asks { oneTimeCode ? .oneTimeCode : .login }

    /// Fills a login offered for this requester from its owning vault slot.
    func fill(_ entry: AttributedFillItem) {
        fill(entry, chosenNow: false)
    }

    /// Fills a login the owner chose among every login from its owning vault slot.
    func fillChosen(_ entry: AttributedFillItem) {
        fill(entry, chosenNow: true)
    }

    private func fill(_ entry: AttributedFillItem, chosenNow: Bool) {
        guard let asked = requester.asked else { return }
        let asks = asks
        Task {
            guard let filled = await call(nil, slotId: entry.slotId, { device -> Filled in
                try chosenNow
                    ? device.fillChosen(requester: asked, id: entry.item.id, asks: asks)
                    : device.fill(requester: asked, id: entry.item.id, asks: asks)
            }) else { return }
            close()
            if let code = filled.oneTimeCode {
                onCode(code)
            } else if let credentials = filled.credentials {
                onFill(credentials)
            }
        }
    }

    /// What of `entry` can be inserted, once the owner chose it.
    func chooseToInsert(_ entry: AttributedFillItem) {
        if entry.item.kind == .card && entry.item.conflict {
            notice = L("Two devices changed this card at once · choose a version on your computer")
            return
        }
        Task {
            guard let detail = await call(nil, slotId: entry.slotId, { try $0.item(id: entry.item.id) }) else { return }
            if detail.kind == .card && detail.conflict {
                notice = L("Two devices changed this card at once · choose a version on your computer")
                return
            }
            insertingFrom = (entry, InsertField.of(detail))
        }
    }

    /// Back to the list of items.
    func chooseAnotherToInsert() {
        insertingFrom = nil
    }

    /// Gives the text of `field` of the item chosen, and ends the request.
    func insert(_ field: InsertField) {
        guard let entry = insertingFrom?.entry else { return }
        Task {
            guard let text = await call(nil, slotId: entry.slotId, { try field.text(of: entry.item.id, in: $0) }) else { return }
            close()
            onText(text)
        }
    }

    /// The title a new login from this save starts with.
    var suggestedTitle: String {
        if let title = saving?.title?.trimmingCharacters(in: .whitespaces), !title.isEmpty { return title }
        switch requester {
        case let .origins(origins): return origins.first.map { $0.replacingOccurrences(of: "https://", with: "") } ?? ""
        case let .app(_, name): return name
        case .refused, .unnamed: return ""
        }
    }

    /// Saves the form's login as a new one into `targetSlotId`.
    func saveNew(title: String) {
        guard let saving, let asked = requester.asked else { return }
        let destSlot = targetSlotId
        Task {
            guard await call(L("Saving…"), slotId: destSlot, {
                try $0.saveNew(requester: asked, title: title, username: saving.username, password: saving.password)
            }) != nil else { return }
            finishSave()
        }
    }

    /// Puts the form's password into `entry.candidate` in `entry.slotId`.
    func update(_ entry: AttributedFillSaveCandidate) {
        guard let saving, let asked = requester.asked else { return }
        let target = slotDevices[entry.slotId]
        Task {
            do {
                busy = L("Saving…")
                defer { busy = nil }
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                    queue.async {
                        guard let target else { return continuation.resume(throwing: MobileError.NoVault) }
                        continuation.resume(with: Result {
                            try target.updateSaved(
                                requester: asked, id: entry.candidate.id, revision: entry.candidate.revision,
                                username: saving.username, password: saving.password
                            )
                        })
                    }
                }
                finishSave()
            } catch MobileError.ChangedElsewhere {
                notice = L("That login changed since this screen read it · choose again")
                await listCandidates()
            } catch {
                notice = describe(error)
            }
        }
    }

    /// The vault has the form's login already, or has it now.
    func finishSave() {
        close()
        onSaved()
    }

    /// Opens the inline strong-password generator for a sign-up or change-password form.
    func startGenerating() {
        generateCandidates = []
        generating = true
    }

    /// Leaves the inline generator back to the login/insert list.
    func stopGenerating() {
        generating = false
        generateCandidates = []
    }

    /// Refreshes which existing logins across all unlocked vaults match `username`.
    func refreshGenerateCandidates(username: String, password: String) async {
        guard !inserting, let asked = requester.asked, !password.isEmpty else {
            generateCandidates = []
            return
        }
        let pairs = unlockedPairs()
        let found: [AttributedFillSaveCandidate] = await withCheckedContinuation { continuation in
            queue.async {
                var list: [AttributedFillSaveCandidate] = []
                for (info, dev) in pairs where dev.state() == .unlocked {
                    if let items = try? dev.saveCandidatesFor(requester: asked, username: username, password: password) {
                        for item in items {
                            list.append(AttributedFillSaveCandidate(slotId: info.slotId, vaultName: info.name, badgeColor: info.badgeColor, candidate: item))
                        }
                    }
                }
                list.sort { $0.candidate.title.localizedCaseInsensitiveCompare($1.candidate.title) == .orderedAscending }
                continuation.resume(returning: list)
            }
        }
        generateCandidates = found
    }

    /// Saves a newly generated strong password into `targetSlotId`, then fills it immediately.
    func saveAndFillNew(title: String, username: String, password: String) {
        let trimmedTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedTitle.isEmpty, !password.isEmpty, let asked = requester.asked else { return }
        let destSlot = targetSlotId
        Task {
            guard await call(L("Saving…"), slotId: destSlot, {
                try $0.saveNew(requester: asked, title: trimmedTitle, username: username, password: password)
            }) != nil else { return }
            close()
            if inserting {
                onText(password)
            } else {
                onFill(FillCredentials(username: username, password: password))
            }
        }
    }

    /// Updates an existing login in `entry.slotId` with a freshly generated password, then fills it.
    func updateAndFill(_ entry: AttributedFillSaveCandidate, username: String, password: String) {
        guard !inserting, !password.isEmpty, let asked = requester.asked else { return }
        let target = slotDevices[entry.slotId]
        Task {
            do {
                busy = L("Saving…")
                defer { busy = nil }
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                    queue.async {
                        guard let target else { return continuation.resume(throwing: MobileError.NoVault) }
                        continuation.resume(with: Result {
                            try target.updateSaved(
                                requester: asked,
                                id: entry.candidate.id,
                                revision: entry.candidate.revision,
                                username: username,
                                password: password
                            )
                        })
                    }
                }
                close()
                onFill(FillCredentials(username: username.isEmpty ? entry.candidate.username : username, password: password))
            } catch MobileError.ChangedElsewhere {
                notice = L("That login changed since this screen read it · choose again")
                await refreshGenerateCandidates(username: username, password: password)
            } catch {
                notice = describe(error)
            }
        }
    }

    func cancel() {
        close()
        onCancel()
    }

    /// Locks and releases ALL open vault devices: nothing stays open.
    func close() {
        closed = true
        generating = false
        unlockedInRequestAt = nil
        verifyPasswordPrompt = nil
        let devices = Array(slotDevices.values)
        slotDevices.removeAll()
        queue.async {
            for dev in devices { dev.lock() }
        }
    }
}

/// A field of an item that can be inserted as text, by how its value is
/// had: some from what the item shows, the secrets only when chosen.
struct InsertField: Identifiable, Equatable {
    enum Source: Equatable {
        case shown(String)
        case password
        case oneTimeCode
        case cardNumber
        case cardSecurityCode
        case field(String)
    }

    let id: String
    let label: String
    let source: Source

    init(key: String, label: String? = nil, source: Source) {
        self.id = key
        self.label = label ?? key
        self.source = source
    }

    /// What of `detail` can be inserted: for a login its username, password,
    /// code, and website; for a card its number, security code, cardholder,
    /// and expiry; then any other field, and the notes. Cards in conflict
    /// yield nothing until settled on a computer.
    static func of(_ detail: ItemDetail) -> [InsertField] {
        if detail.kind == .card && detail.conflict { return [] }
        var fields: [InsertField] = []
        if let card = detail.card {
            if card.hasNumber { fields.append(InsertField(key: "Number", label: L("Number"), source: .cardNumber)) }
            if card.hasSecurityCode { fields.append(InsertField(key: "Security code", label: L("Security code"), source: .cardSecurityCode)) }
            if !card.cardholder.isEmpty { fields.append(InsertField(key: "Cardholder name", label: L("Cardholder name"), source: .shown(card.cardholder))) }
            if !card.expiryMonth.isEmpty && !card.expiryYear.isEmpty {
                let year = card.expiryYear.count == 4 ? String(card.expiryYear.suffix(2)) : card.expiryYear
                fields.append(InsertField(key: "Expiry (MM/YY)", label: L("Expiry (MM/YY)"), source: .shown("\(card.expiryMonth)/\(year)")))
            }
            if !card.expiryMonth.isEmpty { fields.append(InsertField(key: "Expiry month", label: L("Expiry month"), source: .shown(card.expiryMonth))) }
            if !card.expiryYear.isEmpty { fields.append(InsertField(key: "Expiry year", label: L("Expiry year"), source: .shown(card.expiryYear))) }
        }
        if let identity = detail.identity {
            let fullName = [identity.titlePrefix, identity.firstName, identity.middleName, identity.lastName]
                .filter { !$0.isEmpty }
                .joined(separator: " ")
            if !fullName.isEmpty { fields.append(InsertField(key: "Name", label: L("Name"), source: .shown(fullName))) }
            if !identity.company.isEmpty { fields.append(InsertField(key: "Company", label: L("Company"), source: .shown(identity.company))) }
            if !identity.email.isEmpty { fields.append(InsertField(key: "Email", label: L("Email"), source: .shown(identity.email))) }
            if !identity.phone.isEmpty { fields.append(InsertField(key: "Phone", label: L("Phone"), source: .shown(identity.phone))) }
            if !identity.address1.isEmpty { fields.append(InsertField(key: "Address line 1", label: L("Address line 1"), source: .shown(identity.address1))) }
            if !identity.address2.isEmpty { fields.append(InsertField(key: "Address line 2", label: L("Address line 2"), source: .shown(identity.address2))) }
            if !identity.address3.isEmpty { fields.append(InsertField(key: "Address line 3", label: L("Address line 3"), source: .shown(identity.address3))) }
            if !identity.city.isEmpty { fields.append(InsertField(key: "City", label: L("City"), source: .shown(identity.city))) }
            if !identity.state.isEmpty { fields.append(InsertField(key: "State or province", label: L("State or province"), source: .shown(identity.state))) }
            if !identity.postalCode.isEmpty { fields.append(InsertField(key: "Postal code", label: L("Postal code"), source: .shown(identity.postalCode))) }
            if !identity.country.isEmpty { fields.append(InsertField(key: "Country", label: L("Country"), source: .shown(identity.country))) }
            if identity.hasSsn { fields.append(InsertField(key: "Social security number", label: L("Social security number"), source: .field("Social security number"))) }
            if identity.hasPassportNumber { fields.append(InsertField(key: "Passport number", label: L("Passport number"), source: .field("Passport number"))) }
            if identity.hasLicenseNumber { fields.append(InsertField(key: "License number", label: L("License number"), source: .field("License number"))) }
        }
        if !detail.username.isEmpty { fields.append(InsertField(key: "Username", label: L("Username"), source: .shown(detail.username))) }
        if detail.hasPassword { fields.append(InsertField(key: "Password", label: L("Password"), source: .password)) }
        if detail.hasOneTimeCode { fields.append(InsertField(key: "One-time code", label: L("One-time code"), source: .oneTimeCode)) }
        if !detail.url.isEmpty { fields.append(InsertField(key: "Website", label: L("Website"), source: .shown(detail.url))) }
        fields += detail.fields.map { InsertField(key: $0, label: $0, source: .field($0)) }
        if !detail.notes.isEmpty { fields.append(InsertField(key: "Notes", label: L("Notes"), source: .shown(detail.notes))) }
        return fields
    }

    /// Whether its value is a secret, which the screen does not show.
    var isSecret: Bool {
        if case .shown = source { return false }
        return true
    }

    func text(of id: String, in device: Device) throws -> String {
        switch source {
        case let .shown(text): text
        case .password: try device.password(id: id)
        case .oneTimeCode: try device.oneTimeCode(id: id)
        case .cardNumber: try device.fillCard(id: id).number
        case .cardSecurityCode: try device.fillCard(id: id).securityCode
        case let .field(name): try device.field(id: id, name: name)
        }
    }
}
