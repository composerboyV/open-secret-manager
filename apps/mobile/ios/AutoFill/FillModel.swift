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

/// The fill, passkey, or save screen's state: the device opened on the vault
/// the app shares, never online, unlocked for this one request and dropped
/// when it ends. A fill is of a login's username and password, a passkey
/// assertion or registration, a one-time code, or the text of one field of
/// any item.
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
    /// For text to insert: the item chosen, and what of it can be inserted.
    @Published private(set) var insertingFrom: (item: ItemSummary, fields: [InsertField])?
    @Published private(set) var stage: Stage = .opening
    /// What may be filled: the logins for the origins, or those chosen for the app.
    @Published private(set) var offered: [ItemSummary] = []
    /// Every login, once the owner asks to choose one for an app.
    @Published private(set) var all: [ItemSummary]?
    /// For a save: the logins the form could be filled with, under its username.
    @Published private(set) var candidates: [SaveCandidate] = []
    /// Set while the owner is generating a strong password for a sign-up or
    /// password-change form inside AutoFill.
    @Published private(set) var generating = false
    /// Existing logins matching the requester and username while generating a
    /// new password, so the owner can update one instead of creating a duplicate.
    @Published private(set) var generateCandidates: [SaveCandidate] = []
    /// For passkey registration: what the owner is asked and which on-site logins it may attach to.
    @Published private(set) var passkeyCreation: PasskeyCreation?
    /// For passkey sign-in: the passkeys the vault holds for the relying party.
    @Published private(set) var passkeyAssertion: PasskeySignIn?
    /// If the passkey request itself was refused by core validation.
    @Published private(set) var passkeyError: String?
    /// Set when a passkey ceremony needs explicit vault-password re-verification.
    @Published private(set) var verifyPasswordPrompt: PendingPasswordVerification?
    @Published private(set) var busy: String?
    @Published var notice: String?
    let biometric = BiometricUnlock()

    private let queue = DispatchQueue(label: "org.opensecretmanager.autofill")
    private var device: Device?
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

    private func call<T>(_ busy: String? = nil, _ work: @escaping (Device) throws -> T) async -> T? {
        if let busy { self.busy = busy }
        defer { if busy != nil { self.busy = nil } }
        do {
            return try await withCheckedThrowingContinuation { continuation in
                queue.async { [device] in
                    guard let device else { return continuation.resume(throwing: MobileError.NoVault) }
                    continuation.resume(with: Result { try work(device) })
                }
            }
        } catch {
            notice = describe(error)
            return nil
        }
    }

    private func open() async {
        do {
            let folder = try DeviceFolder.url()
            let opened = try await withCheckedThrowingContinuation { continuation in
                queue.async {
                    continuation.resume(with: Result {
                        let device = try Device.open(folder: folder.path, keystore: KeychainKeystore.shared)
                        EarlierAppLogins.move(into: device)
                        return device
                    })
                }
            }
            guard !closed else { return }
            device = opened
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

    private func listOffered() async {
        if let create = passkeyCreate {
            do {
                let found: PasskeyCreation = try await runRaw { device in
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
                let found: PasskeySignIn = try await runRaw { device in
                    try device.iosPasskeySignIn(request: signIn)
                }
                passkeyAssertion = found
                passkeyError = nil
            } catch {
                passkeyAssertion = nil
                passkeyError = describe(error)
            }
            if passkeyOnly {
                stage = .unlocked
                return
            }
        }
        if inserting {
            // Any item's field, for the field the owner chose; cards in
            // conflict are omitted until settled on a computer.
            offered = await call { device in
                try device.items()
                    .filter { !($0.kind == .card && $0.conflict) }
                    .sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
            } ?? []
            stage = .unlocked
            return
        }
        // The vault's offer: a page's logins for its origins, an app's chosen
        // logins, nothing for no one named.
        let asked = requester.asked
        let asks = asks
        let found: [ItemSummary]? = await call { device in
            guard let asked else { return [] }
            return try device.offer(requester: asked, asks: asks).logins
        }
        guard let found else { return }
        offered = found.sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
        if saving != nil {
            await listCandidates()
        }
        stage = .unlocked
        if saving == nil, (passkeyAssertion?.passkeys.isEmpty ?? true), case .unnamed = requester { await chooseAny() }
    }

    private func runRaw<T>(_ work: @escaping (Device) throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            queue.async { [device] in
                guard let device else { return continuation.resume(throwing: MobileError.NoVault) }
                continuation.resume(with: Result { try work(device) })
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

    /// Creates and saves the requested passkey (into `into` login or a new
    /// login) after verifying the owner as the site asked.
    func createPasskey(into loginId: String?) {
        guard let request = passkeyCreate, let creation = passkeyCreation else { return }
        verifyOwner(for: creation.verification, title: L("Save a passkey for %@", creation.rpId)) { [weak self] verified in
            guard let self else { return }
            guard let created: IosPasskeyRegistration = await self.call(L("Saving passkey…"), { device -> IosPasskeyRegistration in
                try device.iosCreatePasskey(request: request, verified: verified, into: loginId)
            }) else { return }
            self.close()
            self.onPasskeyCreated(created)
        }
    }

    /// Signs in with the chosen passkey after verifying the owner as the site
    /// asked.
    func signInWithPasskey(_ choice: PasskeyChoice) {
        guard let request = passkeySignIn, let signIn = passkeyAssertion else { return }
        verifyOwner(for: signIn.verification, title: L("Sign in to %@", signIn.rpId)) { [weak self] verified in
            guard let self else { return }
            guard let assertion: IosPasskeyAssertion = await self.call(L("Signing in…"), { device -> IosPasskeyAssertion in
                try device.iosSignInWithPasskey(
                    request: request,
                    itemId: choice.itemId,
                    credentialId: choice.credentialId,
                    verified: verified
                )
            }) else { return }
            self.close()
            self.onPasskeyAssertion(assertion)
        }
    }

    /// Of the logins the form could be filled with, those its save could go into.
    private func listCandidates() async {
        guard let saving, let asked = requester.asked else { return }
        candidates = await call { device in
            try device.saveCandidatesFor(requester: asked, username: saving.username, password: saving.password)
        }?.sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending } ?? []
    }

    /// Every login (with a one-time code, for a code), for an app the owner
    /// chooses one for.
    func chooseAny() async {
        let asks = asks
        all = await call { device in
            try device.loginsToChoose(asks: asks)
                .sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
        }
    }

    /// What the form asks for: a login, or a one-time code.
    private var asks: Asks { oneTimeCode ? .oneTimeCode : .login }

    /// Fills a login the vault offered this requester.
    func fill(_ login: ItemSummary) {
        fill(login, chosenNow: false)
    }

    /// Fills a login the owner chose among every login: for an app, which
    /// the vault then keeps it for, or for a request that names no one.
    func fillChosen(_ login: ItemSummary) {
        fill(login, chosenNow: true)
    }

    private func fill(_ login: ItemSummary, chosenNow: Bool) {
        guard let asked = requester.asked else { return }
        let asks = asks
        Task {
            guard let filled = await call(nil, { device -> Filled in
                try chosenNow
                    ? device.fillChosen(requester: asked, id: login.id, asks: asks)
                    : device.fill(requester: asked, id: login.id, asks: asks)
            }) else { return }
            close()
            if let code = filled.oneTimeCode {
                onCode(code)
            } else if let credentials = filled.credentials {
                onFill(credentials)
            }
        }
    }

    /// What of `item` can be inserted, once the owner chose it.
    func chooseToInsert(_ item: ItemSummary) {
        if item.kind == .card && item.conflict {
            notice = L("Two devices changed this card at once · choose a version on your computer")
            return
        }
        Task {
            guard let detail = await call(nil, { try $0.item(id: item.id) }) else { return }
            if detail.kind == .card && detail.conflict {
                notice = L("Two devices changed this card at once · choose a version on your computer")
                return
            }
            insertingFrom = (item, InsertField.of(detail))
        }
    }

    /// Back to the list of items.
    func chooseAnotherToInsert() {
        insertingFrom = nil
    }

    /// Gives the text of `field` of the item chosen, and ends the request.
    func insert(_ field: InsertField) {
        guard let item = insertingFrom?.item else { return }
        Task {
            guard let text = await call(nil, { try field.text(of: item.id, in: $0) }) else { return }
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

    /// Saves the form's login as a new one: for the page's origin, or for
    /// the app the system names.
    func saveNew(title: String) {
        // For the page's origin, or for the app, which the vault keeps it for.
        guard let saving, let asked = requester.asked else { return }
        Task {
            guard await call(L("Saving…"), {
                try $0.saveNew(requester: asked, title: title, username: saving.username, password: saving.password)
            }) != nil else { return }
            finishSave()
        }
    }

    /// Puts the form's password into `candidate`, as it was read. If it
    /// changed since, it is read again for the owner to choose again.
    func update(_ candidate: SaveCandidate) {
        guard let saving, let asked = requester.asked else { return }
        Task {
            do {
                busy = L("Saving…")
                defer { busy = nil }
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                    queue.async { [device] in
                        guard let device else { return continuation.resume(throwing: MobileError.NoVault) }
                        continuation.resume(with: Result {
                            try device.updateSaved(
                                requester: asked, id: candidate.id, revision: candidate.revision,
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

    /// Refreshes which existing logins for this requester match `username`
    /// while the owner is generating a new password.
    func refreshGenerateCandidates(username: String, password: String) async {
        guard !inserting, let asked = requester.asked, !password.isEmpty else {
            generateCandidates = []
            return
        }
        generateCandidates = await call { device in
            try device.saveCandidatesFor(requester: asked, username: username, password: password)
        }?.sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending } ?? []
    }

    /// Saves a newly generated strong password into a new login for this
    /// requester, then immediately fills it into the requesting form (or
    /// inserts the password text in iOS 18+ text-insertion mode).
    func saveAndFillNew(title: String, username: String, password: String) {
        let trimmedTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedTitle.isEmpty, !password.isEmpty, let asked = requester.asked else { return }
        Task {
            guard await call(L("Saving…"), {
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

    /// Updates an existing login for this requester with a freshly generated
    /// strong password (keeping the old one in history), then fills it at once.
    func updateAndFill(_ candidate: SaveCandidate, username: String, password: String) {
        guard !inserting, !password.isEmpty, let asked = requester.asked else { return }
        Task {
            do {
                busy = L("Saving…")
                defer { busy = nil }
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                    queue.async { [device] in
                        guard let device else { return continuation.resume(throwing: MobileError.NoVault) }
                        continuation.resume(with: Result {
                            try device.updateSaved(
                                requester: asked,
                                id: candidate.id,
                                revision: candidate.revision,
                                username: username,
                                password: password
                            )
                        })
                    }
                }
                close()
                onFill(FillCredentials(username: username.isEmpty ? candidate.username : username, password: password))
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

    /// Locks and lets the device go: nothing of the vault stays open.
    func close() {
        closed = true
        generating = false
        unlockedInRequestAt = nil
        verifyPasswordPrompt = nil
        let device = device
        self.device = nil
        queue.async { device?.lock() }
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
