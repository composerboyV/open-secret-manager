// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import SwiftUI

/// The fill or save screen: who asks, an unlock, and what may be filled, or
/// where what the form submitted may be saved.
struct FillView: View {
    @ObservedObject var model: FillModel
    @ObservedObject private var themeSettings = ThemeSettings.shared

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    if model.inserting {
                        // iOS says nothing of where the text goes.
                        Text("Into the field you chose").font(.headline).accessibilityIdentifier("asker")
                    } else if let rpId = model.passkeyCreate?.rpId {
                        Text(L("For %@", rpId)).font(.headline).accessibilityIdentifier("asker")
                    } else if model.passkeyOnly, let rpId = model.passkeySignIn?.rpId {
                        Text(L("For %@", rpId)).font(.headline).accessibilityIdentifier("asker")
                    } else if let rpId = model.passkeySignIn?.rpId, case .unnamed = model.requester {
                        Text(L("For %@", rpId)).font(.headline).accessibilityIdentifier("asker")
                    } else {
                        Asker(requester: model.requester)
                    }
                    Divider()
                    content
                }
                .padding()
            }
            .osmScreen()
            // Locked, Face ID or Touch ID is asked for at once.
            .task(id: model.stage) { if model.stage == .locked { model.askAtOnce() } }
            .navigationTitle(navigationTitle)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: model.cancel).accessibilityIdentifier("cancel")
                }
            }
        }
        .tint(OSM.accent)
        .preferredColorScheme(themeSettings.colorScheme)
        .onAppear { themeSettings.reload() }
        .overlay { if let busy = model.busy { BusyCover(what: busy) } }
        .overlay(alignment: .bottom) { NoticeBanner(notice: $model.notice) }
    }

    private var navigationTitle: String {
        if model.generating { return L("Make a strong password") }
        if model.passkeyCreate != nil { return L("Save a passkey") }
        if model.passkeySignIn != nil { return model.passkeyOnly ? L("Sign in with a passkey") : L("Sign in") }
        if model.saving != nil { return L("Save a login") }
        if model.inserting { return L("Insert text") }
        if model.oneTimeCode { return L("Fill a one-time code") }
        return L("Fill a login")
    }

    @ViewBuilder private var content: some View {
        if let prompt = model.verifyPasswordPrompt {
            VerifyPasswordView(
                title: prompt.title,
                busy: model.busy != nil,
                onVerify: model.submitPasswordVerification,
                onCancel: model.dismissPasswordVerification
            )
        } else {
            switch model.stage {
            case .opening:
                Text("Opening…")
            case .locked:
                if model.multiVault {
                    FillSlotStrip(model: model)
                }
                UnlockFields(
                    biometric: model.biometric,
                    busy: model.busy != nil,
                    onUnlock: model.unlock,
                    onBiometrics: model.unlockWithBiometrics
                )
                .id(model.activeSlotId)
            case .unlocked:
                if model.multiVault {
                    FillSlotStrip(model: model)
                }
                if model.generating {
                    GenerateLoginChoices(model: model)
                } else if model.passkeyCreate != nil {
                    PasskeyCreateChoices(model: model)
                } else if model.passkeySignIn != nil {
                    PasskeySignInChoices(model: model)
                } else if let saving = model.saving {
                    SaveChoices(model: model, saving: saving)
                } else if model.inserting {
                    InsertChoices(model: model)
                } else {
                    Logins(model: model)
                }
            case .noVault:
                Explanation(title: L("This phone has no vault yet"), detail: L("Join your vault in Open Secret Manager first."))
            case .removed:
                Explanation(title: L("This phone was removed from the vault"), detail: nil)
            case let .unreadable(reason):
                Explanation(title: L("The vault on this phone cannot be opened"), detail: reason)
            case .nothingToFill:
                if model.saving == nil {
                    Explanation(title: L("Nothing to fill"), detail: L("Logins are filled only into pages over https whose address can be read in full."))
                } else {
                    Explanation(title: L("Nothing to save"), detail: L("Logins are saved only for pages over https whose address can be read in full."))
                }
            }
        }
    }
}

/// Who the login would go to, as the owner should check it.
private struct Asker: View {
    let requester: FillRequester

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            switch requester {
            case let .origins(origins):
                Text(L("For %@", origins.map { $0.replacingOccurrences(of: "https://", with: "") }.joined(separator: ", ")))
                    .font(.headline).accessibilityIdentifier("asker")
            case let .app(id, name):
                Text(L("For the app %@", name)).font(.headline).accessibilityIdentifier("asker")
                Text(id).font(.caption).foregroundStyle(.secondary)
            case let .refused(address):
                Text(address.isEmpty ? L("For a page whose address cannot be read") : L("For %@", address))
                    .font(.headline).accessibilityIdentifier("asker")
            case .unnamed:
                Text(L("For an app that does not say which site it belongs to")).font(.headline).accessibilityIdentifier("asker")
            }
        }
    }
}

private struct Logins: View {
    @ObservedObject var model: FillModel
    @State private var query = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if case .origins = model.requester, model.offered.isEmpty {
                Explanation(
                    title: model.oneTimeCode ? L("No login with a one-time code for this site") : L("No login for this site"),
                    detail: L("A login is offered only on the site it was saved for: over https, on the same host and port.")
                )
                .accessibilityIdentifier("no-logins")
            }
            if !model.oneTimeCode, model.requester.asked != nil {
                Button { model.startGenerating() } label: {
                    Label("Make a strong password", systemImage: "key.fill")
                }
                .buttonStyle(.borderedProminent)
                .accessibilityIdentifier("make-strong-password")
            }
            Rows(logins: model.offered, showVaultBadge: model.multiVault, onChoose: model.fill)
            LockedVaultHint(lockedCount: model.lockedVaultCount)
            if let all = model.all {
                Text(warning)
                    .foregroundStyle(.red)
                    .accessibilityIdentifier("warning")
                // Every login, narrowed as the app's list is.
                TextField("Search", text: $query)
                    .osmField()
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .accessibilityIdentifier("fill-search")
                Rows(logins: all.filter { entry in
                    query.isEmpty || entry.item.title.localizedCaseInsensitiveContains(query)
                        || entry.item.username.localizedCaseInsensitiveContains(query)
                        || entry.item.url.localizedCaseInsensitiveContains(query)
                }, showVaultBadge: model.multiVault, onChoose: model.fillChosen)
            } else if case .app = model.requester {
                Button(model.offered.isEmpty ? L("Choose a login for this app…") : L("Choose another login…")) {
                    Task { await model.chooseAny() }
                }
                .accessibilityIdentifier("choose-another")
            }
        }
    }

    private var warning: String {
        switch model.requester {
        case let .app(_, name):
            L("An app cannot be checked against a login's address. Choose only a login meant for %@: it is offered to this app again, and to no other.", name)
        default:
            L("This app cannot be checked against a login's address, and it does not say which app it is. Choose only a login meant for it.")
        }
    }
}

/// Where what the form submitted goes: into a login the same form could be
/// filled with, under the username it sent, or into a new login.
private struct SaveChoices: View {
    @ObservedObject var model: FillModel
    let saving: Saving
    @State private var title: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Username").font(.caption).foregroundStyle(.secondary)
                Text(saving.username.isEmpty ? L("None") : saving.username).accessibilityIdentifier("save-username")
                Text("The password the form sent is not shown.").font(.caption).foregroundStyle(.secondary)
            }
            if let already = model.candidates.first(where: { $0.candidate.hasThisPassword }) {
                Text(L("Already saved, in %@", already.candidate.title)).font(.headline).accessibilityIdentifier("already-saved")
                if model.multiVault {
                    VaultBadge(name: already.vaultName, colorKey: already.badgeColor)
                }
                Button("Done", action: model.finishSave)
                    .buttonStyle(.borderedProminent)
                    .accessibilityIdentifier("done")
            } else {
                if !model.candidates.isEmpty {
                    Divider()
                    Text("Update a login").font(.headline).accessibilityAddTraits(.isHeader)
                    ForEach(model.candidates) { entry in
                        let candidate = entry.candidate
                        let label = candidate.username.isEmpty
                            ? L("Update the password of %@", candidate.title)
                            : L("Update the password of %@ (%@)", candidate.title, candidate.username)
                        Button { model.update(entry) } label: {
                            HStack(spacing: 8) {
                                Text(label)
                                if model.multiVault {
                                    VaultBadge(name: entry.vaultName, colorKey: entry.badgeColor)
                                }
                            }
                        }
                        .buttonStyle(.bordered)
                        .disabled(model.busy != nil)
                        .accessibilityIdentifier("update:\(candidate.title)")
                    }
                }
                Divider()
                Text(model.candidates.isEmpty ? L("Save a new login") : L("Or save a new login"))
                    .font(.headline)
                    .accessibilityAddTraits(.isHeader)
                FillTargetVaultPicker(model: model)
                TextField("Title", text: titleBinding)
                    .osmField()
                    .accessibilityIdentifier("save-title")
                Text(whereOffered).font(.caption).foregroundStyle(.secondary)
                Button("Save as a new login") { model.saveNew(title: titleBinding.wrappedValue) }
                    .buttonStyle(.borderedProminent)
                    .disabled(titleBinding.wrappedValue.trimmingCharacters(in: .whitespaces).isEmpty || model.busy != nil)
                    .accessibilityIdentifier("save-new")
            }
        }
    }

    /// The title field, starting from what the model suggests.
    private var titleBinding: Binding<String> {
        Binding(get: { title ?? model.suggestedTitle }, set: { title = $0 })
    }

    private var whereOffered: String {
        switch model.requester {
        case let .origins(origins):
            L("It is offered on %@ only.", origins.first.map { $0.replacingOccurrences(of: "https://", with: "") } ?? L("this site"))
        case let .app(_, name):
            L("It is offered to %@ again, and to no other app.", name)
        case .refused, .unnamed:
            L("This app does not say which site it belongs to: to fill the login into it, you choose it, warned.")
        }
    }
}

/// For text to insert: any item, then one of its fields, whose text goes
/// into the field the owner chose. A secret is not shown.
private struct InsertChoices: View {
    @ObservedObject var model: FillModel
    @State private var query = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if let chosen = model.insertingFrom {
                Text(chosen.entry.item.title).font(.headline).accessibilityIdentifier("insert-item")
                ForEach(chosen.fields) { field in
                    Button { model.insert(field) } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(field.label).font(.body)
                            if case let .shown(text) = field.source, !field.isSecret {
                                Text(text).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("insert-field:\(field.id)")
                    Divider()
                }
                Button("Choose another item", action: model.chooseAnotherToInsert).accessibilityIdentifier("insert-another")
            } else {
                Text("Choose an item, then what of it goes into the field: a card's number, a password, or another. Insert it only where you mean it to go.")
                    .font(.callout)
                Button { model.startGenerating() } label: {
                    Label("Make a strong password", systemImage: "key.fill")
                }
                .buttonStyle(.bordered)
                .accessibilityIdentifier("make-strong-password")
                TextField("Search", text: $query)
                    .osmField()
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .accessibilityIdentifier("fill-search")
                LockedVaultHint(lockedCount: model.lockedVaultCount)
                ForEach(model.offered.filter { entry in
                    query.isEmpty || entry.item.title.localizedCaseInsensitiveContains(query)
                        || entry.item.username.localizedCaseInsensitiveContains(query)
                        || entry.item.url.localizedCaseInsensitiveContains(query)
                }) { entry in
                    let item = entry.item
                    Button { model.chooseToInsert(entry) } label: {
                        HStack(spacing: 12) {
                            ItemAvatar(title: item.title, kind: item.kind, size: 36)
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(item.title).font(.body.weight(.semibold))
                                    if model.multiVault {
                                        VaultBadge(name: entry.vaultName, colorKey: entry.badgeColor)
                                    }
                                }
                                let below = item.kind == .card ? cardLine(brand: item.brand, ending: item.cardEnding) : item.username
                                if !below.isEmpty { Text(below).font(.caption).foregroundStyle(.secondary) }
                            }
                            Spacer(minLength: 0)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("insert:\(item.title)")
                    Divider()
                }
            }
        }
    }
}

private struct Rows: View {
    let logins: [AttributedFillItem]
    let showVaultBadge: Bool
    let onChoose: (AttributedFillItem) -> Void

    var body: some View {
        ForEach(logins) { entry in
            let login = entry.item
            Button { onChoose(entry) } label: {
                HStack(spacing: 12) {
                    ItemAvatar(title: login.title, kind: login.kind, size: 36)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(login.title).font(.body.weight(.semibold))
                            if showVaultBadge {
                                VaultBadge(name: entry.vaultName, colorKey: entry.badgeColor)
                            }
                        }
                        if !login.username.isEmpty {
                            Text(login.username).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Spacer(minLength: 0)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("fill:\(login.title)")
            Divider()
        }
    }
}

private struct Explanation: View {
    let title: String
    let detail: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.headline).accessibilityIdentifier("message")
            if let detail { Text(detail).font(.body) }
        }
    }
}

/// Vault-password re-verification for a passkey ceremony when biometrics are
/// unavailable or declined and the initial unlock is no longer fresh.
private struct VerifyPasswordView: View {
    let title: String
    let busy: Bool
    let onVerify: (String) -> Void
    let onCancel: () -> Void
    @State private var password = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(title).font(.headline)
            Text("Enter this phone's vault password to verify it is you.")
                .font(.callout)
                .foregroundStyle(.secondary)
            SecureField("This phone's password", text: $password)
                .osmField()
                .submitLabel(.go)
                .onSubmit(submit)
                .accessibilityIdentifier("verify-password")
            Button("Verify", action: submit)
                .buttonStyle(.wide)
                .disabled(password.isEmpty || busy)
                .accessibilityIdentifier("verify-password-confirm")
            Button("Back", action: onCancel)
                .buttonStyle(.wideQuiet)
        }
    }

    private func submit() {
        guard !password.isEmpty else { return }
        let typed = password
        password = ""
        onVerify(typed)
    }
}

/// Where a new passkey goes: a new login for the relying party, or one of its
/// existing on-site logins.
private struct PasskeyCreateChoices: View {
    @ObservedObject var model: FillModel
    @State private var targetLoginId: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if let error = model.passkeyError {
                Explanation(title: L("Passkey request refused"), detail: error)
            } else if let creation = model.passkeyCreation {
                VStack(alignment: .leading, spacing: 4) {
                    Text(creation.rpId)
                        .font(.headline)
                        .accessibilityIdentifier("passkey-site")
                    let account = [creation.userName, creation.userDisplayName]
                        .filter { !$0.isEmpty }
                        .reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
                        .joined(separator: " · ")
                    Text(account.isEmpty ? L("No account name") : account)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .accessibilityIdentifier("passkey-account")
                }
                Divider()
                FillTargetVaultPicker(model: model)
                PasskeyTargetRow(
                    title: L("A new login for %@", creation.rpId),
                    subtitle: nil,
                    selected: targetLoginId == nil,
                    identifier: "passkey-target-new"
                ) { targetLoginId = nil }
                ForEach(creation.logins, id: \.id) { login in
                    PasskeyTargetRow(
                        title: L("Add to %@", login.title),
                        subtitle: login.username.isEmpty ? nil : login.username,
                        selected: targetLoginId == login.id,
                        identifier: "passkey-target:\(login.title)"
                    ) { targetLoginId = login.id }
                }
                Button("Save passkey") { model.createPasskey(into: targetLoginId) }
                    .buttonStyle(.wide)
                    .disabled(model.busy != nil)
                    .accessibilityIdentifier("save-passkey")
            }
        }
        .onChange(of: model.targetSlotId) { _, _ in
            targetLoginId = nil
        }
    }
}

private struct PasskeyTargetRow: View {
    let title: String
    let subtitle: String?
    let selected: Bool
    let identifier: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Image(systemName: selected ? "largecircle.fill.circle" : "circle")
                    .foregroundStyle(selected ? OSM.accent : .secondary)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.body)
                    if let subtitle {
                        Text(subtitle).font(.caption).foregroundStyle(.secondary)
                    }
                }
                Spacer()
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
        .accessibilityIdentifier(identifier)
        Divider()
    }
}

/// Matching passkeys for a sign-in request, plus password logins when opened
/// from `prepareCredentialList(for:requestParameters:)`.
private struct PasskeySignInChoices: View {
    @ObservedObject var model: FillModel

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if let error = model.passkeyError {
                Explanation(title: L("Passkey request refused"), detail: error)
            } else if let signIn = model.passkeyAssertion {
                if !model.attributedPasskeys.isEmpty {
                    Text("Passkeys").font(.headline).accessibilityAddTraits(.isHeader)
                    ForEach(model.attributedPasskeys) { entry in
                        let choice = entry.choice
                        Button { model.signInWithPasskey(entry) } label: {
                            HStack(spacing: 12) {
                                Image(systemName: "person.badge.key.fill")
                                    .foregroundStyle(OSM.accent)
                                    .accessibilityHidden(true)
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(choice.title).font(.body)
                                        if model.multiVault {
                                            VaultBadge(name: entry.vaultName, colorKey: entry.badgeColor)
                                        }
                                    }
                                    let account = [choice.userName, choice.userDisplayName]
                                        .filter { !$0.isEmpty }
                                        .reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
                                        .joined(separator: " · ")
                                    if !account.isEmpty {
                                        Text(account).font(.caption).foregroundStyle(.secondary)
                                    }
                                }
                                Spacer()
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .disabled(model.busy != nil)
                        .accessibilityIdentifier("passkey:\(choice.title)")
                        Divider()
                    }
                    LockedVaultHint(lockedCount: model.lockedVaultCount)
                } else if model.passkeyOnly {
                    Explanation(
                        title: L("No passkey for %@", signIn.rpId),
                        detail: L("Your vault has no passkey matching this site's request.")
                    )
                    .accessibilityIdentifier("no-passkeys")
                    LockedVaultHint(lockedCount: model.lockedVaultCount)
                }
            }
            if !model.passkeyOnly {
                let hasPasskeys = !model.attributedPasskeys.isEmpty
                let showLogins: Bool = {
                    if !hasPasskeys || !model.offered.isEmpty || model.all != nil { return true }
                    if case .app = model.requester { return true }
                    return false
                }()
                if showLogins {
                    if hasPasskeys {
                        Text("Passwords").font(.headline).accessibilityAddTraits(.isHeader)
                    }
                    Logins(model: model)
                }
            }
        }
    }
}

/// Generates a strong password (or passphrase) using the owner's saved
/// generator preferences, saves it into a new login or updates an existing
/// login for this requester, and immediately fills it into the form.
private struct GenerateLoginChoices: View {
    @ObservedObject var model: FillModel
    @State private var title: String?
    @State private var username = ""
    @State private var password = Generator.generate()
    @State private var optionsOpen = false

    private var titleBinding: Binding<String> {
        Binding(get: { title ?? model.suggestedTitle }, set: { title = $0 })
    }

    private var existingUsernames: [String] {
        var seen: Set<String> = []
        return model.offered.map(\.item.username).filter { !$0.isEmpty && seen.insert($0).inserted }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 6) {
                Text("Password").font(.caption).foregroundStyle(.secondary)
                Text(password)
                    .font(.body.monospaced())
                    .textSelection(.enabled)
                    .accessibilityIdentifier("generated-password")
                HStack(spacing: 12) {
                    Button("Make another") { password = Generator.generate() }
                        .buttonStyle(.bordered)
                        .accessibilityIdentifier("regenerate")
                    Button(optionsOpen ? L("Close options") : L("Options")) { optionsOpen.toggle() }
                        .buttonStyle(.bordered)
                        .accessibilityIdentifier("generator-open")
                }
            }
            if optionsOpen {
                GeneratorOptions { password = Generator.generate() }
            }
            if !model.inserting {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Username").font(.caption).foregroundStyle(.secondary)
                    TextField("Username (optional)", text: $username)
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .accessibilityIdentifier("generate-username")
                    if !existingUsernames.isEmpty {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 8) {
                                ForEach(existingUsernames, id: \.self) { account in
                                    Button(account) { username = account }
                                        .buttonStyle(.bordered)
                                        .accessibilityIdentifier("account:\(account)")
                                }
                            }
                        }
                    }
                }
            }
            if !model.generateCandidates.isEmpty {
                Divider()
                Text("Update a login").font(.headline).accessibilityAddTraits(.isHeader)
                ForEach(model.generateCandidates) { entry in
                    let candidate = entry.candidate
                    let label = candidate.username.isEmpty
                        ? L("Update the password of %@ & fill", candidate.title)
                        : L("Update the password of %@ (%@) & fill", candidate.title, candidate.username)
                    Button { model.updateAndFill(entry, username: username, password: password) } label: {
                        HStack(spacing: 8) {
                            Text(label)
                            if model.multiVault {
                                VaultBadge(name: entry.vaultName, colorKey: entry.badgeColor)
                            }
                        }
                    }
                    .buttonStyle(.bordered)
                    .disabled(password.isEmpty || model.busy != nil)
                    .accessibilityIdentifier("generate-update:\(candidate.title)")
                }
            }
            Divider()
            Text(model.generateCandidates.isEmpty ? L("Save as a new login") : L("Or save as a new login"))
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
            FillTargetVaultPicker(model: model)
            TextField("Title", text: titleBinding)
                .textFieldStyle(.roundedBorder)
                .accessibilityIdentifier("generate-title")
            Text(whereOffered).font(.caption).foregroundStyle(.secondary)
            Button(model.inserting ? L("Save & insert") : L("Save & fill")) {
                model.saveAndFillNew(title: titleBinding.wrappedValue, username: username, password: password)
            }
            .buttonStyle(.borderedProminent)
            .disabled(titleBinding.wrappedValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || password.isEmpty || model.busy != nil)
            .accessibilityIdentifier("generate-save-fill")
            Button("Back", action: model.stopGenerating)
                .buttonStyle(.bordered)
                .disabled(model.busy != nil)
                .accessibilityIdentifier("generate-back")
        }
        .task(id: "\(username)\0\(password)") {
            await model.refreshGenerateCandidates(username: username, password: password)
        }
    }

    private var whereOffered: String {
        switch model.requester {
        case let .origins(origins):
            L("Saved before filling so it is never lost. Offered on %@ only.", origins.first.map { $0.replacingOccurrences(of: "https://", with: "") } ?? L("this site"))
        case let .app(_, name):
            L("Saved before filling so it is never lost. Offered to %@ again, and to no other app.", name)
        case .refused, .unnamed:
            L("Saved before filling so it is never lost. This app does not say which site it belongs to: to fill it later, you choose it, warned.")
        }
    }
}

/// Vault slot switcher inside the iOS AutoFill extension so the owner can unlock
/// one or multiple vaults on demand without leaving the sheet.
private struct FillSlotStrip: View {
    @ObservedObject var model: FillModel

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(model.slots) { slot in
                    let isSelected = slot.slotId == model.activeSlotId
                    Button {
                        model.selectSlot(slot.slotId)
                    } label: {
                        HStack(spacing: 6) {
                            VaultDot(colorKey: slot.badgeColor, size: 8)
                            Text(slot.locked ? "\(slot.name) · \(L("Locked"))" : slot.name)
                                .font(.caption.weight(isSelected ? .semibold : .regular))
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .foregroundStyle(isSelected ? OSM.accent : .primary)
                        .background(isSelected ? OSM.accent.opacity(0.14) : OSM.card, in: Capsule())
                        .overlay(Capsule().stroke(isSelected ? OSM.accent : OSM.hairline, lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("autofill-slot:\(slot.slotId)")
                }
            }
        }
    }
}

/// Explicit destination vault selector when saving a login or passkey with 2+ unlocked vaults.
private struct FillTargetVaultPicker: View {
    @ObservedObject var model: FillModel

    var body: some View {
        if model.unlockedSlots.count > 1 {
            VStack(alignment: .leading, spacing: 6) {
                Text(L("Save to vault")).font(.caption).foregroundStyle(.secondary)
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(model.unlockedSlots) { slot in
                            let selected = model.targetSlotId == slot.slotId
                            Button {
                                model.selectTargetSlot(slot.slotId)
                            } label: {
                                HStack(spacing: 6) {
                                    VaultDot(colorKey: slot.badgeColor, size: 8)
                                    Text(slot.name).font(.caption.weight(selected ? .semibold : .regular))
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .foregroundStyle(selected ? OSM.accent : .primary)
                                .background(selected ? OSM.accent.opacity(0.14) : OSM.card, in: Capsule())
                                .overlay(Capsule().stroke(selected ? OSM.accent : OSM.hairline, lineWidth: 1))
                            }
                            .buttonStyle(.plain)
                            .accessibilityIdentifier("save-vault:\(slot.slotId)")
                        }
                    }
                }
            }
        }
    }
}
