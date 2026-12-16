// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import AuthenticationServices
import SwiftUI
import UIKit
import UniformTypeIdentifiers

struct RootView: View {
    @ObservedObject var model: VaultModel
    /// Kept here, not in the list, so that it outlasts an item or the settings being open; let go of at a lock.
    @State private var filter = ItemFilter.all
    @State private var selectedTag: String? = nil
    @State private var addVaultOpen = false
    @State private var manageSlot: VaultSlotUi? = nil

    /// Where in the unlocked app the owner is. Each is a state of the model,
    /// not a pushed screen, so that locking drops them all at once.
    private enum Route { case items, settings, generator, detail, history, deleted, password, backup, cxfImport, cxfExport, remoteBrowsers, editor }

    private var route: Route {
        if model.editor != nil { return .editor }
        if model.history != nil { return .history }
        if model.deleted != nil { return .deleted }
        if model.passwordChange { return .password }
        if model.backupScreen { return .backup }
        if model.cxfImport { return .cxfImport }
        if model.cxfExport { return .cxfExport }
        if model.remoteBrowsers { return .remoteBrowsers }
        if model.detail != nil { return .detail }
        if model.settings { return .settings }
        if model.generator { return .generator }
        return .items
    }

    private var title: String {
        guard model.screen == .unlocked else { return "" }
        switch route {
        case .settings: return L("Settings")
        case .generator: return L("Password generator")
        case .history: return L("History")
        case .deleted: return L("Recently deleted")
        case .password: return L("Change password")
        case .backup: return L("Back up & verify")
        case .cxfImport: return L("Import FIDO CXF")
        case .cxfExport: return L("Export as FIDO CXF")
        case .remoteBrowsers: return L("Remote browsers")
        default: return ""
        }
    }

    /// The way back from the open screen, and what it is called.
    private var back: (name: String, action: () -> Void)? {
        switch route {
        case .detail: (L("Items"), model.close)
        case .settings: (L("Items"), model.closeSettings)
        case .generator: (L("Items"), model.closeGenerator)
        case .history: (model.history?.detail.title ?? L("Item"), model.closeHistory)
        case .deleted: (L("Settings"), model.closeDeleted)
        case .password: (L("Settings"), model.closePasswordChange)
        case .backup: (L("Settings"), model.closeBackup)
        case .cxfImport: (L("Settings"), model.closeCxfImport)
        case .cxfExport: (L("Settings"), model.closeCxfExport)
        case .remoteBrowsers: (L("Settings"), model.closeRemoteBrowsers)
        case .items, .editor: nil
        }
    }

    private var showVaultSwitcher: Bool {
        model.slots.count > 1 && (model.screen != .unlocked || route == .items)
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if showVaultSwitcher {
                    VaultSwitcherStrip(
                        slots: model.slots,
                        onSelect: { model.selectSlot($0.slotId) },
                        onManage: { manageSlot = $0 },
                        onAdd: { addVaultOpen = true }
                    )
                    Divider()
                }
                content
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if model.screen == .unlocked && route == .items {
                    ToolbarItem(placement: .principal) {
                        HStack(spacing: 6) {
                            BrandMark(size: 20)
                            Text("Open Secret Manager").font(.headline)
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
                if model.screen == .unlocked, let back {
                    ToolbarItem(placement: .topBarLeading) {
                        Button(action: back.action) {
                            Label(back.name, systemImage: "chevron.backward").labelStyle(.titleAndIcon)
                        }
                        .accessibilityIdentifier("back")
                    }
                }
                if model.screen == .unlocked && route == .items {
                    ToolbarItem(placement: .topBarLeading) {
                        Button(action: model.startNew) { Label("New", systemImage: "plus") }
                            .accessibilityIdentifier("new-item")
                    }
                    ToolbarItem(placement: .topBarLeading) {
                        Button(action: model.openGenerator) { Label(L("Password generator"), systemImage: "sparkles") }
                            .accessibilityIdentifier("open-generator")
                    }
                    ToolbarItem(placement: .topBarTrailing) {
                        Button(action: model.openSettings) { Label("Settings", systemImage: "gearshape") }
                            .accessibilityIdentifier("settings")
                    }
                }
                if model.screen == .unlocked && route != .editor {
                    ToolbarItem(placement: .primaryAction) {
                        Button(action: model.lock) {
                            Label(model.unlockedSlotCount > 1 ? L("Lock all") : L("Lock"), systemImage: "lock")
                        }
                        .accessibilityIdentifier("lock")
                    }
                }
            }
        }
        .tint(OSM.accent)
        .onChange(of: model.screen) { _, screen in
            if screen != .unlocked {
                filter = .all
                selectedTag = nil
            }
        }
        .overlay { if let busy = model.busy { BusyCover(what: busy) } }
        .overlay(alignment: .bottom) { NoticeBanner(notice: $model.notice) }
        .sheet(isPresented: Binding(
            get: { model.screen == .unlocked && model.remoteRequest?.locked == false },
            set: { shown in
                if !shown, let req = model.remoteRequest {
                    model.denyRemoteBrowserRequest(requestId: req.requestId)
                }
            }
        )) {
            if let req = model.remoteRequest {
                RemoteBrowserRequestSheet(model: model, request: req)
            }
        }
        .sheet(isPresented: $addVaultOpen) {
            AddVaultSheet(existingCount: model.slots.count) { name, color in
                addVaultOpen = false
                model.createSlot(name: name, badgeColor: color)
            } onCancel: {
                addVaultOpen = false
            }
        }
        .sheet(item: $manageSlot) { target in
            let current = model.slots.first(where: { $0.slotId == target.slotId }) ?? target
            ManageVaultSheet(
                slot: current,
                canRemove: model.slots.count > 1,
                onSave: { name, color in
                    manageSlot = nil
                    model.renameSlot(current.slotId, name: name, badgeColor: color)
                },
                onLock: {
                    manageSlot = nil
                    model.lockSlot(current.slotId)
                },
                onRemove: {
                    manageSlot = nil
                    model.removeSlot(current.slotId)
                },
                onCancel: {
                    manageSlot = nil
                }
            )
        }
    }

    @ViewBuilder private var content: some View {
        switch model.screen {
        case .opening:
            Message(title: L("Opening…"))
        case .noVault:
            JoinStart(model: model)
        case .joining:
            JoinConfirm(model: model)
        case .locked:
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    if let pending = model.remoteRequest {
                        let browserName = pending.browserLabel.isEmpty ? pending.browser : pending.browserLabel
                        Text(L("Remote request from %@ for %@ · unlock to decide", browserName, pending.origin))
                            .font(.subheadline)
                            .foregroundStyle(OSM.warnForeground)
                            .padding(14)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(OSM.warnBackground, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(OSM.warnBorder, lineWidth: 1))
                            .accessibilityIdentifier("remote-request-locked")
                    }
                    UnlockFields(
                        biometric: model.biometric,
                        busy: model.busy != nil,
                        onUnlock: model.unlock,
                        onBiometrics: model.unlockWithBiometrics
                    )
                    .id(model.activeSlotId)
                    SyncLine(model: model)
                }
                .padding(24)
            }
            .osmScreen()
        case .unlocked:
            switch route {
            case .editor:
                // A new editor, as after a save that met a change made
                // elsewhere, starts from what it holds.
                if let editor = model.editor { ItemEditor(model: model, editor: editor).id(editor) }
            case .history:
                if let history = model.history { HistoryList(model: model, history: history) }
            case .deleted:
                if let deleted = model.deleted { DeletedList(model: model, deleted: deleted) }
            case .password:
                PasswordChange(model: model)
            case .backup:
                BackupScreen(model: model)
            case .cxfImport:
                CxfImportScreen(model: model)
            case .cxfExport:
                CxfExportScreen(model: model)
            case .remoteBrowsers:
                RemoteBrowsersScreen(model: model)
            case .detail:
                if let detail = model.detail { Detail(model: model, detail: detail) }
            case .settings:
                SettingsList(model: model, onAddVault: { addVaultOpen = true }, onManageVault: { manageSlot = $0 })
            case .generator:
                GeneratorScreen(model: model)
            case .items:
                Items(model: model, filter: $filter, selectedTag: $selectedTag)
            }
        case .removed:
            Message(
                title: L("This phone was removed from the vault"),
                detail: L("Your other devices moved to a new key that this phone never received. What it already held stays readable here.")
            )
        case .unreadable:
            Message(title: L("The vault on this phone cannot be opened"), detail: model.unreadable)
        }
    }
}

private struct Message: View {
    let title: String
    var detail: String?

    var body: some View {
        VStack(spacing: 12) {
            BrandMark(size: 56)
            Text(title)
                .font(.title2.bold())
                .multilineTextAlignment(.center)
                .accessibilityAddTraits(.isHeader)
                .accessibilityIdentifier("message")
            if let detail { Text(detail).foregroundStyle(.secondary).multilineTextAlignment(.center) }
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .osmScreen()
    }
}

private struct JoinStart: View {
    @ObservedObject var model: VaultModel
    @State private var invitation = ""
    @State private var scanning = false

    var body: some View {
        if scanning {
            ScanInvitation(onInvitation: { text in
                scanning = false
                model.joinStart(text)
            }, onCancel: { scanning = false })
        } else {
            asked
        }
    }

    private var asked: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                BrandMark(size: 44)
                Text("Join your vault").font(.largeTitle.bold()).accessibilityAddTraits(.isHeader)
                if InvitationScanner.available {
                    Text("On your computer, open Devices, choose Invite a device, and pick a phone. Scan the QR code it shows, or paste the invitation here.")
                        .foregroundStyle(.secondary)
                    // The camera is asked for only when the owner chooses to scan.
                    Button("Scan the QR code") {
                        Task {
                            if await InvitationScanner.mayUseCamera() {
                                scanning = true
                            } else {
                                model.notice = L("Without the camera, paste the invitation instead")
                            }
                        }
                    }
                    .buttonStyle(.wide)
                    .disabled(model.busy != nil)
                    .accessibilityIdentifier("join-scan")
                } else {
                    Text("On your computer, open Devices, choose Invite a device, and pick a phone. Paste the invitation here.")
                        .foregroundStyle(.secondary)
                }
                TextField("Invitation", text: $invitation, axis: .vertical)
                    .lineLimit(3...6)
                    .font(.system(.body, design: .monospaced))
                    .osmField()
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .accessibilityIdentifier("invitation")
                Button("Continue") { model.joinStart(invitation) }
                    .buttonStyle(.wide)
                    .disabled(invitation.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || model.busy != nil)
                    .accessibilityIdentifier("join-continue")
            }
            .padding(24)
        }
        .osmScreen()
    }
}

private struct JoinConfirm: View {
    @ObservedObject var model: VaultModel
    @State private var password = ""
    @State private var again = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("Compare the codes").font(.largeTitle.bold()).accessibilityAddTraits(.isHeader)
                Text("Your computer shows a code too. Continue only if they are identical.")
                    .foregroundStyle(.secondary)
                Text(model.joinCode ?? "")
                    .font(.system(size: 34, weight: .bold, design: .monospaced))
                    .foregroundStyle(OSM.accent)
                    .minimumScaleFactor(0.6)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 22)
                    .background(OSM.card, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                    .accessibilityIdentifier("join-code")
                Text("This phone's password: at least 12 characters. Your other devices keep their own.")
                    .foregroundStyle(.secondary)
                SecureField("New password for this phone", text: $password)
                    .osmField()
                    .accessibilityIdentifier("new-password")
                SecureField("The same again", text: $again)
                    .osmField()
                    .accessibilityIdentifier("new-password-again")
                Button("Codes match · join") { model.joinFinish(password) }
                    .buttonStyle(.wide)
                    .disabled(password.count < 12 || password != again || model.busy != nil)
                    .accessibilityIdentifier("join-finish")
                Button("They differ", action: model.cancelJoin)
                    .buttonStyle(.wideQuiet)
                    .disabled(model.busy != nil)
            }
            .padding(24)
        }
        .osmScreen()
    }
}

/// Which items the list shows.
private enum ItemFilter: CaseIterable {
    case all, favorites, logins, cards, notes, attention, identities

    var label: String {
        switch self {
        case .all: L("All")
        case .favorites: L("Favorites")
        case .logins: L("Logins")
        case .cards: L("Cards")
        case .notes: L("Notes")
        case .attention: L("Needs attention")
        case .identities: L("Identities")
        }
    }

    var identifier: String {
        switch self {
        case .all: "filter-all"
        case .favorites: "filter-favorites"
        case .logins: "filter-logins"
        case .cards: "filter-cards"
        case .notes: "filter-notes"
        case .attention: "filter-attention"
        case .identities: "filter-identities"
        }
    }

    func admits(_ item: ItemSummary, attention: [String: [String]]) -> Bool {
        switch self {
        case .all: true
        case .favorites: item.favorite
        case .logins: item.kind == .login
        case .cards: item.kind == .card
        case .notes: item.kind == .secureNote
        case .attention: attention[item.id] != nil
        case .identities: item.kind == .identity
        }
    }
}

private struct Items: View {
    @ObservedObject var model: VaultModel
    @State private var query = ""
    @Binding var filter: ItemFilter
    @Binding var selectedTag: String?

    private var allTags: [String] {
        var seen: [String: String] = [:]
        for item in model.items {
            for tag in item.tags {
                let key = tag.lowercased()
                if seen[key] == nil { seen[key] = tag }
            }
        }
        return seen.values.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }

    private var activeTag: String? {
        guard let selectedTag else { return nil }
        return allTags.first { $0.caseInsensitiveCompare(selectedTag) == .orderedSame }
    }

    private var shown: [ItemSummary] {
        model.items.filter { item in
            let matchesTag = activeTag.map { wanted in
                item.tags.contains { $0.caseInsensitiveCompare(wanted) == .orderedSame }
            } ?? true
            let matchesQuery = query.isEmpty
                || item.title.localizedCaseInsensitiveContains(query)
                || item.username.localizedCaseInsensitiveContains(query)
                || item.url.localizedCaseInsensitiveContains(query)
                || item.tags.contains { $0.localizedCaseInsensitiveContains(query) }
            return filter.admits(item, attention: model.attention) && matchesTag && matchesQuery
        }
    }

    var body: some View {
        List {
            if let update = model.periodicUpdate, update.available {
                Section {
                    HStack(spacing: 12) {
                        Text(L("Mobile %@ is available", update.latest))
                            .font(.subheadline)
                            .foregroundStyle(.primary)
                        Spacer(minLength: 0)
                        Button(L("Review"), action: model.openSettings)
                            .font(.subheadline.weight(.semibold))
                            .accessibilityIdentifier("update-available-review")
                    }
                    .accessibilityIdentifier("update-available-banner")
                }
                .listRowBackground(OSM.card)
            }
            if model.rowsChanged {
                Section {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Something in this vault's file was taken out or changed").font(.headline).foregroundStyle(.red)
                        Text("Since this phone last wrote to it, something outside the app removed or changed records in the vault's file: an item, an edit, or a device's keys. Your other devices send back what they have at the next sync.")
                            .font(.caption)
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("rows-changed")
                    Button("I understand", action: model.confirmRowsChanged).accessibilityIdentifier("rows-changed-ok")
                }
                .listRowBackground(OSM.card)
            }
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(ItemFilter.allCases, id: \.self) { option in
                        Button(option.label) { filter = option }
                            .buttonStyle(ChipStyle(selected: filter == option))
                            .accessibilityIdentifier(option.identifier)
                            .accessibilityAddTraits(filter == option ? .isSelected : [])
                    }
                }
                .padding(.horizontal, 16)
            }
            .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
            if !allTags.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(allTags, id: \.self) { tag in
                            let on = activeTag?.caseInsensitiveCompare(tag) == .orderedSame
                            Button("#\(tag)") { selectedTag = on ? nil : tag }
                                .buttonStyle(ChipStyle(selected: on))
                                .accessibilityIdentifier("tag:\(tag)")
                                .accessibilityAddTraits(on ? .isSelected : [])
                        }
                    }
                    .padding(.horizontal, 16)
                }
                .listRowInsets(EdgeInsets(top: 0, leading: 0, bottom: 4, trailing: 0))
                .listRowBackground(Color.clear)
                .listRowSeparator(.hidden)
            }
            ForEach(shown, id: \.id) { item in
                Button { model.open(item.id) } label: {
                    HStack(spacing: 12) {
                        ItemAvatar(title: item.title, kind: item.kind)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.title).font(.body.weight(.semibold))
                            let below = item.conflict ? L("Needs a decision on your computer")
                                : item.kind == .card ? cardLine(brand: item.brand, ending: item.cardEnding, attachments: item.attachments)
                                : loginLine(username: item.username, passkeys: item.passkeys, attachments: item.attachments, hasSshKey: item.hasSshKey)
                            if !below.isEmpty {
                                Text(below).font(.subheadline).foregroundStyle(item.conflict ? Color.red : Color.secondary)
                            }
                        }
                        Spacer(minLength: 0)
                        if model.attention[item.id] != nil {
                            AttentionBadge(title: item.title)
                        }
                        if item.favorite {
                            Image(systemName: "star.fill").foregroundStyle(OSM.accent).accessibilityLabel("Favorite")
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("item:\(item.title)")
                .listRowBackground(Color.clear)
                .listRowSeparatorTint(OSM.hairline)
            }
            if shown.isEmpty {
                VStack(spacing: 8) {
                    BrandMark(size: 36)
                    Text(model.items.isEmpty ? L("No items yet") : filter == .attention && query.isEmpty ? L("Nothing needs attention, by what this checks") : L("Nothing matches"))
                        .font(.headline)
                        .multilineTextAlignment(.center)
                    if !model.items.isEmpty && (filter != .attention || !query.isEmpty) {
                        Text(L("Try another word or filter."))
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 40)
                .listRowBackground(Color.clear)
                .listRowSeparator(.hidden)
            }
            SyncLine(model: model)
                .listRowBackground(Color.clear)
                .listRowSeparator(.hidden)
        }
        .listStyle(.plain)
        .scrollContentBackground(.hidden)
        .background(OSM.background)
        .searchable(text: $query)
    }
}

/// A filter's pill.
private struct ChipStyle: ButtonStyle {
    let selected: Bool

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .padding(.horizontal, 14)
            .padding(.vertical, 7)
            .foregroundStyle(selected ? Color(light: 0xFFFBF5, dark: 0x1D160E) : Color.primary)
            .background(selected ? OSM.accent : OSM.card, in: Capsule())
            .overlay(Capsule().stroke(selected ? Color.clear : OSM.hairline, lineWidth: 1))
            .opacity(configuration.isPressed ? 0.8 : 1)
    }
}

/// Standalone password & passphrase generator reusing the phone's saved generator choices.
private struct GeneratorScreen: View {
    @ObservedObject var model: VaultModel
    @State private var generated = ""

    var body: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 12) {
                    Text(L("Generated password"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(generated)
                        .font(.system(.title3, design: .monospaced).weight(.semibold))
                        .foregroundStyle(OSM.accent)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(14)
                        .background(OSM.subtle, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(OSM.hairline, lineWidth: 1))
                        .accessibilityIdentifier("standalone-generated-password")
                    HStack(spacing: 10) {
                        Button(L("Copy")) { model.copyGenerated(generated) }
                            .buttonStyle(.wide)
                            .accessibilityIdentifier("standalone-copy-password")
                        Button(L("Generate")) { generated = model.generatePassword() }
                            .buttonStyle(.wideQuiet)
                            .accessibilityIdentifier("standalone-generate")
                    }
                }
                .padding(.vertical, 4)
            }
            .listRowBackground(OSM.card)

            Section(L("Options")) {
                GeneratorOptions { generated = model.generatePassword() }
            }
            .listRowBackground(OSM.card)
        }
        .osmList()
        .onAppear {
            if generated.isEmpty { generated = model.generatePassword() }
        }
    }
}

/// What is not about one item: the lists that bring things back, this phone's
/// password, filling in other apps.
private struct SettingsList: View {
    @ObservedObject var model: VaultModel
    let onAddVault: () -> Void
    let onManageVault: (VaultSlotUi) -> Void
    @ObservedObject private var themeSettings = ThemeSettings.shared
    /// Whether this app fills logins in other apps: unknown until the system says.
    @State private var autofill: Bool?
    @State private var confirmBreachCheck = false
    @Environment(\.scenePhase) private var scenePhase

    private var currentLanguageName: String {
        let code = Bundle.main.preferredLocalizations.first ?? "en"
        return Locale.current.localizedString(forLanguageCode: code)?.localizedCapitalized ?? code
    }

    var body: some View {
        List {
            Section(L("Vault workspaces")) {
                ForEach(model.slots) { slot in
                    Button {
                        onManageVault(slot)
                    } label: {
                        HStack(spacing: 12) {
                            VaultDot(colorKey: slot.badgeColor, size: 10)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(slot.name)
                                    .foregroundStyle(.primary)
                                    .fontWeight(slot.active ? .semibold : .regular)
                                Text(slotStatusText(slot))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Image(systemName: "chevron.right").font(.caption).foregroundStyle(.tertiary)
                        }
                    }
                    .accessibilityIdentifier("vault-setting:\(slot.slotId)")
                }
                if model.slots.count < 8 {
                    row(L("Add vault"), L("Join another independent vault on this phone (up to 8)"), onAddVault)
                        .accessibilityIdentifier("settings-add-vault")
                }
            }
            .listRowBackground(OSM.card)
            Section("Vault") {
                row(L("Password generator"), L("Make a strong password or passphrase and copy it"), model.openGenerator)
                    .accessibilityIdentifier("settings-generator")
                row(L("Recently deleted"), L("Bring back what any device deleted"), model.openDeleted)
                    .accessibilityIdentifier("recently-deleted")
                row(L("Back up & verify"), L("Save an encrypted .osmbackup archive or verify an existing backup"), model.openBackup)
                    .accessibilityIdentifier("settings-backup")
                row(L("Import FIDO CXF"), L("Bring in logins, passkeys, cards, and IDs from a CXF JSON file"), model.openCxfImport)
                    .accessibilityIdentifier("import-cxf")
                row(L("Export as FIDO CXF"), L("Save an unencrypted FIDO CXF 1.0 JSON copy"), model.openCxfExport)
                    .accessibilityIdentifier("export-cxf")
                row(L("Change this phone's password"), L("Only this phone's: other devices keep their own"), model.openPasswordChange)
                    .accessibilityIdentifier("change-password")
                row(L("Breached password check"), breachSubtitle) {
                    confirmBreachCheck = true
                }
                .disabled(model.breachChecking)
                .accessibilityIdentifier("settings-breach-check")
                VStack(alignment: .leading, spacing: 6) {
                    Text(L("Encrypted attachments"))
                        .foregroundStyle(.primary)
                    if let used = model.attachmentStorageBytes {
                        Text(L("%@ of 512 MiB used · up to 10 MiB per file", formatAttachmentSize(used)))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        ProgressView(value: min(Double(used) / Double(512 * 1024 * 1024), 1.0))
                            .tint(OSM.accent)
                    } else {
                        Text(L("Up to 10 MiB per file · 512 MiB per vault"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    if model.missingAttachmentCount > 0 {
                        Text(
                            model.missingAttachmentCount == 1
                                ? L("1 attachment waiting for sync from another device")
                                : L("%u attachments waiting for sync from another device", model.missingAttachmentCount)
                        )
                        .font(.caption)
                        .foregroundStyle(OSM.warnForeground)
                    }
                }
                .padding(.vertical, 2)
                .accessibilityIdentifier("settings-attachment-storage")
            }
            .listRowBackground(OSM.card)
            Section(L("Appearance")) {
                Picker(L("Theme"), selection: $themeSettings.preference) {
                    Text(L("System")).tag(AppThemeMode.system)
                    Text(L("Light")).tag(AppThemeMode.light)
                    Text(L("Dark")).tag(AppThemeMode.dark)
                }
                .accessibilityIdentifier("app-theme")
                row(L("Language"), L("Currently %@ · change in iOS Settings", currentLanguageName)) {
                    if let url = URL(string: UIApplication.openSettingsURLString) {
                        UIApplication.shared.open(url)
                    }
                }
                .accessibilityIdentifier("app-language")
            }
            .listRowBackground(OSM.card)
            Section("Filling and syncing") {
                row(L("Remote browsers"), L("Pair a desktop browser over your relay without installing the desktop app"), model.openRemoteBrowsers)
                    .accessibilityIdentifier("remote-browsers")
                if autofill == false {
                    AutofillOffer(enabled: $autofill)
                } else if autofill == true {
                    Label("Filling logins in other apps is on", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(OSM.good)
                }
                SyncLine(model: model)
            }
            .listRowBackground(OSM.card)
            Section(L("Updates")) {
                VStack(alignment: .leading, spacing: 6) {
                    Toggle(L("Check periodically for new releases"), isOn: $model.periodicUpdateCheckEnabled)
                        .tint(OSM.accent)
                        .accessibilityIdentifier("periodic-update-check")
                    Text(L("Off by default. When turned on, checks GitHub Releases once every 24 hours and shows a quiet notice; never downloads or installs anything."))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 2)

                VStack(alignment: .leading, spacing: 8) {
                    Text(L("Updates · version %@", UpdateChecker.currentVersion))
                        .font(.subheadline.weight(.semibold))
                        .accessibilityIdentifier("updates-version")
                    Text(L("iOS builds are built from source with Xcode. Opening a verified release link takes you to the GitHub release tag in Safari to pull and rebuild; this app never downloads or installs updates."))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Button(model.checkingUpdates ? L("Checking…") : L("Check for updates")) {
                        model.checkForUpdatesNow()
                    }
                    .buttonStyle(.bordered)
                    .disabled(model.checkingUpdates)
                    .accessibilityIdentifier("check-updates")

                    if let found = model.updateResult {
                        if found.available {
                            let published = found.publishedAt.map { " (\($0))" } ?? ""
                            Text(L("Mobile %@ is available%@", found.latest, published))
                                .font(.subheadline.weight(.medium))
                                .accessibilityIdentifier("update-available")
                            if found.verified2of2,
                               let keyId = found.manifestKeyId,
                               let logIndex = found.rekorLogIndex {
                                Label(
                                    L("2-of-2 verified (key %@ · Rekor #%llu)", keyId, logIndex),
                                    systemImage: "checkmark.shield.fill"
                                )
                                .font(.caption.weight(.medium))
                                .foregroundStyle(OSM.good)
                                .accessibilityIdentifier("update-verified-2of2")
                            } else if let note = found.verificationNote {
                                Text(note)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .accessibilityIdentifier("update-verification-note")
                            }
                            if let releaseURL = UpdateChecker.validatedReleaseURL(found.releaseURL) {
                                Button(L("Open GitHub release")) {
                                    UIApplication.shared.open(releaseURL)
                                }
                                .buttonStyle(.borderedProminent)
                                .accessibilityIdentifier("open-github-release")
                            }
                        } else {
                            Text(L("Up to date (%@).", found.current))
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                                .accessibilityIdentifier("update-up-to-date")
                        }
                    }

                    if let problem = model.updateError {
                        Text(problem)
                            .font(.caption)
                            .foregroundStyle(.red)
                            .accessibilityIdentifier("update-error")
                    }
                }
                .padding(.vertical, 4)
            }
            .listRowBackground(OSM.card)
        }
        .scrollContentBackground(.hidden)
        .background(OSM.background)
        .task(id: scenePhase) {
            if scenePhase == .active { autofill = await ASCredentialIdentityStore.shared.state().isEnabled }
        }
        .alert(L("Check for breached passwords"), isPresented: $confirmBreachCheck) {
            Button(L("Check now")) { model.checkBreachedPasswords() }
                .accessibilityIdentifier("confirm-breach-check")
            Button(L("Cancel"), role: .cancel) {}
        } message: {
            Text(L("Sends only the first 5 characters of each login password's SHA-1 hash (k-Anonymity with padding) to api.pwnedpasswords.com in randomized order. Plaintext passwords, full hashes, usernames, and websites never leave this phone. Results stay in memory only until the vault locks."))
        }
    }

    private var breachSubtitle: String {
        if model.breachChecking { return L("Checking…") }
        guard let report = model.breachReport else {
            return L("Off by default · manual k-Anonymity check")
        }
        if report.checkedLogins == 0 { return L("No login passwords to check") }
        if report.breached.isEmpty { return L("No breached passwords found (%u checked)", report.checkedLogins) }
        if report.breached.count == 1 { return L("Checked %u logins · 1 breached", report.checkedLogins) }
        return L("Checked %u logins · %d breached", report.checkedLogins, report.breached.count)
    }

    private func row(_ title: String, _ help: String, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).foregroundStyle(.primary)
                    Text(help).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.tertiary)
                    .accessibilityHidden(true)
            }
            .contentShape(Rectangle())
        }
    }
}

/// Until the owner turns on filling with this app: the way to the setting.
private struct AutofillOffer: View {
    @Binding var enabled: Bool?

    var body: some View {
        Button("Fill logins in other apps…", action: turnOn).accessibilityIdentifier("turn-on-autofill")
    }

    private func turnOn() {
        if #available(iOS 18, *) {
            ASSettingsHelper.requestToTurnOnCredentialProviderExtension { on in
                Task { @MainActor in enabled = on }
            }
        } else {
            ASSettingsHelper.openCredentialProviderAppSettings { _ in }
        }
    }
}

private struct Detail: View {
    @ObservedObject var model: VaultModel
    let detail: ItemDetail
    @State private var confirmingDelete = false
    @State private var transferOpen = false
    @State private var removing: PasskeyDetail?
    @State private var pickingAttachment = false
    @State private var removingAttachment: AttachmentSummary?

    private var editable: Bool {
        !detail.conflict
    }

    var body: some View {
        List {
            Section {
                HStack(spacing: 14) {
                    ItemAvatar(title: detail.title, kind: detail.kind, size: 52)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(detail.title).font(.title2.bold()).accessibilityAddTraits(.isHeader)
                        if !detail.url.isEmpty {
                            Text(detail.url)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                }
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets(top: 8, leading: 4, bottom: 8, trailing: 4))
            }
            if detail.conflict {
                Section {
                    Label(
                        L("Two devices changed this at once. Choose which version to keep on your computer."),
                        systemImage: "exclamationmark.triangle.fill"
                    )
                    .font(.subheadline)
                    .foregroundStyle(OSM.dangerForeground)
                }
                .listRowBackground(OSM.dangerBackground)
            }
            if let told = model.attention[detail.id] {
                Section {
                    VStack(alignment: .leading, spacing: 4) {
                        Label(L("Worth changing this password"), systemImage: "exclamationmark.triangle.fill")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(OSM.warnForeground)
                        Text(told.joined(separator: " "))
                            .font(.subheadline)
                            .foregroundStyle(OSM.warnForeground)
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("attention-note")
                }
                .listRowBackground(OSM.warnBackground)
            }
            if editable {
                Section {
                    VStack(spacing: 10) {
                        HStack(spacing: 12) {
                            Button("Edit") { model.startEdit(detail) }
                                .buttonStyle(.wide)
                                .accessibilityIdentifier("edit")
                            Button("Delete…") { confirmingDelete = true }
                                .buttonStyle(.wideQuiet)
                                .accessibilityIdentifier("delete")
                        }
                        if model.slots.count > 1 {
                            Button(L("Move / Copy to another vault")) { transferOpen = true }
                                .buttonStyle(.wideQuiet)
                                .accessibilityIdentifier("transfer-item")
                        }
                    }
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets(top: 0, leading: 0, bottom: 4, trailing: 0))
                }
            }
            Section {
                // A card's own fields: its number by its last four digits
                // only, and the number and code copied rather than shown,
                // as on the computer.
                if let card = detail.card {
                    if !card.cardholder.isEmpty {
                        Field(label: L("Cardholder name"), value: card.cardholder, identifier: "card-cardholder") {
                            Button("Copy") { model.copyField(detail.id, "Cardholder name") }.accessibilityIdentifier("copy-field:Cardholder name")
                        }
                    }
                    if card.hasNumber {
                        Field(label: L("Number"), value: card.numberEnding.map { "•••• \($0)" } ?? "••••••••", identifier: "card-number") {
                            Button("Copy") { model.copyField(detail.id, "Number") }.accessibilityIdentifier("copy-field:Number")
                        }
                    }
                    if !card.expiryMonth.isEmpty || !card.expiryYear.isEmpty {
                        Field(label: L("Expires"), value: "\(card.expiryMonth.isEmpty ? "--" : card.expiryMonth) / \(card.expiryYear.isEmpty ? "----" : card.expiryYear)", identifier: "card-expiry") {}
                    }
                    if card.hasSecurityCode {
                        Field(label: L("Security code"), value: "•••", identifier: "card-code") {
                            Button("Copy") { model.copyField(detail.id, "Security code") }.accessibilityIdentifier("copy-field:Security code")
                        }
                    }
                    if !card.brand.isEmpty { Field(label: L("Brand"), value: card.brand, identifier: "card-brand") {} }
                }
                // An identity's structured fields: non-secret fields shown with copy,
                // government ID numbers masked and copied on demand.
                if let identity = detail.identity {
                    let fullName = [identity.titlePrefix, identity.firstName, identity.middleName, identity.lastName]
                        .filter { !$0.isEmpty }
                        .joined(separator: " ")
                    if !fullName.isEmpty {
                        let copyTarget = identity.firstName.isEmpty ? "Last name" : "First name"
                        Field(label: L("Name"), value: fullName, identifier: "identity-name") {
                            Button("Copy") { model.copyField(detail.id, copyTarget) }.accessibilityIdentifier("copy-field:\(copyTarget)")
                        }
                    }
                    if !identity.company.isEmpty {
                        Field(label: L("Company"), value: identity.company, identifier: "identity-company") {
                            Button("Copy") { model.copyField(detail.id, "Company") }.accessibilityIdentifier("copy-field:Company")
                        }
                    }
                    if !identity.email.isEmpty {
                        Field(label: L("Email"), value: identity.email, identifier: "identity-email") {
                            Button("Copy") { model.copyField(detail.id, "Email") }.accessibilityIdentifier("copy-field:Email")
                        }
                    }
                    if !identity.phone.isEmpty {
                        Field(label: L("Phone"), value: identity.phone, identifier: "identity-phone") {
                            Button("Copy") { model.copyField(detail.id, "Phone") }.accessibilityIdentifier("copy-field:Phone")
                        }
                    }
                    let cityLine = [identity.city, identity.state, identity.postalCode].filter { !$0.isEmpty }.joined(separator: ", ")
                    let address = [identity.address1, identity.address2, identity.address3, cityLine, identity.country]
                        .filter { !$0.isEmpty }
                        .joined(separator: " · ")
                    if !address.isEmpty {
                        let copyTarget = identity.address1.isEmpty ? "Postal code" : "Address line 1"
                        Field(label: L("Address"), value: address, identifier: "identity-address") {
                            Button("Copy") { model.copyField(detail.id, copyTarget) }.accessibilityIdentifier("copy-field:\(copyTarget)")
                        }
                    }
                    if identity.hasSsn {
                        Field(label: L("Social security number"), value: "••••••••", identifier: "identity-ssn") {
                            Button("Copy") { model.copyField(detail.id, "Social security number") }.accessibilityIdentifier("copy-field:Social security number")
                        }
                    }
                    if identity.hasPassportNumber {
                        Field(label: L("Passport number"), value: "••••••••", identifier: "identity-passport") {
                            Button("Copy") { model.copyField(detail.id, "Passport number") }.accessibilityIdentifier("copy-field:Passport number")
                        }
                    }
                    if identity.hasLicenseNumber {
                        Field(label: L("License number"), value: "••••••••", identifier: "identity-license") {
                            Button("Copy") { model.copyField(detail.id, "License number") }.accessibilityIdentifier("copy-field:License number")
                        }
                    }
                }
                if !detail.username.isEmpty {
                    Field(label: L("Username"), value: detail.username, identifier: "detail-username") {
                        Button("Copy") { model.copyUsername(detail) }
                    }
                }
                if detail.hasPassword {
                    Field(label: L("Password"), value: "••••••••••") {
                        Button("Copy") { model.copyPassword(detail.id) }.accessibilityIdentifier("copy-password")
                    }
                }
                if detail.hasOneTimeCode {
                    OneTimeCodeRow(model: model, id: detail.id, revision: detail.revision)
                }
                if !detail.url.isEmpty { Field(label: L("Website"), value: detail.url) {} }
                if !detail.tags.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(L("Tags")).font(.caption).foregroundStyle(.secondary)
                        Text(detail.tags.map { "#\($0)" }.joined(separator: ", "))
                            .font(.subheadline.monospaced())
                            .foregroundStyle(OSM.accent)
                            .accessibilityIdentifier("detail-tags")
                    }
                }
                if !detail.notes.isEmpty { Field(label: L("Notes"), value: detail.notes, identifier: "detail-notes") {} }
            }
            .listRowBackground(OSM.card)
            if !detail.passkeys.isEmpty {
                Section(L("Passkeys")) {
                    ForEach(detail.passkeys, id: \.credentialId) { passkey in
                        Field(label: L("Passkey for %@", passkey.rpId), value: passkeyAccount(passkey), identifier: "passkey:\(passkey.rpId)") {
                            if !detail.conflict {
                                Button("Remove") { removing = passkey }.accessibilityIdentifier("remove-passkey:\(passkey.rpId)")
                            }
                        }
                    }
                }
                .listRowBackground(OSM.card)
            }
            if let sshKey = detail.sshKey {
                Section(L("SSH key")) {
                    Field(label: L("SSH key"), value: sshKey.keyType, identifier: "ssh-key-type") {
                        Button(L("Copy public key")) {
                            model.copySshPublicKey(sshKey.publicKey)
                        }
                        .accessibilityIdentifier("copy-ssh-public-key")
                    }
                    Field(label: L("Fingerprint"), value: sshKey.fingerprint, identifier: "ssh-key-fingerprint") {}
                    Field(label: L("Public key"), value: sshKey.publicKey, identifier: "ssh-key-public") {}
                }
                .listRowBackground(OSM.card)
            }
            if !detail.attachments.isEmpty || editable {
                Section(L("Attachments")) {
                    ForEach(detail.attachments, id: \.id) { attachment in
                        VStack(alignment: .leading, spacing: 6) {
                            Text(attachment.filename)
                                .font(.body)
                            let statusText: String? = (!attachment.availableLocally && !attachment.pruned)
                                ? L("Not on this device yet · sync with a device that holds it")
                                : attachment.pruned ? L("Removed from older history") : nil
                            let metaParts = [
                                formatAttachmentSize(attachment.plaintextSize),
                                attachment.mimeType.flatMap { $0.isEmpty ? nil : $0 },
                                statusText,
                            ].compactMap { $0 }
                            Text(metaParts.joined(separator: " · "))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            HStack(spacing: 16) {
                                if attachment.availableLocally && attachment.copyableText {
                                    Button(L("Copy text")) {
                                        model.copyAttachmentText(detail, attachment)
                                    }
                                    .buttonStyle(.borderless)
                                    .accessibilityIdentifier("copy-attachment:\(attachment.id)")
                                }
                                if attachment.availableLocally {
                                    Button(L("Save copy")) {
                                        model.prepareAttachmentExport(detail, attachment)
                                    }
                                    .buttonStyle(.borderless)
                                    .accessibilityIdentifier("save-attachment:\(attachment.id)")
                                }
                                if editable {
                                    Button(L("Remove"), role: .destructive) {
                                        removingAttachment = attachment
                                    }
                                    .buttonStyle(.borderless)
                                    .accessibilityIdentifier("remove-attachment:\(attachment.id)")
                                }
                            }
                            .font(.subheadline)
                        }
                        .padding(.vertical, 2)
                        .accessibilityIdentifier("attachment:\(attachment.id)")
                    }
                    if editable && detail.attachments.count < 16 {
                        Button {
                            pickingAttachment = true
                        } label: {
                            Label(L("Attach file"), systemImage: "paperclip")
                        }
                        .disabled(model.busy != nil)
                        .accessibilityIdentifier("attach-file")
                    }
                }
                .listRowBackground(OSM.card)
            }
            if !detail.fields.isEmpty {
                Section(L("Custom fields")) {
                    ForEach(detail.fields, id: \.self) { name in
                        Field(label: name, value: "••••••••", identifier: "field:\(name)") {
                            Button("Copy") { model.copyField(detail.id, name) }.accessibilityIdentifier("copy-field:\(name)")
                        }
                    }
                }
                .listRowBackground(OSM.card)
            }
            Section {
                Button { model.openHistory(detail) } label: {
                    HStack(spacing: 12) {
                        Image(systemName: "clock.arrow.circlepath")
                            .foregroundStyle(OSM.accent)
                            .accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(L("History")).foregroundStyle(.primary)
                            Text(L("Every version, and which device made it"))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.footnote.weight(.semibold))
                            .foregroundStyle(.tertiary)
                            .accessibilityHidden(true)
                    }
                    .contentShape(Rectangle())
                }
                .accessibilityIdentifier("history")
            }
            .listRowBackground(OSM.card)
        }
        .scrollContentBackground(.hidden)
        .background(OSM.background)
        .alert(L("Delete %@?", detail.title), isPresented: $confirmingDelete) {
            Button("Delete", role: .destructive) { model.delete(detail) }.accessibilityIdentifier("confirm-delete")
            Button("Keep", role: .cancel) {}.accessibilityIdentifier("keep")
        } message: {
            Text("It is deleted on all your devices. Its earlier versions stay in the vault's history and in backups.")
        }
        .alert("Remove this passkey?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }), presenting: removing) { passkey in
            Button("Remove", role: .destructive) { model.removePasskey(detail, passkey) }.accessibilityIdentifier("confirm-remove-passkey")
            Button("Keep", role: .cancel) {}.accessibilityIdentifier("keep")
        } message: { passkey in
            Text(L("It is removed on all your devices, and you will no longer sign in to %@ with it. Its key stays in this item's history and in backups.", passkey.rpId))
        }
        .alert(L("Remove attachment?"), isPresented: Binding(get: { removingAttachment != nil }, set: { if !$0 { removingAttachment = nil } }), presenting: removingAttachment) { attachment in
            Button(L("Remove"), role: .destructive) { model.removeAttachment(detail, attachment) }.accessibilityIdentifier("confirm-remove-attachment")
            Button(L("Keep"), role: .cancel) {}.accessibilityIdentifier("keep")
        } message: { attachment in
            Text(L("Remove %@ on all your devices? Local storage is reclaimed after removal.", attachment.filename))
        }
        .fileImporter(isPresented: $pickingAttachment, allowedContentTypes: [.item]) { result in
            switch result {
            case let .success(url):
                model.attachFile(detail, url: url)
            case let .failure(error):
                model.notice = error.localizedDescription
            }
        }
        .sheet(
            isPresented: Binding(
                get: { model.attachmentExportURL != nil },
                set: { if !$0 { model.finishAttachmentExport(completed: false) } }
            )
        ) {
            if let url = model.attachmentExportURL {
                DocumentExportSheet(url: url) { completed in
                    model.finishAttachmentExport(completed: completed)
                }
            }
        }
        .sheet(isPresented: $transferOpen) {
            TransferItemSheet(
                detail: detail,
                sourceSlotId: model.activeSlotId,
                slots: model.slots,
                onConfirm: { destSlotId, moveItem in
                    transferOpen = false
                    model.copyOrMoveItem(detail, destSlotId: destSlotId, moveItem: moveItem)
                },
                onCancel: { transferOpen = false }
            )
        }
    }
}

/// The account a passkey is for, and when it was made, if that is known.
private func passkeyAccount(_ passkey: PasskeyDetail) -> String {
    let account = passkey.userName.isEmpty ? L("No account name")
        : !passkey.userDisplayName.isEmpty && passkey.userDisplayName != passkey.userName ? "\(passkey.userName) (\(passkey.userDisplayName))"
        : passkey.userName
    guard passkey.createdAt > 0 else { return account }
    return L("%@ · made %@", account, Date(timeIntervalSince1970: TimeInterval(passkey.createdAt)).formatted(date: .abbreviated, time: .omitted))
}

/// Whether a phone restores items of `kind`: all kinds, when not in conflict.
private func restoresHere(_ kind: ItemKind) -> Bool {
    true
}


/// A time a device recorded, in seconds since 1970, as this phone writes dates.
private func savedTime(_ seconds: UInt64) -> String {
    Date(timeIntervalSince1970: TimeInterval(seconds)).formatted(date: .abbreviated, time: .shortened)
}

private func said(_ version: HistoryEntry) -> String {
    if version.deleted { return L("Deleted the item") }
    if version.first { return L("Made the item") }
    if version.merged { return L("Settled a conflict between versions") }
    if !version.changed.isEmpty { return L("Changed %@", version.changed.map(L).joined(separator: ", ")) }
    return L("Saved without a change")
}

/// An item's versions, newest first; one that is not current can be brought back.
private struct HistoryList: View {
    @ObservedObject var model: VaultModel
    let history: History
    @State private var confirming: HistoryEntry?

    private var restorable: Bool {
        restoresHere(history.detail.kind) && history.versions.filter(\.current).count == 1
    }

    var body: some View {
        List {
          Group {
            Section {
                Text("Newest first. Restoring a version makes it the newest; the others stay. Each time is by the clock of the device that saved the version; versions saved before times were kept have none.")
                if !restorable {
                    Text("Items in conflict are restored on your computer.")
                        .accessibilityIdentifier("restore-elsewhere")
                }
            }
            ForEach(Array(history.versions.enumerated()), id: \.element.revision) { index, version in
                Section {
                  VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(version.thisDevice ? L("This phone") : L("Device %@", version.device)).font(.headline)
                        if version.current {
                            Text("CURRENT")
                                .font(.caption2.weight(.bold))
                                .padding(.horizontal, 8)
                                .padding(.vertical, 2)
                                .foregroundStyle(OSM.accent)
                                .background(OSM.accent.opacity(0.16), in: Capsule())
                        }
                    }
                    Text(version.savedAt.map(savedTime) ?? L("Time not recorded"))
                        .font(.caption)
                        .accessibilityIdentifier("time-\(index)")
                    Text(said(version)).accessibilityIdentifier("said-\(index)")
                    if !version.deleted {
                        Text([version.title, version.username, version.url].filter { !$0.isEmpty }.joined(separator: " · "))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    if restorable && !version.current && !version.deleted {
                        Button("Restore this version…") { confirming = version }
                            .buttonStyle(.borderless)
                            .padding(.top, 4)
                            .accessibilityIdentifier("restore-\(index)")
                    }
                  }
                }
            }
          }
          .listRowBackground(OSM.card)
        }
        .osmList()
        .alert("Restore this version?", isPresented: Binding(get: { confirming != nil }, set: { if !$0 { confirming = nil } })) {
            Button("Restore") { if let version = confirming { model.restore(version) } }.accessibilityIdentifier("confirm-restore")
            Button("Keep the current", role: .cancel) {}.accessibilityIdentifier("keep")
        } message: {
            Text("It becomes the newest version on all your devices. The current one stays in the history.")
        }
    }
}

/// The items deleted on any device, which can be brought back as they were.
/// This phone's password changed, given the current one.
private struct PasswordChange: View {
    @ObservedObject var model: VaultModel
    @State private var current = ""
    @State private var newPassword = ""
    @State private var again = ""

    /// In characters, as the shared code counts them.
    private var long: Bool { newPassword.unicodeScalars.count >= 12 }

    private var problem: String? {
        if !newPassword.isEmpty && !long { return L("Use at least 12 characters") }
        if !again.isEmpty && again != newPassword { return L("The two passwords differ") }
        return nil
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                SecureField("Current password", text: $current)
                    .osmField()
                    .accessibilityIdentifier("current-password")
                SecureField("New password, at least 12 characters", text: $newPassword)
                    .osmField()
                    .accessibilityIdentifier("new-password")
                SecureField("New password again", text: $again)
                    .osmField()
                    .accessibilityIdentifier("new-password-again")
                if let problem {
                    Text(problem).font(.caption).foregroundStyle(.red).accessibilityIdentifier("password-problem")
                }
                Text(L("Only this phone's password changes: your other devices keep their own, and the recovery key opens the vault as before. Unlocking with %@ is turned off, to be turned on again at the next unlock.", model.biometric.name))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Button("Change password") { model.changePassword(current: current, newPassword: newPassword) }
                    .buttonStyle(.wide)
                    .disabled(current.isEmpty || !long || again != newPassword || model.busy != nil)
                    .accessibilityIdentifier("save-password")
            }
            .padding(24)
        }
        .osmScreen()
    }
}

private struct DeletedList: View {
    @ObservedObject var model: VaultModel
    let deleted: [DeletedEntry]
    @State private var confirmingDismiss: DeletedEntry?
    @State private var confirmingEmpty = false

    var body: some View {
        List {
          Group {
            Section {
                Text(deleted.isEmpty
                    ? L("Nothing has been deleted.")
                    : L("Deleted on any of your devices, most recently first. Restoring one brings it back on all of them, as it was before it was deleted."))
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier("deleted-hint")
                if !deleted.isEmpty {
                    Button("Empty trash…", role: .destructive) { confirmingEmpty = true }
                        .accessibilityIdentifier("empty-trash")
                }
            }
            .listRowBackground(Color.clear)
            ForEach(deleted, id: \.id) { entry in
                Section {
                    HStack(alignment: .top, spacing: 12) {
                        ItemAvatar(title: entry.title, kind: entry.kind)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(entry.title).font(.headline).accessibilityIdentifier("deleted:\(entry.title)")
                            let shown = [entry.username, entry.url].filter { !$0.isEmpty }
                            if !shown.isEmpty { Text(shown.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary) }
                            let whereDeleted = entry.thisDevice ? L("Deleted on this phone") : L("Deleted on device %@", entry.device)
                            Text(whereDeleted + (entry.deletedAt.map { " · " + savedTime($0) } ?? "")).font(.caption).foregroundStyle(.secondary)
                            HStack(spacing: 12) {
                                if restoresHere(entry.kind) {
                                    Button("Restore") { model.restoreDeleted(entry) }
                                        .buttonStyle(.bordered)
                                        .accessibilityIdentifier("restore:\(entry.title)")
                                } else {
                                    Text("Identities are restored on your computer.").font(.caption)
                                }
                                Button("Remove", role: .destructive) { confirmingDismiss = entry }
                                    .buttonStyle(.borderless)
                                    .accessibilityIdentifier("dismiss-deleted:\(entry.title)")
                            }
                            .padding(.top, 4)
                        }
                    }
                }
            }
          }
          .listRowBackground(OSM.card)
        }
        .osmList()
        .alert("Remove from Recently deleted?", isPresented: Binding(get: { confirmingDismiss != nil }, set: { if !$0 { confirmingDismiss = nil } })) {
            Button("Keep", role: .cancel) { confirmingDismiss = nil }
            Button("Remove", role: .destructive) {
                if let entry = confirmingDismiss {
                    confirmingDismiss = nil
                    model.dismissDeleted(entry)
                }
            }.accessibilityIdentifier("confirm-dismiss-deleted")
        } message: {
            Text(L("Remove %@ from Recently deleted on all your devices? Signed history remains encrypted in the vault log and backups for sync integrity.", confirmingDismiss?.title ?? L("this item")))
        }
        .alert("Empty Recently deleted?", isPresented: $confirmingEmpty) {
            Button("Keep", role: .cancel) {}
            Button("Empty trash", role: .destructive) { model.emptyTrash() }
                .accessibilityIdentifier("confirm-empty-trash")
        } message: {
            Text(deleted.count == 1
                ? L("Remove all 1 item from Recently deleted on all your devices? Signed history remains encrypted in the vault log and backups for sync integrity.")
                : L("Remove all %lld items from Recently deleted on all your devices? Signed history remains encrypted in the vault log and backups for sync integrity.", Int64(deleted.count)))
        }
    }
}

private func describeCxfKinds(logins: UInt32, notes: UInt32, cards: UInt32, identities: UInt32) -> String {
    var parts: [String] = []
    if logins > 0 { parts.append(logins == 1 ? L("1 login") : L("%u logins", logins)) }
    if notes > 0 { parts.append(notes == 1 ? L("1 secure note") : L("%u secure notes", notes)) }
    if cards > 0 { parts.append(cards == 1 ? L("1 card") : L("%u cards", cards)) }
    if identities > 0 { parts.append(identities == 1 ? L("1 identity") : L("%u identities", identities)) }
    return parts.joined(separator: ", ")
}

private struct CxfImportScreen: View {
    @ObservedObject var model: VaultModel
    @State private var picking = false

    var body: some View {
        List {
            if let preview = model.importPreview {
                let kinds = describeCxfKinds(
                    logins: preview.logins,
                    notes: preview.notes,
                    cards: preview.cards,
                    identities: preview.identities
                )
                let passkeys = preview.passkeys > 0
                    ? " · " + (preview.passkeys == 1 ? L("1 passkey") : L("%u passkeys", preview.passkeys))
                    : ""
                let summaryLine = kinds.isEmpty
                    ? (preview.items == 1 ? L("1 item to add") : L("%u items to add", preview.items))
                    : (preview.items == 1 ? L("1 item to add: %@", kinds) : L("%u items to add: %@", preview.items, kinds))
                Section {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(preview.file).font(.headline)
                        Text(summaryLine + passkeys)
                            .font(.subheadline)
                        if preview.already > 0 {
                            Text(preview.already == 1
                                ? L("1 looks like an item already in your vault (same website and username). They are added all the same.")
                                : L("%u look like items already in your vault (same website and username). They are added all the same.", preview.already))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .accessibilityIdentifier("cxf-import-summary")
                }
                .listRowBackground(OSM.card)

                if !preview.warnings.isEmpty {
                    Section(preview.warnings.count == 1 ? L("1 entry was skipped") : L("%lld entries were skipped", Int64(preview.warnings.count))) {
                        ForEach(Array(preview.warnings.prefix(20).enumerated()), id: \.offset) { _, warning in
                            Text(L("Entry %lld: %@", Int64(warning.row), warning.message))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        if preview.warnings.count > 20 {
                            Text(L("and %lld more", Int64(preview.warnings.count - 20)))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .listRowBackground(OSM.card)
                }

                Section {
                    Button(preview.items == 1 ? L("Add 1 item") : L("Add %u items", preview.items)) {
                        model.confirmCxfImport()
                    }
                    .disabled(model.busy != nil)
                    .accessibilityIdentifier("confirm-cxf-import")

                    Button("Choose another file") {
                        model.cancelCxfImportPreview()
                    }
                    .disabled(model.busy != nil)
                    .accessibilityIdentifier("cancel-cxf-import")
                } footer: {
                    Text("The export holds your secrets unencrypted. After importing, delete the file and empty your phone's trash.")
                }
                .listRowBackground(OSM.card)
            } else {
                Section {
                    Button("Choose FIDO CXF file") { picking = true }
                        .disabled(model.busy != nil)
                        .accessibilityIdentifier("choose-cxf-import")
                } footer: {
                    Text("Choose a FIDO Credential Exchange (CXF 1.0) JSON file exported from another password manager. It is read on this phone and nothing is added until you confirm.")
                }
                .listRowBackground(OSM.card)
            }
        }
        .osmList()
        .fileImporter(isPresented: $picking, allowedContentTypes: [.json]) { result in
            switch result {
            case let .success(url):
                model.previewCxfImport(url: url)
            case let .failure(error):
                model.notice = error.localizedDescription
            }
        }
    }
}

private struct CxfExportScreen: View {
    @ObservedObject var model: VaultModel
    @State private var password = ""
    @State private var includePasskeys = true

    var body: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 6) {
                    Label("Unencrypted file", systemImage: "exclamationmark.triangle.fill")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.red)
                    Text("FIDO CXF JSON stores passwords, one-time codes, card numbers, government IDs, custom fields, and passkey private keys without encryption. Move it directly to the other app, then delete the file and empty the trash.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .accessibilityIdentifier("cxf-export-warning")
            } footer: {
                Text("Exports all live items (excluding Recently deleted) directly from native storage. For encrypted backups with history, use Back up on your computer.")
            }
            .listRowBackground(OSM.card)

            Section {
                Toggle("Include passkey private keys", isOn: $includePasskeys)
                    .disabled(model.busy != nil)
                    .accessibilityIdentifier("export-include-passkeys")
                SecureField("Confirm this phone's password", text: $password)
                    .textContentType(.password)
                    .disabled(model.busy != nil)
                    .accessibilityIdentifier("export-password")
            }
            .listRowBackground(OSM.card)

            if let exported = model.lastExport {
                let kinds = describeCxfKinds(
                    logins: exported.logins,
                    notes: exported.notes,
                    cards: exported.cards,
                    identities: exported.identities
                )
                let passkeyDetail = exported.passkeys > 0
                    ? " · " + (exported.passkeys == 1 ? L("1 passkey") : L("%u passkeys", exported.passkeys))
                    : exported.skippedPasskeys > 0
                        ? " · " + (exported.skippedPasskeys == 1 ? L("1 passkey omitted") : L("%u passkeys omitted", exported.skippedPasskeys))
                        : ""
                let exportedLine = kinds.isEmpty
                    ? (exported.items == 1 ? L("1 item") : L("%u items", exported.items))
                    : (exported.items == 1 ? L("1 item: %@", kinds) : L("%u items: %@", exported.items, kinds))
                Section {
                    VStack(alignment: .leading, spacing: 4) {
                        Label("Exported as FIDO CXF", systemImage: "checkmark.shield.fill")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(OSM.good)
                        Text(exportedLine + passkeyDetail)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .accessibilityIdentifier("cxf-export-summary")
                }
                .listRowBackground(OSM.card)
            }

            Section {
                Button(model.lastExport != nil ? L("Export another copy") : L("Choose where to export")) {
                    let entered = password
                    Task {
                        if await model.startCxfExport(currentPassword: entered, includePasskeys: includePasskeys) {
                            password = ""
                        }
                    }
                }
                .disabled(password.isEmpty || model.busy != nil)
                .accessibilityIdentifier("start-cxf-export")
            }
            .listRowBackground(OSM.card)
        }
        .osmList()
        .sheet(
            isPresented: Binding(
                get: { model.exportFileURL != nil },
                set: { if !$0 { model.finishCxfExport(completed: false) } }
            )
        ) {
            if let url = model.exportFileURL {
                DocumentExportSheet(url: url) { completed in
                    model.finishCxfExport(completed: completed)
                }
            }
        }
    }
}

private struct BackupScreen: View {
    @ObservedObject var model: VaultModel
    @State private var enableKey = ""
    @State private var verifyKey = ""
    @State private var pickingVerify = false

    private func itemsCountText(_ count: UInt32) -> String {
        count == 1 ? L("1 item") : L("%u items", count)
    }

    var body: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 6) {
                    Label(L("Encrypted backup (.osmbackup)"), systemImage: "lock.shield")
                        .font(.subheadline.weight(.semibold))
                    Text(L("Saves every item, full history, held changes, and encrypted file attachments sealed under your vault's recovery key. Your password alone cannot open a backup."))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 2)

                if !model.recoveryEnabled {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(L("Enable backups on this phone"))
                            .font(.subheadline.weight(.semibold))
                        Text(L("Enter your vault's printed recovery key once (OSM-RK1-…) to allow this phone to create encrypted backups."))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 2)
                    SecureField(L("Vault recovery key (OSM-RK1-…)"), text: $enableKey)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .textContentType(.oneTimeCode)
                        .disabled(model.busy != nil)
                        .accessibilityIdentifier("backup-enable-key")
                    Button(L("Enable backups")) {
                        let entered = enableKey
                        Task {
                            if await model.enableBackupRecovery(recoveryKey: entered) {
                                enableKey = ""
                            }
                        }
                    }
                    .disabled(enableKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || model.busy != nil)
                    .accessibilityIdentifier("backup-enable-button")
                } else {
                    Button(model.lastBackupExport != nil ? L("Save another backup") : L("Save encrypted backup")) {
                        model.startBackupExport()
                    }
                    .disabled(model.busy != nil)
                    .accessibilityIdentifier("backup-export-button")
                }

                if let exported = model.lastBackupExport {
                    VStack(alignment: .leading, spacing: 4) {
                        Label(L("Encrypted backup saved (v%u)", exported.formatVersion), systemImage: "checkmark.shield.fill")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(OSM.good)
                        Text(L("%@ · %u revisions · %u attachments", itemsCountText(exported.items), exported.revisions, exported.attachments))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        if exported.held > 0 {
                            Text(L("%u held changes", exported.held))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 2)
                    .accessibilityIdentifier("backup-export-summary")
                }
            }
            .listRowBackground(OSM.card)

            Section {
                VStack(alignment: .leading, spacing: 6) {
                    Text(L("Verify an existing backup"))
                        .font(.subheadline.weight(.semibold))
                    Text(L("Checks cryptographic signatures, history, and attachments read-only without changing your vault."))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 2)

                SecureField(L("Offline recovery key (optional)"), text: $verifyKey)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .textContentType(.oneTimeCode)
                    .disabled(model.busy != nil)
                    .accessibilityIdentifier("backup-verify-key")

                Button(L("Choose .osmbackup file to verify")) {
                    pickingVerify = true
                }
                .disabled(model.busy != nil)
                .accessibilityIdentifier("backup-verify-button")

                if let verified = model.lastBackupVerify {
                    VStack(alignment: .leading, spacing: 4) {
                        Label(L("Verified backup · %@ (v%u)", verified.fileName, verified.formatVersion), systemImage: "checkmark.seal.fill")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(OSM.good)
                        Text(L("%@ · %u revisions · %u attachments", itemsCountText(verified.items), verified.revisions, verified.attachments))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        if verified.held > 0 {
                            Text(L("%u held changes", verified.held))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Text(verified.matchesActiveVault ? L("Matches this active vault") : L("Valid archive for another vault"))
                            .font(.caption.weight(.medium))
                            .foregroundStyle(OSM.good)
                    }
                    .padding(.vertical, 2)
                    .accessibilityIdentifier("backup-verify-summary")
                }
            } footer: {
                Text(L("Leave blank to verify against this unlocked vault, or enter a printed recovery key (OSM-RK1-…) to test an offline key or another vault's backup."))
            }
            .listRowBackground(OSM.card)
        }
        .osmList()
        .onDisappear {
            enableKey = ""
            verifyKey = ""
        }
        .sheet(
            isPresented: Binding(
                get: { model.backupExportFileURL != nil },
                set: { if !$0 { model.finishBackupExport(completed: false) } }
            )
        ) {
            if let url = model.backupExportFileURL {
                DocumentExportSheet(url: url) { completed in
                    model.finishBackupExport(completed: completed)
                }
            }
        }
        .fileImporter(isPresented: $pickingVerify, allowedContentTypes: [.data, .item]) { result in
            let enteredKey = verifyKey
            verifyKey = ""
            switch result {
            case let .success(url):
                model.verifyBackup(url: url, recoveryKey: enteredKey)
            case let .failure(error):
                model.notice = error.localizedDescription
            }
        }
    }
}

private struct DocumentExportSheet: UIViewControllerRepresentable {
    let url: URL
    let onFinish: (Bool) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onFinish: onFinish)
    }

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let controller = UIDocumentPickerViewController(forExporting: [url], asCopy: true)
        controller.delegate = context.coordinator
        return controller
    }

    func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onFinish: (Bool) -> Void
        private var finished = false

        init(onFinish: @escaping (Bool) -> Void) {
            self.onFinish = onFinish
        }

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            guard !finished else { return }
            finished = true
            onFinish(true)
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            guard !finished else { return }
            finished = true
            onFinish(false)
        }
    }
}

private struct EditableCustomField: Identifiable {
    let id = UUID()
    var name: String
    let existing: Bool
    var value: String = ""
    var showValue: Bool = false
}

/// Writing a login or a secure note: a new one, or `detail` as it was read.
/// A blank password or one-time code secret keeps what the item has.
private struct ItemEditor: View {
    @ObservedObject var model: VaultModel
    let detail: ItemDetail?
    let changedElsewhere: [String]
    @State private var kind: ItemKind
    @State private var title: String
    @State private var username: String
    @State private var url: String
    @State private var password: String
    @State private var showPassword: Bool
    /// The password the generator made, which the field holds until the owner types over it.
    @State private var made: String?
    @State private var generatorOpen = false
    @State private var code: String
    @State private var removeCode: Bool
    @State private var scanningTotp = false
    @State private var notes: String
    @State private var tagsText: String
    @State private var favorite: Bool
    @State private var customFields: [EditableCustomField]
    @State private var cardholder: String
    @State private var number: String
    @State private var showNumber = false
    @State private var expiryMonth: String
    @State private var expiryYear: String
    @State private var securityCode: String
    @State private var removeSecurityCode: Bool
    /// The brand the owner typed; `nil` until then, for the one the number names.
    @State private var brand: String?
    @State private var idTitlePrefix: String
    @State private var idFirstName: String
    @State private var idMiddleName: String
    @State private var idLastName: String
    @State private var idCompany: String
    @State private var idEmail: String
    @State private var idPhone: String
    @State private var idAddress1: String
    @State private var idAddress2: String
    @State private var idAddress3: String
    @State private var idCity: String
    @State private var idState: String
    @State private var idPostalCode: String
    @State private var idCountry: String
    @State private var idSsn: String
    @State private var removeIdSsn: Bool
    @State private var idPassport: String
    @State private var removeIdPassport: Bool
    @State private var idLicense: String
    @State private var removeIdLicense: Bool
    @State private var removedAttachmentIds: Set<String> = []
    @State private var pickingAttachment = false

    /// Starts from the editor's draft when it has one, otherwise from the
    /// item as it was read (or empty, for a new item).
    init(model: VaultModel, editor: Editor) {
        self.model = model
        let detail = editor.detail
        self.detail = detail
        changedElsewhere = editor.changedElsewhere
        let draft = editor.draft
        _kind = State(initialValue: draft?.kind ?? detail?.kind ?? .login)
        _title = State(initialValue: draft?.title ?? detail?.title ?? "")
        _username = State(initialValue: draft?.username ?? detail?.username ?? "")
        _url = State(initialValue: draft?.url ?? detail?.url ?? "")
        _password = State(initialValue: draft?.password ?? editor.generated ?? "")
        let made = draft == nil ? editor.generated : nil
        _made = State(initialValue: made)
        _showPassword = State(initialValue: false)
        _code = State(initialValue: draft?.oneTimeCodeSecret ?? "")
        _removeCode = State(initialValue: draft?.oneTimeCodeSecret == "")
        _notes = State(initialValue: draft?.notes ?? detail?.notes ?? "")
        _tagsText = State(initialValue: (draft?.tags ?? detail?.tags ?? []).joined(separator: ", "))
        _favorite = State(initialValue: draft?.favorite ?? detail?.favorite ?? false)
        let existingNames = Set(detail?.fields ?? [])
        let initialCustomFields: [EditableCustomField] = if let draftFields = draft?.customFields {
            draftFields.map { field in
                EditableCustomField(
                    name: field.name,
                    existing: existingNames.contains(field.name) || field.value == nil,
                    value: field.value ?? ""
                )
            }
        } else {
            (detail?.fields ?? []).map { EditableCustomField(name: $0, existing: true) }
        }
        _customFields = State(initialValue: initialCustomFields)
        _cardholder = State(initialValue: draft?.card?.cardholder ?? detail?.card?.cardholder ?? "")
        _number = State(initialValue: draft?.card?.number ?? "")
        _expiryMonth = State(initialValue: draft?.card?.expiryMonth ?? detail?.card?.expiryMonth ?? "")
        _expiryYear = State(initialValue: draft?.card?.expiryYear ?? detail?.card?.expiryYear ?? "")
        _securityCode = State(initialValue: draft?.card?.securityCode ?? "")
        _removeSecurityCode = State(initialValue: draft?.card?.securityCode == "")
        _brand = State(initialValue: draft?.card?.brand)
        _idTitlePrefix = State(initialValue: draft?.identity?.titlePrefix ?? detail?.identity?.titlePrefix ?? "")
        _idFirstName = State(initialValue: draft?.identity?.firstName ?? detail?.identity?.firstName ?? "")
        _idMiddleName = State(initialValue: draft?.identity?.middleName ?? detail?.identity?.middleName ?? "")
        _idLastName = State(initialValue: draft?.identity?.lastName ?? detail?.identity?.lastName ?? "")
        _idCompany = State(initialValue: draft?.identity?.company ?? detail?.identity?.company ?? "")
        _idEmail = State(initialValue: draft?.identity?.email ?? detail?.identity?.email ?? "")
        _idPhone = State(initialValue: draft?.identity?.phone ?? detail?.identity?.phone ?? "")
        _idAddress1 = State(initialValue: draft?.identity?.address1 ?? detail?.identity?.address1 ?? "")
        _idAddress2 = State(initialValue: draft?.identity?.address2 ?? detail?.identity?.address2 ?? "")
        _idAddress3 = State(initialValue: draft?.identity?.address3 ?? detail?.identity?.address3 ?? "")
        _idCity = State(initialValue: draft?.identity?.city ?? detail?.identity?.city ?? "")
        _idState = State(initialValue: draft?.identity?.state ?? detail?.identity?.state ?? "")
        _idPostalCode = State(initialValue: draft?.identity?.postalCode ?? detail?.identity?.postalCode ?? "")
        _idCountry = State(initialValue: draft?.identity?.country ?? detail?.identity?.country ?? "")
        _idSsn = State(initialValue: draft?.identity?.ssn ?? "")
        _removeIdSsn = State(initialValue: draft?.identity?.ssn == "")
        _idPassport = State(initialValue: draft?.identity?.passportNumber ?? "")
        _removeIdPassport = State(initialValue: draft?.identity?.passportNumber == "")
        _idLicense = State(initialValue: draft?.identity?.licenseNumber ?? "")
        _removeIdLicense = State(initialValue: draft?.identity?.licenseNumber == "")
    }

    private func generate() {
        password = model.generatePassword()
        made = password
    }

    private var draft: ItemDraft {
        let login = kind == .login
        return ItemDraft(
            title: title,
            kind: kind,
            username: login ? username : "",
            url: login ? url : "",
            notes: notes,
            favorite: favorite,
            tags: tagsText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty },
            password: login && !password.isEmpty ? password : nil,
            oneTimeCodeSecret: !login ? nil : removeCode ? "" : code.trimmingCharacters(in: .whitespaces).isEmpty ? nil : code,
            // Blank, the number and the code stay as they are.
            card: kind != .card ? nil : CardDraft(
                cardholder: cardholder,
                expiryMonth: expiryMonth,
                expiryYear: expiryYear,
                brand: brand,
                number: number.isEmpty ? nil : number,
                securityCode: removeSecurityCode ? "" : securityCode.trimmingCharacters(in: .whitespaces).isEmpty ? nil : securityCode
            ),
            identity: kind != .identity ? nil : IdentityDraft(
                titlePrefix: idTitlePrefix,
                firstName: idFirstName,
                middleName: idMiddleName,
                lastName: idLastName,
                company: idCompany,
                email: idEmail,
                phone: idPhone,
                address1: idAddress1,
                address2: idAddress2,
                address3: idAddress3,
                city: idCity,
                state: idState,
                postalCode: idPostalCode,
                country: idCountry,
                ssn: removeIdSsn ? "" : idSsn.trimmingCharacters(in: .whitespaces).isEmpty ? nil : idSsn,
                passportNumber: removeIdPassport ? "" : idPassport.trimmingCharacters(in: .whitespaces).isEmpty ? nil : idPassport,
                licenseNumber: removeIdLicense ? "" : idLicense.trimmingCharacters(in: .whitespaces).isEmpty ? nil : idLicense
            ),
            customFields: customFields
                .filter { $0.existing || !$0.name.trimmingCharacters(in: .whitespaces).isEmpty || !$0.value.isEmpty }
                .map { row in
                    CustomFieldDraft(
                        name: row.name.trimmingCharacters(in: .whitespaces),
                        value: row.value.isEmpty ? nil : row.value
                    )
                }
        )
    }

    private var numberCheck: CardNumberCheck { checkCardNumber(number: number) }

    var body: some View {
        Form {
          Group {
            if !changedElsewhere.isEmpty {
                Section {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Another device changed this item while you edited it").font(.headline)
                        Text(L("It changed its %@. What you typed is kept, on top of the item as it is now; nothing is saved until you save.", changedElsewhere.map(L).joined(separator: ", ")))
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("changed-elsewhere")
                }
            }
            Section {
                Picker("Kind", selection: $kind) {
                    Text("Login").tag(ItemKind.login)
                    Text("Secure note").tag(ItemKind.secureNote)
                    Text("Card").tag(ItemKind.card)
                    Text("Identity").tag(ItemKind.identity)
                }
                .pickerStyle(.segmented)
                .accessibilityIdentifier("edit-kind")
                LabeledContent("Title") {
                    TextField("Title", text: $title).accessibilityIdentifier("edit-title")
                }
            }
            if kind == .login {
                Section {
                    LabeledContent("Username") {
                        TextField("Username", text: $username)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .accessibilityIdentifier("edit-username")
                    }
                    LabeledContent("Website") {
                        TextField("https://", text: $url)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .accessibilityIdentifier("edit-url")
                    }
                }
                Section {
                    // Marked as codes, these fields are left alone by iOS's
                    // Automatic Strong Passwords, which otherwise takes this
                    // form for a sign-up and fills them with a password of
                    // its own.
                    Group {
                        if showPassword {
                            TextField("Password", text: $password)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        } else {
                            SecureField(detail?.hasPassword == true ? L("Unchanged") : L("Password"), text: $password)
                        }
                    }
                    .textContentType(.oneTimeCode)
                    .accessibilityIdentifier("edit-password")
                    HStack {
                        Button(showPassword ? L("Hide") : L("Show")) { showPassword.toggle() }.accessibilityIdentifier("show-password")
                        Spacer()
                        Button("Clear") { password = "" }
                            .disabled(password.isEmpty)
                            .accessibilityIdentifier("clear-password")
                        Spacer()
                        Button(generatorOpen ? L("Close options") : L("Options")) { generatorOpen.toggle() }
                            .accessibilityIdentifier("generator-open")
                        Spacer()
                        Button("Generate", action: generate).accessibilityIdentifier("generate")
                    }
                    .buttonStyle(.borderless)
                    // Each change makes the password again with it.
                    if generatorOpen {
                        GeneratorOptions { generate() }
                    }
                } footer: {
                    if made != nil && password == made {
                        Text("Made for this item with the generator's choice. Type over it, or clear it.")
                            .accessibilityIdentifier("password-made")
                    } else if detail?.hasPassword == true {
                        Text("Left blank, the password stays as it is.")
                    }
                }
                Section {
                    SecureField(detail?.hasOneTimeCode == true ? L("Unchanged") : L("Base32 secret or otpauth:// URI (optional)"), text: $code)
                        .textContentType(.oneTimeCode)
                        .disabled(removeCode)
                        .accessibilityIdentifier("edit-code")
                    if InvitationScanner.totpAvailable && !removeCode {
                        Button("Scan 2FA QR code") {
                            Task {
                                if await InvitationScanner.mayUseCamera() {
                                    scanningTotp = true
                                } else {
                                    model.notice = L("Without the camera, paste the secret or otpauth:// URI instead")
                                }
                            }
                        }
                        .accessibilityIdentifier("scan-totp-qr")
                    }
                    if detail?.hasOneTimeCode == true {
                        Toggle("Remove the one-time code", isOn: $removeCode).accessibilityIdentifier("remove-code")
                    }
                } footer: {
                    if detail?.hasOneTimeCode == true { Text("Left blank, the one-time code stays as it is.") }
                }
            }
            if kind == .card {
                Section {
                    LabeledContent("Cardholder name") {
                        TextField("Cardholder name", text: $cardholder)
                            .autocorrectionDisabled()
                            .accessibilityIdentifier("edit-cardholder")
                    }
                    // Marked as codes, as the password is, so that iOS
                    // offers nothing of its own here.
                    Group {
                        if showNumber {
                            TextField("Number", text: $number)
                        } else {
                            let numberPlaceholder = detail?.card?.hasNumber == true
                                ? (detail?.card?.numberEnding.map { L("Unchanged (•••• %@)", $0) } ?? L("Unchanged"))
                                : L("Number")
                            SecureField(numberPlaceholder, text: $number)
                        }
                    }
                    .keyboardType(.numberPad)
                    .textContentType(.oneTimeCode)
                    .accessibilityIdentifier("edit-number")
                    Button(showNumber ? L("Hide") : L("Show")) { showNumber.toggle() }
                        .buttonStyle(.borderless)
                        .accessibilityIdentifier("show-number")
                    if numberCheck.complete && !numberCheck.passes {
                        Text("This number fails a card number's check: a digit may be mistyped. It is saved as typed.")
                            .font(.caption)
                            .foregroundStyle(.red)
                            .accessibilityIdentifier("number-check")
                    }
                    HStack {
                        TextField("MM", text: $expiryMonth)
                            .keyboardType(.numberPad)
                            .accessibilityLabel(L("Expiry month"))
                            .accessibilityIdentifier("edit-expiry-month")
                        Text("/").accessibilityHidden(true)
                        TextField("YYYY", text: $expiryYear)
                            .keyboardType(.numberPad)
                            .accessibilityLabel(L("Expiry year"))
                            .accessibilityIdentifier("edit-expiry-year")
                    }
                    SecureField(detail?.card?.hasSecurityCode == true ? L("Unchanged") : L("Security code"), text: $securityCode)
                        .keyboardType(.numberPad)
                        .textContentType(.oneTimeCode)
                        .disabled(removeSecurityCode)
                        .accessibilityIdentifier("edit-security-code")
                    if detail?.card?.hasSecurityCode == true {
                        Toggle("Remove the security code", isOn: $removeSecurityCode).accessibilityIdentifier("remove-security-code")
                    }
                    // Untouched, the brand is the one a new number names, or else the stored one.
                    LabeledContent("Brand") {
                        TextField("From the number", text: Binding(
                            get: { brand ?? (number.isEmpty ? detail?.card?.brand ?? "" : numberCheck.brand ?? "") },
                            set: { brand = $0 }
                        ))
                        .autocorrectionDisabled()
                        .accessibilityIdentifier("edit-brand")
                    }
                } footer: {
                    if detail?.card?.hasNumber == true { Text("Left blank, the number and the security code stay as they are.") }
                }
            }
            if kind == .identity {
                Section("Name & contact") {
                    LabeledContent("Prefix") {
                        TextField("Mr / Ms / Dr", text: $idTitlePrefix)
                            .autocorrectionDisabled()
                            .accessibilityIdentifier("edit-id-prefix")
                    }
                    LabeledContent("First name") {
                        TextField("First name", text: $idFirstName)
                            .autocorrectionDisabled()
                            .accessibilityIdentifier("edit-id-first-name")
                    }
                    LabeledContent("Middle name") {
                        TextField("Middle name", text: $idMiddleName)
                            .autocorrectionDisabled()
                            .accessibilityIdentifier("edit-id-middle-name")
                    }
                    LabeledContent("Last name") {
                        TextField("Last name", text: $idLastName)
                            .autocorrectionDisabled()
                            .accessibilityIdentifier("edit-id-last-name")
                    }
                    LabeledContent("Company") {
                        TextField("Company", text: $idCompany)
                            .autocorrectionDisabled()
                            .accessibilityIdentifier("edit-id-company")
                    }
                    LabeledContent("Email") {
                        TextField("Email", text: $idEmail)
                            .keyboardType(.emailAddress)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .accessibilityIdentifier("edit-id-email")
                    }
                    LabeledContent("Phone") {
                        TextField("Phone", text: $idPhone)
                            .keyboardType(.phonePad)
                            .accessibilityIdentifier("edit-id-phone")
                    }
                }
                Section("Address") {
                    LabeledContent("Address 1") {
                        TextField("Address line 1", text: $idAddress1)
                            .accessibilityIdentifier("edit-id-address1")
                    }
                    LabeledContent("Address 2") {
                        TextField("Address line 2", text: $idAddress2)
                            .accessibilityIdentifier("edit-id-address2")
                    }
                    LabeledContent("Address 3") {
                        TextField("Address line 3", text: $idAddress3)
                            .accessibilityIdentifier("edit-id-address3")
                    }
                    LabeledContent("City") {
                        TextField("City", text: $idCity)
                            .accessibilityIdentifier("edit-id-city")
                    }
                    LabeledContent("State") {
                        TextField("State or province", text: $idState)
                            .accessibilityIdentifier("edit-id-state")
                    }
                    LabeledContent("Postal code") {
                        TextField("Postal code", text: $idPostalCode)
                            .accessibilityIdentifier("edit-id-postal")
                    }
                    LabeledContent("Country") {
                        TextField("Country", text: $idCountry)
                            .accessibilityIdentifier("edit-id-country")
                    }
                }
                Section {
                    SecureField(detail?.identity?.hasSsn == true ? L("Unchanged") : L("Social security number"), text: $idSsn)
                        .textContentType(.oneTimeCode)
                        .disabled(removeIdSsn)
                        .accessibilityIdentifier("edit-id-ssn")
                    if detail?.identity?.hasSsn == true {
                        Toggle("Remove social security number", isOn: $removeIdSsn).accessibilityIdentifier("remove-id-ssn")
                    }
                    SecureField(detail?.identity?.hasPassportNumber == true ? L("Unchanged") : L("Passport number"), text: $idPassport)
                        .textContentType(.oneTimeCode)
                        .disabled(removeIdPassport)
                        .accessibilityIdentifier("edit-id-passport")
                    if detail?.identity?.hasPassportNumber == true {
                        Toggle("Remove passport number", isOn: $removeIdPassport).accessibilityIdentifier("remove-id-passport")
                    }
                    SecureField(detail?.identity?.hasLicenseNumber == true ? L("Unchanged") : L("License number"), text: $idLicense)
                        .textContentType(.oneTimeCode)
                        .disabled(removeIdLicense)
                        .accessibilityIdentifier("edit-id-license")
                    if detail?.identity?.hasLicenseNumber == true {
                        Toggle("Remove license number", isOn: $removeIdLicense).accessibilityIdentifier("remove-id-license")
                    }
                } header: {
                    Text("Identification numbers")
                } footer: {
                    if detail?.identity?.hasSsn == true || detail?.identity?.hasPassportNumber == true || detail?.identity?.hasLicenseNumber == true {
                        Text("Left blank, stored identification numbers stay as they are.")
                    }
                }
            }
            Section {
                ForEach($customFields) { $row in
                    VStack(alignment: .leading, spacing: 6) {
                        if row.existing {
                            Text(row.name).font(.subheadline).bold()
                        } else {
                            TextField("Field name", text: $row.name)
                                .autocorrectionDisabled()
                        }
                        Group {
                            if row.showValue {
                                TextField(row.existing ? L("Unchanged") : L("Value"), text: $row.value)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                            } else {
                                SecureField(row.existing ? L("Unchanged") : L("Value"), text: $row.value)
                            }
                        }
                        .textContentType(.oneTimeCode)
                        HStack {
                            Button(row.showValue ? L("Hide") : L("Show")) { row.showValue.toggle() }
                            Spacer()
                            Button("Remove", role: .destructive) {
                                customFields.removeAll { $0.id == row.id }
                            }
                        }
                        .buttonStyle(.borderless)
                        .font(.caption)
                    }
                    .padding(.vertical, 2)
                }
                Button("Add field") {
                    customFields.append(EditableCustomField(name: "", existing: false))
                }
                .accessibilityIdentifier("add-custom-field")
            } header: {
                Text("Custom fields")
            } footer: {
                if customFields.contains(where: { $0.existing }) {
                    Text("Left blank, stored custom field values stay as they are.")
                }
            }
            let keptExistingAttachments = (detail?.attachments ?? []).filter { !removedAttachmentIds.contains($0.id) }
            let totalEditorAttachments = keptExistingAttachments.count + model.editorPendingAttachments.count
            Section {
                ForEach(keptExistingAttachments, id: \.id) { attachment in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(attachment.filename).font(.body).lineLimit(1)
                            let statusText: String? = (!attachment.availableLocally && !attachment.pruned)
                                ? L("Not on this device yet · sync with a device that holds it")
                                : attachment.pruned ? L("Removed from older history") : nil
                            let meta = [formatAttachmentSize(attachment.plaintextSize), statusText].compactMap { $0 }
                            Text(meta.joined(separator: " · "))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(L("Remove"), role: .destructive) {
                            removedAttachmentIds.insert(attachment.id)
                        }
                        .buttonStyle(.borderless)
                        .font(.caption)
                        .accessibilityIdentifier("editor-remove-attachment:\(attachment.id)")
                    }
                    .accessibilityIdentifier("editor-attachment:\(attachment.id)")
                }
                ForEach(model.editorPendingAttachments) { attachment in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(attachment.filename).font(.body).lineLimit(1)
                            Text("\(formatAttachmentSize(attachment.size)) · \(L("Attached on save"))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(L("Remove"), role: .destructive) {
                            model.discardEditorAttachment(attachment)
                        }
                        .buttonStyle(.borderless)
                        .font(.caption)
                        .accessibilityIdentifier("editor-remove-pending:\(attachment.id)")
                    }
                    .accessibilityIdentifier("editor-pending-attachment:\(attachment.id)")
                }
                if totalEditorAttachments < 16 {
                    Button {
                        pickingAttachment = true
                    } label: {
                        Label(L("Attach file"), systemImage: "paperclip")
                    }
                    .disabled(model.busy != nil)
                    .accessibilityIdentifier("editor-attach-file")
                }
            } header: {
                Text("Attachments")
            } footer: {
                if totalEditorAttachments == 0 {
                    Text("Up to 10 MiB per file · 16 per item")
                }
            }
            Section {
                LabeledContent("Tags") {
                    TextField("work, finance", text: $tagsText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .accessibilityIdentifier("edit-tags")
                }
                TextField("Notes", text: $notes, axis: .vertical)
                    .lineLimit(kind == .secureNote ? 6...12 : 3...8)
                    .accessibilityIdentifier("edit-notes")
                Toggle("Favorite", isOn: $favorite).accessibilityIdentifier("edit-favorite")
            }
          }
          .listRowBackground(OSM.card)
        }
        .osmList()
        .navigationTitle(detail == nil ? L("New item") : L("Edit item"))
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel", action: model.closeEditor).accessibilityIdentifier("cancel-edit")
            }
            ToolbarItem(placement: .confirmationAction) {
                Button("Save") { model.save(draft, removeAttachmentIds: Array(removedAttachmentIds)) }
                    .disabled(title.trimmingCharacters(in: .whitespaces).isEmpty || model.busy != nil)
                    .accessibilityIdentifier("save")
            }
        }
        .fileImporter(isPresented: $pickingAttachment, allowedContentTypes: [.item]) { result in
            switch result {
            case let .success(url):
                model.stageEditorAttachment(url: url)
            case let .failure(error):
                model.notice = error.localizedDescription
            }
        }
        .sheet(isPresented: $scanningTotp) {
            ScanTotpQr(
                onTotpUri: { uri in
                    code = uri
                    removeCode = false
                    scanningTotp = false
                    model.notice = L("2FA QR code scanned · save to apply")
                },
                onCancel: { scanningTotp = false }
            )
        }
    }
}

private func formatTotp(_ code: String) -> String {
    let mid = code.count / 2
    guard code.count >= 6 else { return code }
    let split = code.index(code.startIndex, offsetBy: mid)
    return "\(code[..<split]) \(code[split...])"
}

/// Shows the live ephemeral TOTP code and countdown without reading the Base32 secret into UI state.
private struct OneTimeCodeRow: View {
    @ObservedObject var model: VaultModel
    let id: String
    let revision: String
    @State private var live: OneTimeCode?
    @State private var remaining = 0

    var body: some View {
        let period = Double(max(1, Int(live?.period ?? 30)))
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("One-time code").font(.caption).foregroundStyle(.secondary)
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        Text(live.map { formatTotp($0.code) } ?? "••• •••")
                            .font(.system(.title3, design: .monospaced).weight(.semibold))
                            .foregroundStyle(OSM.accent)
                            .accessibilityIdentifier("detail-totp-code")
                        if live != nil {
                            Text(L("%llds", Int64(remaining)))
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(remaining <= 5 ? Color.red : Color.secondary)
                                .accessibilityIdentifier("detail-totp-remaining")
                        }
                    }
                }
                Spacer()
                Button("Copy") { model.copyOneTimeCode(id) }
                    .buttonStyle(.borderless)
                    .accessibilityIdentifier("copy-code")
            }
            if live != nil {
                ProgressView(value: min(max(Double(remaining) / period, 0), 1))
                    .tint(remaining <= 5 ? .red : OSM.accent)
                    .accessibilityHidden(true)
            }
        }
        .task(id: "\(id):\(revision)") {
            var expiresAt = Date.distantPast
            while !Task.isCancelled {
                if Date() >= expiresAt || live == nil {
                    guard let fetched = await model.fetchOneTimeCode(id) else {
                        live = nil
                        remaining = 0
                        return
                    }
                    let seconds = max(1, Int(fetched.remainingSeconds))
                    live = fetched
                    remaining = seconds
                    expiresAt = Date().addingTimeInterval(TimeInterval(seconds))
                } else {
                    let left = Int(ceil(expiresAt.timeIntervalSinceNow))
                    if left <= 0 {
                        expiresAt = Date.distantPast
                        continue
                    }
                    remaining = left
                }
                try? await Task.sleep(for: .milliseconds(500))
            }
        }
    }
}

/// A labelled value, with an action beside it.
private struct Field<Action: View>: View {
    let label: String
    let value: String
    var identifier: String?
    @ViewBuilder let action: () -> Action

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(label).font(.caption).foregroundStyle(.secondary)
                Text(value).accessibilityIdentifier(identifier ?? "")
            }
            Spacer()
            action().buttonStyle(.borderless)
        }
    }
}

private struct SyncLine: View {
    @ObservedObject var model: VaultModel

    private var text: String {
        guard let sync = model.sync else { return L("Offline") }
        let state: String = switch sync.state {
        case .offline: L("Offline")
        case .syncing: L("Syncing…")
        case .removed: L("Removed from the vault")
        case .error: sync.message.map { L("Last sync failed · %@", $0) } ?? L("Last sync failed")
        default: sync.lastSyncedAt.map {
                L("Synced %@", RelativeDateTimeFormatter().localizedString(for: Date(timeIntervalSince1970: TimeInterval($0)), relativeTo: Date()))
            } ?? L("Not synced yet")
        }
        let members = Int(sync.members)
        if members <= 0 { return state }
        return members == 1
            ? L("%@ · 1 other device", state)
            : L("%@ · %lld other devices", state, Int64(members))
    }

    private var dotColor: Color {
        guard let sync = model.sync else { return .secondary }
        switch sync.state {
        case .offline: return .secondary
        case .syncing: return OSM.accent
        case .removed, .error: return OSM.dangerForeground
        default: return sync.lastSyncedAt != nil ? OSM.good : .secondary
        }
    }

    var body: some View {
        HStack(spacing: 8) {
            StatusDot(color: dotColor)
            Text(text)
                .font(.caption)
                .foregroundStyle(.secondary)
                .accessibilityIdentifier("sync")
            Spacer()
            Button("Sync now", action: model.syncNow).buttonStyle(.borderless)
        }
    }
}

/// Track 1 remote browser pairing (`OSM-BROWSER1-` + 6-digit SAS) and revocation screen.
private struct RemoteBrowsersScreen: View {
    @ObservedObject var model: VaultModel
    @State private var wsUrl = ""
    @State private var deviceLabel = UIDevice.current.name
    @State private var confirmingRemove: PairedBrowserInfo?

    private func formatSas(_ sas: String) -> String {
        guard sas.count == 6 else { return sas }
        let idx = sas.index(sas.startIndex, offsetBy: 3)
        return "\(sas[..<idx]) \(sas[idx...])"
    }

    var body: some View {
        List {
            Section {
                Text(L("Pair a browser extension on another computer over your relay so it can ask this phone to fill logins, cards, identities, or passkeys. The browser never receives your vault or item list."))
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            .listRowBackground(Color.clear)

            if let prompt = model.browserPairPrompt {
                Section {
                    VStack(alignment: .leading, spacing: 10) {
                        Text(L("Compare this code in your browser"))
                            .font(.headline)
                        Text(formatSas(prompt.sas))
                            .font(.system(.largeTitle, design: .monospaced).bold())
                            .accessibilityIdentifier("browser-pair-sas")
                        Text(L("%@ (%@) wants to pair with this phone.", prompt.label, prompt.browserKind))
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        HStack(spacing: 12) {
                            Button(L("Approve")) { model.confirmBrowserPairing(true) }
                                .buttonStyle(.borderedProminent)
                                .disabled(model.busy != nil)
                                .accessibilityIdentifier("browser-pair-approve")
                            Button(L("Decline"), role: .destructive) { model.confirmBrowserPairing(false) }
                                .buttonStyle(.bordered)
                                .disabled(model.busy != nil)
                                .accessibilityIdentifier("browser-pair-decline")
                        }
                    }
                    .padding(.vertical, 6)
                }
                .listRowBackground(OSM.card)
            } else if let start = model.browserPairStart {
                Section {
                    VStack(alignment: .leading, spacing: 10) {
                        Text(L("Paste this code in your browser extension's Options"))
                            .font(.headline)
                        Text(start.linkCode)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .accessibilityIdentifier("browser-pair-code")
                        Text(L("Waiting for your browser to connect…"))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        HStack(spacing: 12) {
                            Button(L("Copy code")) { model.copyBrowserPairCode(start.linkCode) }
                                .buttonStyle(.borderedProminent)
                                .accessibilityIdentifier("browser-pair-copy")
                            Button(L("Cancel"), role: .cancel) { model.cancelBrowserPairing() }
                                .buttonStyle(.bordered)
                                .accessibilityIdentifier("browser-pair-cancel")
                        }
                    }
                    .padding(.vertical, 6)
                }
                .listRowBackground(OSM.card)
            } else {
                Section {
                    TextField(L("Relay WebSocket URL"), text: $wsUrl)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .accessibilityIdentifier("remote-relay-ws-url")
                    TextField(L("Name for this phone"), text: $deviceLabel)
                        .accessibilityIdentifier("remote-device-label")
                    Button(L("Pair a browser")) {
                        model.startBrowserPairing(relayWsUrl: wsUrl, deviceLabel: deviceLabel)
                    }
                    .disabled(wsUrl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || model.busy != nil)
                    .accessibilityIdentifier("browser-pair-start")
                }
                .listRowBackground(OSM.card)
            }

            Section(L("Paired browsers")) {
                if model.pairedBrowsers.isEmpty {
                    Text(L("No remote browsers paired yet."))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(model.pairedBrowsers, id: \.pinHex) { browser in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(browser.label).font(.headline)
                                Text("\(browser.browserKind) · \(String(browser.pinHex.prefix(12)))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button(L("Remove"), role: .destructive) {
                                confirmingRemove = browser
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                }
            }
            .listRowBackground(OSM.card)
        }
        .osmList()
        .onAppear {
            if wsUrl.isEmpty { wsUrl = model.relayWsUrl }
        }
        .onChange(of: model.relayWsUrl) { _, next in
            if wsUrl.isEmpty && !next.isEmpty { wsUrl = next }
        }
        .alert(L("Remove remote browser?"), isPresented: Binding(
            get: { confirmingRemove != nil },
            set: { if !$0 { confirmingRemove = nil } }
        )) {
            Button(L("Cancel"), role: .cancel) { confirmingRemove = nil }
            Button(L("Remove"), role: .destructive) {
                if let target = confirmingRemove {
                    confirmingRemove = nil
                    model.removePairedBrowser(target.pinHex)
                }
            }
        } message: {
            Text(L("Remove %@? It will no longer be able to request fills from this phone.", confirmingRemove?.label ?? ""))
        }
    }
}

/// Approval sheet shown when a paired Track 1 remote browser asks to fill a page.
private struct RemoteBrowserRequestSheet: View {
    @ObservedObject var model: VaultModel
    let request: RemoteBrowserRequest
    @State private var signupTitle = ""
    @State private var signupUsername = ""
    @State private var generatedPassword = ""
    @State private var verifyPassword = ""
    @State private var userVerified = false

    private var heading: String {
        switch request.kind {
        case .login: L("Remote login request")
        case .signup: L("Remote password request")
        case .card: L("Remote card request")
        case .identity: L("Remote identity request")
        case .passkeyCreate: L("Remote passkey creation")
        case .passkeyGet: L("Remote passkey sign-in")
        }
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    let browserName = request.browserLabel.isEmpty ? request.browser : request.browserLabel
                    if model.slots.count > 1, let vName = model.remoteRequestVaultName {
                        VaultBadge(name: vName, colorKey: model.remoteRequestBadgeColor ?? "cobalt")
                    }
                    Text(L("From %@ (%@)", browserName, request.browser))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(request.origin)
                        .font(.system(.body, design: .monospaced).weight(.semibold))
                        .accessibilityIdentifier("remote-request-origin")
                }
                .listRowBackground(OSM.card)

                switch request.kind {
                case .login:
                    Section {
                        if request.logins.isEmpty {
                            Text(L("No matching login saved for this exact site."))
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(request.logins, id: \.id) { item in
                                Button {
                                    model.approveRemoteLogin(requestId: request.requestId, itemId: item.id)
                                } label: {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(item.title).foregroundStyle(.primary).font(.headline)
                                        if !item.username.isEmpty {
                                            Text(item.username).font(.caption).foregroundStyle(.secondary)
                                        }
                                    }
                                }
                            }
                        }
                    }
                    .listRowBackground(OSM.card)

                case .signup:
                    if request.hasCurrentPassword && !request.logins.isEmpty {
                        Section(L("Fill existing login or update its password:")) {
                            ForEach(request.logins, id: \.id) { item in
                                HStack {
                                    Button(item.title) {
                                        model.approveRemoteLogin(requestId: request.requestId, itemId: item.id)
                                    }
                                    Spacer()
                                    Button(L("Update password")) {
                                        let pw = generatedPassword.isEmpty ? model.generatePassword() : generatedPassword
                                        model.approveRemoteUpdatePassword(requestId: request.requestId, itemId: item.id, password: pw)
                                    }
                                    .buttonStyle(.borderedProminent)
                                }
                            }
                        }
                        .listRowBackground(OSM.card)
                    }
                    Section {
                        TextField(L("Title"), text: $signupTitle)
                        TextField(L("Username"), text: $signupUsername)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        Button(L("Save & fill strong password")) {
                            let pw = generatedPassword.isEmpty ? model.generatePassword() : generatedPassword
                            let title = signupTitle.trimmingCharacters(in: .whitespacesAndNewlines)
                            model.approveRemoteNewLogin(
                                requestId: request.requestId,
                                title: title.isEmpty ? request.origin : title,
                                username: signupUsername.trimmingCharacters(in: .whitespacesAndNewlines),
                                password: pw
                            )
                        }
                    }
                    .listRowBackground(OSM.card)

                case .card:
                    Section {
                        if request.cards.isEmpty {
                            Text(L("No cards saved in your vault.")).foregroundStyle(.secondary)
                        } else {
                            ForEach(request.cards, id: \.id) { card in
                                Button {
                                    model.approveRemoteCard(requestId: request.requestId, itemId: card.id)
                                } label: {
                                    Text(card.title).foregroundStyle(.primary)
                                }
                            }
                        }
                    }
                    .listRowBackground(OSM.card)

                case .identity:
                    Section {
                        if request.identities.isEmpty {
                            Text(L("No identities saved in your vault.")).foregroundStyle(.secondary)
                        } else {
                            ForEach(request.identities, id: \.id) { identity in
                                Button {
                                    model.approveRemoteIdentity(requestId: request.requestId, itemId: identity.id)
                                } label: {
                                    Text(identity.title).foregroundStyle(.primary)
                                }
                            }
                        }
                    }
                    .listRowBackground(OSM.card)

                case .passkeyCreate, .passkeyGet:
                    Section {
                        if let rpId = request.rpId {
                            Text(L("Site: %@", rpId)).font(.caption).foregroundStyle(.secondary)
                        }
                        if !userVerified {
                            Text(L("This site requires verifying it is you. Enter this phone's vault password to verify."))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            SecureField(L("Vault password"), text: $verifyPassword)
                            Button(L("Verify")) {
                                let candidate = verifyPassword
                                verifyPassword = ""
                                Task {
                                    if await model.verifyVaultPassword(candidate) {
                                        userVerified = true
                                    }
                                }
                            }
                            .disabled(verifyPassword.isEmpty)
                        } else if request.kind == .passkeyCreate {
                            Button(L("Save new passkey")) {
                                model.approveRemotePasskeyCreate(
                                    requestId: request.requestId,
                                    intoItemId: nil,
                                    verified: request.userVerificationRequired
                                )
                            }
                            ForEach(request.logins, id: \.id) { item in
                                Button(L("Add to %@", item.title)) {
                                    model.approveRemotePasskeyCreate(
                                        requestId: request.requestId,
                                        intoItemId: item.id,
                                        verified: request.userVerificationRequired
                                    )
                                }
                            }
                        } else {
                            if request.passkeys.isEmpty {
                                Text(L("No matching passkey for this site.")).foregroundStyle(.secondary)
                            } else {
                                ForEach(request.passkeys, id: \.credentialId) { pk in
                                    Button {
                                        model.approveRemotePasskeyGet(
                                            requestId: request.requestId,
                                            itemId: pk.itemId,
                                            credentialId: pk.credentialId,
                                            verified: request.userVerificationRequired
                                        )
                                    } label: {
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(pk.title).foregroundStyle(.primary).font(.headline)
                                            if !pk.userName.isEmpty {
                                                Text(pk.userName).font(.caption).foregroundStyle(.secondary)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Button(L("Use browser's passkey")) {
                            model.useBrowserRemotePasskey(requestId: request.requestId)
                        }
                    }
                    .listRowBackground(OSM.card)
                }
            }
            .osmList()
            .navigationTitle(heading)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L("Deny")) {
                        model.denyRemoteBrowserRequest(requestId: request.requestId)
                    }
                    .accessibilityIdentifier("remote-deny")
                }
            }
        }
        .onAppear {
            signupTitle = request.origin.replacingOccurrences(of: "https://", with: "")
            generatedPassword = request.kind == .signup ? model.generatePassword() : ""
            userVerified = !request.userVerificationRequired
        }
    }
}

private func slotStatusText(_ slot: VaultSlotUi) -> String {
    switch slot.screen {
    case .unlocked:
        let c = slot.itemCount ?? 0
        return c == 1 ? L("Unlocked · %d item", c) : L("Unlocked · %d items", c)
    case .locked:
        return L("Locked")
    case .noVault, .joining:
        return L("Not joined yet")
    case .removed:
        return L("Removed")
    default:
        return L("Unavailable")
    }
}

/// Compact horizontal vault switcher strip shown when 2+ vaults are configured.
private struct VaultSwitcherStrip: View {
    let slots: [VaultSlotUi]
    let onSelect: (VaultSlotUi) -> Void
    let onManage: (VaultSlotUi) -> Void
    let onAdd: () -> Void

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(slots) { slot in
                    Button {
                        if slot.active { onManage(slot) } else { onSelect(slot) }
                    } label: {
                        HStack(spacing: 6) {
                            VaultDot(colorKey: slot.badgeColor, size: 8)
                            Text(chipLabel(slot))
                                .font(.subheadline.weight(slot.active ? .semibold : .regular))
                                .lineLimit(1)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .foregroundStyle(slot.active ? OSM.accent : .primary)
                        .background(slot.active ? OSM.accent.opacity(0.14) : OSM.card, in: Capsule())
                        .overlay(Capsule().stroke(slot.active ? OSM.accent : OSM.hairline, lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("vault-chip:\(slot.slotId)")
                }
                if slots.count < 8 {
                    Button(action: onAdd) {
                        Label(L("Add vault"), systemImage: "plus")
                            .font(.subheadline)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .foregroundStyle(OSM.accent)
                            .background(OSM.card, in: Capsule())
                            .overlay(Capsule().stroke(OSM.hairline, lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("add-vault-chip")
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
        }
        .background(OSM.background)
        .accessibilityIdentifier("vault-switcher")
    }

    private func chipLabel(_ slot: VaultSlotUi) -> String {
        switch slot.screen {
        case .unlocked: "\(slot.name) (\(slot.itemCount ?? 0))"
        case .locked: "\(slot.name) · \(L("Locked"))"
        case .noVault, .joining: "\(slot.name) · \(L("Setup"))"
        default: slot.name
        }
    }
}

private struct VaultColorPickerRow: View {
    @Binding var selected: String

    var body: some View {
        HStack(spacing: 10) {
            ForEach(OSM.vaultBadgeColorKeys, id: \.self) { key in
                let dot = OSM.vaultDotColor(key)
                let isSelected = selected == key
                Button {
                    selected = key
                } label: {
                    ZStack {
                        Circle()
                            .fill(isSelected ? dot.opacity(0.24) : Color.clear)
                            .frame(width: 28, height: 28)
                        Circle()
                            .fill(dot)
                            .frame(width: isSelected ? 18 : 14, height: isSelected ? 18 : 14)
                    }
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("vault-color:\(key)")
            }
        }
    }
}

private struct AddVaultSheet: View {
    let existingCount: Int
    let onCreate: (String, String) -> Void
    let onCancel: () -> Void
    @State private var name = ""
    @State private var color = "cobalt"

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text(L("Each vault has its own encrypted file, password, and synced devices. After creating a slot, scan or paste an invitation from your computer to join it."))
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    TextField(L("Vault name"), text: $name)
                        .accessibilityIdentifier("vault-name-input")
                }
                .listRowBackground(OSM.card)
                Section(L("Badge color")) {
                    VaultColorPickerRow(selected: $color)
                }
                .listRowBackground(OSM.card)
            }
            .osmList()
            .navigationTitle(L("Add vault"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L("Cancel"), action: onCancel)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(L("Create slot")) {
                        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
                        if !trimmed.isEmpty { onCreate(trimmed, color) }
                    }
                    .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    .accessibilityIdentifier("confirm-add-vault")
                }
            }
        }
        .onAppear {
            color = OSM.vaultBadgeColorKeys[existingCount % OSM.vaultBadgeColorKeys.count]
        }
    }
}

private struct ManageVaultSheet: View {
    let slot: VaultSlotUi
    let canRemove: Bool
    let onSave: (String, String) -> Void
    let onLock: () -> Void
    let onRemove: () -> Void
    let onCancel: () -> Void
    @State private var name: String
    @State private var color: String
    @State private var confirmingRemove = false

    init(
        slot: VaultSlotUi,
        canRemove: Bool,
        onSave: @escaping (String, String) -> Void,
        onLock: @escaping () -> Void,
        onRemove: @escaping () -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.slot = slot
        self.canRemove = canRemove
        self.onSave = onSave
        self.onLock = onLock
        self.onRemove = onRemove
        self.onCancel = onCancel
        _name = State(initialValue: slot.name)
        _color = State(initialValue: slot.badgeColor)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section(L("Vault name")) {
                    TextField(L("Vault name"), text: $name)
                        .accessibilityIdentifier("manage-vault-name")
                }
                .listRowBackground(OSM.card)
                Section(L("Badge color")) {
                    VaultColorPickerRow(selected: $color)
                }
                .listRowBackground(OSM.card)
                if slot.screen == .unlocked {
                    Section {
                        Button(L("Lock this vault"), action: onLock)
                            .accessibilityIdentifier("lock-this-vault")
                    }
                    .listRowBackground(OSM.card)
                }
                Section {
                    if !canRemove {
                        Text(L("At least one vault must remain on this phone."))
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else if !confirmingRemove {
                        Button(L("Remove vault"), role: .destructive) { confirmingRemove = true }
                            .accessibilityIdentifier("remove-vault")
                    } else {
                        Text(L("Remove “%@” from this phone? Your other synced devices keep their own copies.", slot.name))
                            .font(.footnote)
                            .foregroundStyle(OSM.dangerForeground)
                        Button(L("Confirm remove vault"), role: .destructive, action: onRemove)
                            .accessibilityIdentifier("confirm-remove-vault")
                        Button(L("Cancel")) { confirmingRemove = false }
                    }
                }
                .listRowBackground(OSM.card)
            }
            .osmList()
            .navigationTitle(L("Manage vault"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L("Cancel"), action: onCancel)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(L("Save")) {
                        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
                        if !trimmed.isEmpty { onSave(trimmed, color) }
                    }
                    .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    .accessibilityIdentifier("save-vault-changes")
                }
            }
        }
    }
}

private struct TransferItemSheet: View {
    let detail: ItemDetail
    let sourceSlotId: String
    let slots: [VaultSlotUi]
    let onConfirm: (String, Bool) -> Void
    let onCancel: () -> Void
    @State private var moveItem = false
    @State private var destSlotId = ""

    private var others: [VaultSlotUi] { slots.filter { $0.slotId != sourceSlotId } }
    private var unlocked: [VaultSlotUi] { others.filter { $0.screen == .unlocked } }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text(L("Secrets and encrypted attachments are re-encrypted directly inside the native vault for the destination vault."))
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Picker(L("Action"), selection: $moveItem) {
                        Text(L("Copy")).tag(false)
                        Text(L("Move")).tag(true)
                    }
                    .pickerStyle(.segmented)
                }
                .listRowBackground(OSM.card)
                Section(L("Destination vault")) {
                    if unlocked.isEmpty {
                        Text(L("Unlock another vault first to copy or move this item into it."))
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    ForEach(others) { slot in
                        let ready = slot.screen == .unlocked
                        Button {
                            if ready { destSlotId = slot.slotId }
                        } label: {
                            HStack(spacing: 10) {
                                VaultDot(colorKey: slot.badgeColor, size: 9)
                                Text(ready ? slot.name : "\(slot.name) · \(L("Locked"))")
                                    .foregroundStyle(ready ? .primary : .secondary)
                                Spacer()
                                if destSlotId == slot.slotId {
                                    Image(systemName: "checkmark").foregroundStyle(OSM.accent)
                                }
                            }
                        }
                        .disabled(!ready)
                        .accessibilityIdentifier("transfer-dest:\(slot.slotId)")
                    }
                }
                .listRowBackground(OSM.card)
            }
            .osmList()
            .navigationTitle(L("Move or copy item"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L("Cancel"), action: onCancel)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(moveItem ? L("Move item") : L("Copy item")) {
                        if !destSlotId.isEmpty { onConfirm(destSlotId, moveItem) }
                    }
                    .disabled(destSlotId.isEmpty)
                    .accessibilityIdentifier("confirm-transfer-item")
                }
            }
        }
        .onAppear {
            if destSlotId.isEmpty { destSlotId = unlocked.first?.slotId ?? "" }
        }
    }
}

/// The generator's choice, to change, kept as it changes (`Generator`): the
/// length, the kinds of characters, the last of which cannot be turned off,
/// and the look-alikes. `onChange` follows each change.

