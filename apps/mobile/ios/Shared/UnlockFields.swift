// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import SwiftUI

/// An unlock's password field and buttons, in the app and in the fill screen.
struct UnlockFields: View {
    let biometric: BiometricUnlock
    let busy: Bool
    let onUnlock: (_ password: String, _ keepForBiometrics: Bool) -> Void
    let onBiometrics: () -> Void
    @State private var password = ""
    @State private var showPassword = false
    @State private var keepForBiometrics = false

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 8) {
                BrandMark(size: 48)
                Text("Vault locked")
                    .font(.largeTitle.bold())
                    .accessibilityAddTraits(.isHeader)
                    .accessibilityIdentifier("locked")
                Text("Enter this phone's password to open your vault.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 8) {
                    Group {
                        if showPassword {
                            TextField("This phone's password", text: $password)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        } else {
                            SecureField("This phone's password", text: $password)
                        }
                    }
                    .submitLabel(.go)
                    .onSubmit(unlock)
                    .accessibilityIdentifier("password")
                    Button(showPassword ? L("Hide") : L("Show")) { showPassword.toggle() }
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(OSM.accent)
                        .buttonStyle(.borderless)
                }
                .padding(14)
                .background(OSM.subtle, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(OSM.hairline, lineWidth: 1))
                if biometric.available && !biometric.enabled {
                    Toggle(L("Unlock with %@ next time", biometric.name), isOn: $keepForBiometrics)
                        .tint(OSM.accent)
                        .accessibilityIdentifier("remember-biometric")
                }
                Button("Unlock", action: unlock)
                    .buttonStyle(.wide)
                    .disabled(password.isEmpty || busy)
                    .accessibilityIdentifier("unlock")
                if biometric.available && biometric.enabled {
                    Button(L("Use %@", biometric.name), action: onBiometrics)
                        .buttonStyle(.wideQuiet)
                        .accessibilityIdentifier("unlock-biometric")
                }
            }
            .padding(18)
            .background(OSM.card, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 16, style: .continuous).stroke(OSM.hairline, lineWidth: 1))
        }
    }

    private func unlock() {
        guard !password.isEmpty else { return }
        let typed = password
        password = ""
        onUnlock(typed, keepForBiometrics)
    }
}

/// What is under way, over the screen.
struct BusyCover: View {
    let what: String

    var body: some View {
        VStack(spacing: 12) {
            ProgressView()
            Text(what).accessibilityIdentifier("busy")
        }
        .accessibilityElement(children: .combine)
        .padding(24)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }
}

/// The outcome of the last thing the owner did, shown for a few seconds.
struct NoticeBanner: View {
    @Binding var notice: String?

    var body: some View {
        if let notice {
            Text(notice)
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).stroke(OSM.hairline, lineWidth: 1))
                .padding()
                .accessibilityIdentifier("notice")
                .task(id: notice) {
                    try? await Task.sleep(for: .seconds(4))
                    if self.notice == notice { self.notice = nil }
                }
        }
    }
}
