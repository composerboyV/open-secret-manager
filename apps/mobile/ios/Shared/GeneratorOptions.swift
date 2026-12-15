// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import SwiftUI

/// Controls for the shared password/passphrase generator preferences kept in
/// the app group's defaults, shared by both the main app's editor and the
/// AutoFill extension's sign-up generator.
struct GeneratorOptions: View {
    let onChange: () -> Void
    @State private var passphraseMode = Generator.isPassphrase
    @State private var options = Generator.options
    @State private var phrase = Generator.passphraseOptions

    private struct Kind: Identifiable {
        let label: String
        let path: WritableKeyPath<PasswordOptions, Bool>
        var id: String { label }
    }

    private let kinds = [
        Kind(label: "A–Z", path: \.uppercase), Kind(label: "a–z", path: \.lowercase),
        Kind(label: "0–9", path: \.digits), Kind(label: "!@#$", path: \.symbols),
    ]

    var body: some View {
        let chosen = kinds.filter { options[keyPath: $0.path] }.count
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Button("Password") {
                    passphraseMode = false
                    Generator.isPassphrase = false
                    onChange()
                }
                .buttonStyle(.bordered)
                .tint(passphraseMode ? .secondary : .accentColor)
                .accessibilityIdentifier("generator-mode:password")
                Button("Passphrase") {
                    passphraseMode = true
                    Generator.isPassphrase = true
                    onChange()
                }
                .buttonStyle(.bordered)
                .tint(passphraseMode ? .accentColor : .secondary)
                .accessibilityIdentifier("generator-mode:passphrase")
            }
            if passphraseMode {
                Text(L("Words %u", phrase.words)).accessibilityIdentifier("generator-words-shown")
                Slider(
                    value: Binding(get: { Double(phrase.words) }, set: { value in
                        let words = UInt32(value.rounded())
                        if words != phrase.words { changePhrase { $0.words = words } }
                    }),
                    in: Double(Generator.wordsRange.lowerBound)...Double(Generator.wordsRange.upperBound),
                    step: 1
                )
                .accessibilityIdentifier("generator-words")
                Picker("Separator", selection: Binding(
                    get: { phrase.separator },
                    set: { sep in changePhrase { $0.separator = sep } }
                )) {
                    ForEach(Generator.separators, id: \.label) { item in
                        Text(L(item.label)).tag(item.value)
                    }
                }
                .accessibilityIdentifier("generator-separator")
                Toggle("Capitalize", isOn: Binding(
                    get: { phrase.capitalize },
                    set: { on in changePhrase { $0.capitalize = on } }
                ))
                .accessibilityIdentifier("generator-capitalize")
                Toggle("Include a number", isOn: Binding(
                    get: { phrase.includeNumber },
                    set: { on in changePhrase { $0.includeNumber = on } }
                ))
                .accessibilityIdentifier("generator-include-number")
            } else {
                Text(L("Length %u", options.length)).accessibilityIdentifier("generator-length-shown")
                Slider(
                    value: Binding(get: { Double(options.length) }, set: { value in
                        let length = UInt32(value.rounded())
                        if length != options.length { change { $0.length = length } }
                    }),
                    in: Double(Generator.lengths.lowerBound)...Double(Generator.lengths.upperBound),
                    step: 1
                )
                .accessibilityIdentifier("generator-length")
                ForEach(kinds) { kind in
                    Toggle(kind.label, isOn: Binding(get: { options[keyPath: kind.path] }, set: { on in change { $0[keyPath: kind.path] = on } }))
                        .disabled(options[keyPath: kind.path] && chosen == 1)
                        .accessibilityIdentifier("generator-kind:\(kind.label)")
                }
                Toggle("Avoid look-alikes: l I 1 O 0", isOn: Binding(get: { options.avoidLookAlike }, set: { on in change { $0.avoidLookAlike = on } }))
                    .accessibilityIdentifier("generator-avoid-look-alike")
            }
        }
    }

    private func change(_ edit: (inout PasswordOptions) -> Void) {
        edit(&options)
        Generator.options = options
        onChange()
    }

    private func changePhrase(_ edit: (inout PassphraseOptions) -> Void) {
        edit(&phrase)
        Generator.passphraseOptions = phrase
        onChange()
    }
}
