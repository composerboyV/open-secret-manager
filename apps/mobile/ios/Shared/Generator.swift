// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import Foundation

/// What the password generator makes on this phone, kept in the app group's
/// defaults beside the logins chosen for apps: the shared code's choice
/// until the owner changes it in the editor.
enum Generator {
    private static let key = "generator"
    private static let passphraseKey = "generator-passphrase"
    private static let modeKey = "generator-passphrase-mode"
    /// The lengths offered.
    static let lengths: ClosedRange<UInt32> = 8...64
    /// The word counts offered for passphrase mode.
    static let wordsRange: ClosedRange<UInt32> = 3...12
    /// Allowed separators for passphrase mode.
    static let separators: [(value: String, label: String)] = [
        ("-", "Hyphen"), (".", "Period"), ("_", "Underscore"), (" ", "Space"), ("", "None"),
    ]

    /// The owner's choice, or the shared code's if none is kept, or one kept
    /// is not one it can be.
    static var options: PasswordOptions {
        get {
            let defaults = defaultPasswordOptions()
            guard let kept = UserDefaults(suiteName: DeviceFolder.appGroup)?.dictionary(forKey: key),
                  let length = kept["length"] as? Int, length >= 0,
                  let lowercase = kept["lowercase"] as? Bool, let uppercase = kept["uppercase"] as? Bool,
                  let digits = kept["digits"] as? Bool, let symbols = kept["symbols"] as? Bool,
                  let avoidLookAlike = kept["avoidLookAlike"] as? Bool
            else { return defaults }
            let options = PasswordOptions(
                length: UInt32(clamping: length), lowercase: lowercase, uppercase: uppercase,
                digits: digits, symbols: symbols, avoidLookAlike: avoidLookAlike
            )
            return allowed(options) ? options : defaults
        }
        set {
            guard allowed(newValue) else { return }
            UserDefaults(suiteName: DeviceFolder.appGroup)?.set([
                "length": Int(newValue.length), "lowercase": newValue.lowercase, "uppercase": newValue.uppercase,
                "digits": newValue.digits, "symbols": newValue.symbols, "avoidLookAlike": newValue.avoidLookAlike,
            ], forKey: key)
        }
    }

    static var isPassphrase: Bool {
        get { UserDefaults(suiteName: DeviceFolder.appGroup)?.bool(forKey: modeKey) ?? false }
        set { UserDefaults(suiteName: DeviceFolder.appGroup)?.set(newValue, forKey: modeKey) }
    }

    static var passphraseOptions: PassphraseOptions {
        get {
            let defaults = defaultPassphraseOptions()
            guard let kept = UserDefaults(suiteName: DeviceFolder.appGroup)?.dictionary(forKey: passphraseKey),
                  let words = kept["words"] as? Int, words >= 0,
                  let separator = kept["separator"] as? String,
                  let capitalize = kept["capitalize"] as? Bool,
                  let includeNumber = kept["includeNumber"] as? Bool
            else { return defaults }
            let options = PassphraseOptions(
                words: UInt32(clamping: words), separator: separator,
                capitalize: capitalize, includeNumber: includeNumber
            )
            return allowedPassphrase(options) ? options : defaults
        }
        set {
            guard allowedPassphrase(newValue) else { return }
            UserDefaults(suiteName: DeviceFolder.appGroup)?.set([
                "words": Int(newValue.words), "separator": newValue.separator,
                "capitalize": newValue.capitalize, "includeNumber": newValue.includeNumber,
            ], forKey: passphraseKey)
        }
    }

    static func generate() -> String {
        if isPassphrase {
            return (try? generatePassphrase(options: passphraseOptions)) ?? ""
        }
        return (try? generatePassword(options: options)) ?? ""
    }

    /// Back to the shared code's choice: for tests.
    static func forget() {
        let defaults = UserDefaults(suiteName: DeviceFolder.appGroup)
        defaults?.removeObject(forKey: key)
        defaults?.removeObject(forKey: passphraseKey)
        defaults?.removeObject(forKey: modeKey)
    }

    private static func allowed(_ options: PasswordOptions) -> Bool {
        lengths.contains(options.length) && (options.lowercase || options.uppercase || options.digits || options.symbols)
    }

    private static func allowedPassphrase(_ options: PassphraseOptions) -> Bool {
        wordsRange.contains(options.words) && separators.contains { $0.value == options.separator }
    }
}
