// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import Foundation

/// Looks up a localized string in the active bundle's `Localizable.strings`,
/// falling back to `key` when no entry exists.
func L(_ key: String) -> String {
    NSLocalizedString(key, comment: "")
}

/// Looks up a localized format string in `Localizable.strings` and formats it
/// with `args` using the active locale.
func L(_ key: String, _ args: CVarArg...) -> String {
    String(format: NSLocalizedString(key, comment: ""), locale: Locale.current, arguments: args)
}
