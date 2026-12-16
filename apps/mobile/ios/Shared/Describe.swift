// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import Foundation

/// What a failure means, as the owner reads it.
func describe(_ error: Error) -> String {
    guard let error = error as? MobileError else {
        return L("Something went wrong on this phone · %@", error.localizedDescription)
    }
    switch error {
    case .Locked: return L("The vault is locked")
    case .InvalidCredentials: return L("That password was rejected")
    case .NotFound: return L("That item is no longer in the vault")
    case .NoVault: return L("This phone has no vault yet")
    case .VaultExists: return L("This phone already has a vault")
    case .UnreadableVault: return L("The vault on this phone cannot be opened")
    case .NotJoining: return L("Start again with an invitation")
    case let .PasswordTooShort(minimum): return L("Use at least %u characters", minimum)
    case .NotConfirmed: return L("The other device did not confirm · nothing was changed")
    case .EnrollmentTimeout: return L("Your other devices did not add this phone in time · cancel on the computer and try again")
    case .Removed: return L("This phone was removed from the vault")
    case .InvalidInvitation: return L("That is not an invitation · copy it again from your computer")
    case .NoOneTimeCode: return L("This item has no one-time code")
    case .NoSuchField: return L("This item no longer has that field · open it again")
    case .InvalidOrigin: return L("Logins are filled only into https pages")
    case .NotForThisPage: return L("That login is not saved for this page")
    case .NotALogin: return L("Only a login can be filled")
    case .NotACard: return L("Only a card can be filled into a card form")
    case .NotAnIdentity: return L("Only an identity can be filled into an identity form")
    case .NotChosen: return L("That login was not chosen for this app · choose it on this screen")
    case .NotForThisForm: return L("That login is not one this form could be saved into")
    case .InvalidRequester: return L("Open Secret Manager cannot tell who asks, so it fills nothing")
    case let .PasskeyRefused(_, reason): return L("The site's request cannot be answered here · %@", reason)
    case .PasskeyExists: return L("Your vault already has a passkey for this account on this site")
    case .NotVerified: return L("The site asks to verify it is you, which did not happen")
    case let .InvalidItem(reason): return reason
    case .ChangedElsewhere: return L("This item changed since you opened it · open it again")
    case .InConflict: return L("Two devices changed this item at once · choose a version on your computer")
    case .NotEditableHere: return L("Identities are edited on your computer")
    case let .InvalidImport(reason): return reason
    case .NoImport: return L("Choose an export file first")
    case .FileExists: return L("A file of that name is already there")
    case let .Network(reason): return L("Could not reach your other devices · %@", reason)
    case let .Storage(reason): return L("Something went wrong on this phone · %@", reason)
    case .KeystoreUnavailable: return L("This phone's keychain did not answer · try again")
    case .KeystoreLost: return L("This phone no longer holds its network key · remove it on your computer and join again")
    case let .UpdateVerificationFailed(reason): return reason
    case .RecoveryNotEnabled: return L("Enable backups with your vault recovery key first")
    case let .InvalidBackup(reason): return reason
    }
}

/// A login as a list names it: its username, passkeys, SSH key, and file attachments if it has any.
func loginLine(username: String, passkeys: UInt32, attachments: UInt32 = 0, hasSshKey: Bool = false) -> String {
    let passkeysText = passkeys == 0 ? nil : passkeys == 1 ? L("passkey") : L("%u passkeys", passkeys)
    let sshText = hasSshKey ? L("SSH key") : nil
    let filesText = attachments == 0 ? nil : attachments == 1 ? L("1 file") : L("%u files", attachments)
    return [username.isEmpty ? nil : username, passkeysText, sshText, filesText].compactMap { $0 }.joined(separator: " · ")
}

/// A card as a list names it: its brand and the last four digits of its number, plus file count if any.
func cardLine(brand: String?, ending: String?, attachments: UInt32 = 0) -> String {
    let brand = (brand?.trimmingCharacters(in: .whitespaces).isEmpty ?? true) ? L("Card") : brand!
    let base = [brand, ending.map { "•••• \($0)" }].compactMap { $0 }.joined(separator: " ")
    let filesText = attachments == 0 ? nil : attachments == 1 ? L("1 file") : L("%u files", attachments)
    return [base.isEmpty ? nil : base, filesText].compactMap { $0 }.joined(separator: " · ")
}

/// Human-readable binary byte size for encrypted file attachment metadata.
func formatAttachmentSize(_ bytes: UInt64) -> String {
    if bytes < 1024 { return "\(bytes) B" }
    if bytes < 1024 * 1024 {
        return bytes < 10 * 1024
            ? String(format: "%.1f KiB", Double(bytes) / 1024.0)
            : "\(bytes / 1024) KiB"
    }
    return String(format: "%.1f MiB", Double(bytes) / (1024.0 * 1024.0))
}
