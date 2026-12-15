// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
// The phone interface through its generated Swift bindings, on a copy of
// the frozen format 7 vault: the same checks as
// crates/mobile/tests/frozen_vault.rs. Run in an iOS simulator by
// scripts/test-mobile.sh, with the folder holding the copy as its
// argument. It prints what passed and exits non-zero at the first failure.

import Foundation

var passed = 0

func check(_ condition: Bool, _ what: String, line: Int = #line) {
    if condition {
        passed += 1
    } else {
        print("FAILED at line \(line): \(what)")
        exit(1)
    }
}

func fails<T>(_ call: () throws -> T, with expected: (MobileError) -> Bool) -> Bool {
    do {
        _ = try call()
        return false
    } catch let error as MobileError {
        return expected(error)
    } catch {
        return false
    }
}

/// No keystore: this program has no entitlement to the app group's
/// Keychain items, so a network key would be kept unsealed. The app's own
/// keystore (Shared/KeychainKeystore.swift) is used through the app.
final class NoKeystore: PhoneKeystore {
    func seal(key: Data) throws -> Data { throw KeystoreFailure.Unavailable }
    func unseal(sealed: Data) throws -> Data { throw KeystoreFailure.Unavailable }
}

let folder = CommandLine.arguments[1]
let password = "fixture password, not a secret"

do {
    let device = try Device.open(folder: folder, keystore: NoKeystore())
    check(device.state() == .locked, "a vault opens locked")
    check(fails({ try device.items() }) { if case .Locked = $0 { true } else { false } }, "nothing is listed while locked")
    check(fails({ try device.unlock(password: "not the password") }) { if case .InvalidCredentials = $0 { true } else { false } }, "a wrong password is refused")
    try device.unlock(password: password)
    check(device.state() == .unlocked, "the password unlocks it")

    let items = try device.items()
    let titles = items.map { $0.title }
    check(titles.contains("Bank") && titles.contains("Mail"), "the items are listed: \(titles)")
    check(items.contains { $0.conflict }, "a conflict is shown as one")

    let bank = try device.item(id: "fixture-bank")
    check(bank.title == "Bank" && bank.kind == .login && bank.username == "account 42", "an item reads as written")
    check(bank.hasPassword && bank.hasOneTimeCode && bank.favorite, "its flags are right")
    check(bank.notes == "line one\nline two", "its notes keep their line break")
    check(bank.fields == ["Branch", "PIN"], "its other fields are named in order: \(bank.fields)")
    check(try device.field(id: "fixture-bank", name: "PIN") == "0000", "another field's value crosses intact")
    check(fails({ try device.field(id: "fixture-bank", name: "pin") }) { if case .NoSuchField = $0 { true } else { false } }, "a field the item lacks is not given")
    check(try device.password(id: "fixture-bank") == "p@ss \"quoted\" \\ and 🔑", "a password crosses intact")
    let code = try device.oneTimeCode(id: "fixture-bank")
    check(code.count == 6 && code.allSatisfy { $0.isNumber }, "a one-time code has six digits: \(code)")
    check(try device.password(id: "fixture-mail") == "third password, with ünïcödé", "accented letters cross intact")
    check(fails({ try device.oneTimeCode(id: "fixture-mail") }) { if case .NoOneTimeCode = $0 { true } else { false } }, "an item without a one-time code says so")
    check(fails({ try device.item(id: "no such item") }) { if case .NotFound = $0 { true } else { false } }, "an unknown item is not found")
    let mailPage = Requester.page(origins: ["https://mail.example.test"])
    let forMail = try device.offer(requester: mailPage, asks: .login).logins.map { $0.title }
    check(forMail == ["Mail"], "a page is offered the logins for its origin: \(forMail)")
    check(try device.offer(requester: .page(origins: ["https://bank.example.test:8443"]), asks: .login).logins.map { $0.title } == ["Bank"], "the port counts")
    check(fails({ try device.offer(requester: .page(origins: ["http://mail.example.test"]), asks: .login) }) { if case .InvalidOrigin = $0 { true } else { false } }, "only https")
    let filled = try device.fill(requester: mailPage, id: "fixture-mail", asks: .login)
    check(filled.credentials?.username == "owner@example.test" && filled.credentials?.password == "third password, with ünïcödé" && filled.oneTimeCode == nil, "a login fills its page")
    check(fails({ try device.fill(requester: mailPage, id: "fixture-bank", asks: .login) }) { if case .NotForThisPage = $0 { true } else { false } }, "a login fills no other page")
    let app = Requester.app(key: "ABCDE12345.org.example.app", linkedDomains: [])
    check(fails({ try device.fill(requester: app, id: "fixture-bank", asks: .login) }) { if case .NotChosen = $0 { true } else { false } }, "an app is filled no login not chosen for it")
    check(try device.fillChosen(requester: app, id: "fixture-bank", asks: .login).credentials?.username == "account 42", "a login the owner chooses fills the app")
    check(try device.offer(requester: app, asks: .login).logins.map { $0.title } == ["Bank"], "and is offered to it from then on")
    try device.importAppChoices(chosen: ["ABCDE12345.org.example.other": ["fixture-mail"]])
    check(try device.offer(requester: .app(key: "ABCDE12345.org.example.other", linkedDomains: []), asks: .login).logins.map { $0.title } == ["Mail"], "an earlier build's choices are kept")
    check(try device.offer(requester: .unnamed, asks: .login).logins.isEmpty, "no one named is offered nothing")
    // An item's history, and a deleted note, come back.
    let history = try device.history(id: "fixture-mail")
    check(history.map { $0.changed } == [["password", "notes"], ["password"], []], "a history says what each version changed")
    try device.restore(id: "fixture-mail", revision: history[2].revision, heads: [history[0].revision])
    check(try device.password(id: "fixture-mail") == "first password", "an earlier version comes back")
    let note = try device.deletedItems().first { $0.title == "A note that was deleted" }!
    try device.restore(id: note.id, revision: note.last, heads: note.heads)
    check(try device.item(id: note.id).notes == "gone", "a deleted note comes back as it was")
    // A one-time code goes only where its login would.
    check(try device.loginsToChoose(asks: .oneTimeCode).map { $0.title } == ["Bank"], "only Bank has a one-time code")
    check(try device.fill(requester: .page(origins: ["https://bank.example.test:8443"]), id: "fixture-bank", asks: .oneTimeCode).oneTimeCode?.count == 6, "a code fills its login's page")
    let liveTotp = try device.oneTimeCodeWithTtl(id: "fixture-bank")
    check(liveTotp.code.count == 6 && liveTotp.period == 30 && (1...30).contains(liveTotp.remainingSeconds), "live TOTP reports 6 digits and 1..30s remaining")
    check(isValidTotpUri(text: "otpauth://totp/Bank:owner?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=6&period=30"), "valid otpauth TOTP URI is accepted")
    check(!isValidTotpUri(text: "otpauth://hotp/Bank:owner?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), "HOTP URI is refused")
    check(!isValidTotpUri(text: "OSM-PAIR1-not-a-totp"), "invitation QR is refused as TOTP")
    check(fails({ try device.fill(requester: .page(origins: ["https://bank.example.test"]), id: "fixture-bank", asks: .oneTimeCode) }) { if case .NotForThisPage = $0 { true } else { false } }, "a code fills no other page")
    check(fails({ try device.fill(requester: mailPage, id: "fixture-mail", asks: .oneTimeCode) }) { if case .NoOneTimeCode = $0 { true } else { false } }, "a login without a code fills none")
    // The owner's edits cross the other way, unicode and all.
    let draft = ItemDraft(title: "Forum", kind: .login, username: "me", url: "https://forum.example.test", notes: "", favorite: false, tags: ["dev", "work", "DEV"], password: "新しい 🔑 \"pass\"", oneTimeCodeSecret: nil, card: nil, identity: nil, customFields: [CustomFieldDraft(name: "PIN", value: "2468")])
    let created = try device.createItem(draft: draft)
    check(try device.password(id: created) == "新しい 🔑 \"pass\"", "a new login keeps its password intact")
    let read = try device.item(id: created)
    check(read.tags == ["dev", "work"], "tags are trimmed and case-insensitively deduplicated")
    check(read.fields == ["PIN"], "custom fields created from draft appear by name only")
    check(try device.field(id: created, name: "PIN") == "2468", "custom field value is stored and copied through Device.field")
    check(try device.items().first { $0.id == created }?.tags == ["dev", "work"], "item summary exposes tags")
    var renamed = draft
    renamed.username = "someone else"
    renamed.password = nil
    renamed.tags = ["ops"]
    renamed.customFields = [CustomFieldDraft(name: "PIN", value: nil), CustomFieldDraft(name: "Support", value: "1588-0000")]
    try device.updateItem(id: created, revision: read.revision, draft: renamed)
    check(try device.item(id: created).username == "someone else", "an edit is kept")
    check(try device.item(id: created).tags == ["ops"], "an edit updates tags")
    check(try device.item(id: created).fields == ["PIN", "Support"], "custom fields keep untouched values and add new ones")
    check(try device.field(id: created, name: "PIN") == "2468", "untouched custom field keeps its stored value")
    check(try device.field(id: created, name: "Support") == "1588-0000", "added custom field stores its value")

    // Encrypted file attachments (ADR-0004) cross the Swift UniFFI boundary cleanly.
    let attDir = FileManager.default.temporaryDirectory.appendingPathComponent("osm-swift-att-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: attDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: attDir) }
    let attSrc = attDir.appendingPathComponent("recovery.txt")
    try Data("swift-recovery-code-1234\n".utf8).write(to: attSrc)
    let createdBeforeAtt = try device.item(id: created)
    let attached = try device.attachFile(
        itemId: created,
        expectedRevision: createdBeforeAtt.revision,
        sourcePath: attSrc.path,
        filename: "recovery.txt",
        mimeType: "text/plain"
    )
    check(attached.filename == "recovery.txt" && attached.availableLocally && attached.copyableText, "attachFile stores encrypted blob and returns metadata")
    check(try device.items().first { $0.id == created }?.attachments == 1, "item summary counts attachments")
    check(try device.item(id: created).attachments.count == 1, "item detail lists attachment summary")
    check(try device.readAttachmentText(itemId: created, attachmentId: attached.id) == "swift-recovery-code-1234\n", "readAttachmentText decrypts UTF-8 text")
    let attOut = attDir.appendingPathComponent("exported.txt")
    let exportedBytes = try device.exportAttachmentToFile(itemId: created, attachmentId: attached.id, destPath: attOut.path)
    check(exportedBytes == UInt64("swift-recovery-code-1234\n".utf8.count), "exportAttachmentToFile writes exact bytes")
    check(try String(contentsOf: attOut, encoding: .utf8) == "swift-recovery-code-1234\n", "exported attachment matches plaintext")
    check(fails({ try device.exportAttachmentToFile(itemId: created, attachmentId: attached.id, destPath: attOut.path) }) { if case .FileExists = $0 { true } else { false } }, "exportAttachmentToFile refuses overwrite")
    check(try device.attachmentStorageBytes() > 0 && device.missingAttachmentCount() == 0, "attachment storage and missing counts match")
    let createdWithAtt = try device.item(id: created)
    _ = try device.removeAttachment(itemId: created, expectedRevision: createdWithAtt.revision, attachmentId: attached.id)
    check(try device.item(id: created).attachments.isEmpty && device.attachmentStorageBytes() == 0, "removeAttachment removes metadata and reclaims blob storage")
    check(try device.password(id: created) == "新しい 🔑 \"pass\"", "an edit keeps the password it does not name")
    check(fails({ try device.updateItem(id: created, revision: read.revision, draft: renamed) }) { if case .ChangedElsewhere = $0 { true } else { false } }, "an edit of an older reading is refused")
    var passport = draft
    passport.customFields = nil
    passport.kind = .identity
    passport.title = "Passport"
    passport.username = ""
    passport.url = ""
    passport.password = nil
    passport.identity = IdentityDraft(
        titlePrefix: "Dr", firstName: "Ada", middleName: "", lastName: "Lovelace",
        company: "", email: "ada@example.test", phone: "",
        address1: "", address2: "", address3: "", city: "London", state: "", postalCode: "", country: "",
        ssn: nil, passportNumber: "P-987654", licenseNumber: nil
    )
    let passportId = try device.createItem(draft: passport)
    let passportDetail = try device.item(id: passportId)
    check(passportDetail.identity?.firstName == "Ada" && passportDetail.identity?.hasPassportNumber == true, "an identity is made here with structured fields")
    check(try device.field(id: passportId, name: "Passport number") == "P-987654", "an identity's passport number is copied via field()")
    check(try device.offerIdentities().map { $0.id } == [passportId], "an identity form is offered the identities")
    let filledIdentity = try device.fillIdentity(id: passportId)
    check(filledIdentity.fullName == "Dr Ada Lovelace" && filledIdentity.email == "ada@example.test" && filledIdentity.city == "London", "an identity fills non-secret contact and address fields")
    check(fails({ _ = try device.fillIdentity(id: "fixture-bank") }) { if case .NotAnIdentity = $0 { true } else { false } }, "a login is refused by fillIdentity")
    try device.deleteItem(id: passportId, revision: passportDetail.revision)
    // A card is made here, by its own fields, and listed without its number.
    var card = draft
    card.kind = .card
    card.title = "Travel card"
    card.card = CardDraft(cardholder: "Owner", expiryMonth: "11", expiryYear: "2030", brand: nil, number: "5555 5555 5555 4444", securityCode: "987")
    let made = try device.createItem(draft: card)
    check(try device.item(id: made).card?.numberEnding == "4444", "a card shows the last four digits of its number")
    check(try device.field(id: made, name: "Number") == "5555555555554444", "a card's number is kept without its spaces")
    check(try device.items().first { $0.id == made }?.brand == "Mastercard", "a card's brand is the one its number names")
    check(try device.offerCards().map { $0.id } == [made], "a card form is offered the cards")
    check(try device.fillCard(id: made).number == "5555555555554444", "a card fills a card form")
    check(checkCardNumber(number: "5555 5555 5555 4440").complete && !checkCardNumber(number: "5555 5555 5555 4440").passes, "a mistyped digit fails the check")
    // What a form submitted goes into a login the form could fill, as its password only.
    let forum = Requester.page(origins: ["https://forum.example.test"])
    let candidates = try device.saveCandidatesFor(requester: forum, username: "someone else", password: "新しい 🔑 \"pass\"")
    check(candidates.map { $0.hasThisPassword } == [true], "a save finds the login that has its password already")
    check(try device.saveCandidatesFor(requester: forum, username: "another", password: "x").isEmpty, "another username is another account")
    check(fails({ try device.updateSaved(requester: mailPage, id: created, revision: candidates[0].revision, username: "someone else", password: "x") }) { if case .NotForThisForm = $0 { true } else { false } }, "a save goes into no login of another page")
    try device.updateSaved(requester: forum, id: created, revision: candidates[0].revision, username: "someone else", password: "次の 🔑")
    check(try device.password(id: created) == "次の 🔑", "a saved password is kept")
    check(try device.item(id: created).username == "someone else", "a saved password changes nothing else")
    try device.deleteItem(id: created, revision: try device.item(id: created).revision)
    check(fails({ try device.item(id: created) }) { if case .NotFound = $0 { true } else { false } }, "a deleted item is gone")
    let saved = try device.saveNew(requester: forum, title: "Forum again", username: "me", password: "x")
    check(try device.item(id: saved).url == "https://forum.example.test", "a new login is saved for its page")
    try device.deleteItem(id: saved, revision: try device.item(id: saved).revision)
    if let trashed = try device.deletedItems().first(where: { $0.id == saved }) {
        try device.dismissDeleted(id: trashed.id, heads: trashed.heads)
        check(try !device.deletedItems().contains { $0.id == saved }, "dismissDeleted hides an item from Recently deleted")
    } else {
        check(false, "deleted saved item appears in Recently deleted")
    }
    let trashCount = UInt32(try device.deletedItems().count)
    check(try device.emptyTrash() == trashCount, "emptyTrash dismisses every remaining deleted item")
    check(try device.deletedItems().isEmpty, "Recently deleted is empty after emptyTrash")
    var options = defaultPasswordOptions()
    options.length = 24
    check(try generatePassword(options: options).count == 24, "the generator makes the length asked for")
    let phrase = try generatePassphrase(options: defaultPassphraseOptions())
    check(phrase.split(separator: "-").count == 5, "the passphrase generator joins five words with hyphens")
    check(fails({ try device.goOnline() }) { if case .Network = $0 { true } else { false } }, "a copy of a vault does not go online")
    check(device.syncStatus().state == .offline, "it reports being offline")
    // Which logins need attention: ids and reasons, from the passwords as kept.
    var shared = draft
    shared.url = "https://one.test"
    shared.password = "Zq7!rT9#vLm2qXa"
    let sharedOne = try device.createItem(draft: shared)
    shared.title = "Forum two"
    shared.url = "https://two.test"
    let sharedTwo = try device.createItem(draft: shared)
    var weakDraft = draft
    weakDraft.title = "Weak one"
    weakDraft.url = "https://weak.test"
    weakDraft.password = "kjhdsfpq"
    let weakOne = try device.createItem(draft: weakDraft)
    let health = try device.passwordHealth()
    check(health.weak.contains { $0.id == weakOne && $0.reasons == [.oneKind] }, "a weak password is named with its reason")
    check(health.reused.contains { Set($0.ids) == Set([sharedOne, sharedTwo]) }, "two logins sharing a password are named together")
    check(!"\(health)".contains("kjhdsfpq"), "no password is in what it says")
    // iOS passkey registration and assertion through the generated bindings.
    let clientHash = Data(repeating: 0x42, count: 32)
    let passkeyReq = IosPasskeyRegistrationRequest(
        rpId: "passkey.example",
        userHandle: Data([1, 2, 3, 4]),
        userName: "alice@passkey.example",
        clientDataHash: clientHash,
        algorithms: [-7],
        excludeCredentialIds: [],
        verification: .required
    )
    check(fails({
        try device.iosPasskeyCreation(request: IosPasskeyRegistrationRequest(
            rpId: "github.io",
            userHandle: Data([1, 2, 3, 4]),
            userName: "alice",
            clientDataHash: clientHash,
            algorithms: [-7],
            excludeCredentialIds: [],
            verification: .preferred
        ))
    }) { if case .PasskeyRefused(.site, _) = $0 { true } else { false } }, "a public suffix passkey RP ID is refused")
    check(fails({
        try device.iosCreatePasskey(request: passkeyReq, verified: false, into: nil)
    }) { if case .NotVerified = $0 { true } else { false } }, "a passkey requiring verification is refused without it")
    let creationInfo = try device.iosPasskeyCreation(request: passkeyReq)
    check(creationInfo.rpId == "passkey.example" && creationInfo.userName == "alice@passkey.example", "iOS passkey creation request reads intact")
    let createdPasskey = try device.iosCreatePasskey(request: passkeyReq, verified: true, into: nil)
    check(createdPasskey.rpId == "passkey.example" && createdPasskey.credentialId.count == 16 && !createdPasskey.attestationObject.isEmpty, "iOS passkey registration produces credential ID and attestation object")
    check(fails({
        try device.iosCreatePasskey(
            request: IosPasskeyRegistrationRequest(
                rpId: "passkey.example",
                userHandle: Data([1, 2, 3, 4]),
                userName: "alice@passkey.example",
                clientDataHash: clientHash,
                algorithms: [-7],
                excludeCredentialIds: [createdPasskey.credentialId],
                verification: .preferred
            ),
            verified: true,
            into: nil
        )
    }) { if case .PasskeyExists = $0 { true } else { false } }, "excluding an existing passkey returns PasskeyExists")
    let signInReq = IosPasskeyAssertionRequest(
        rpId: "passkey.example",
        clientDataHash: clientHash,
        allowedCredentialIds: [createdPasskey.credentialId],
        verification: .required
    )
    let signInOffered = try device.iosPasskeySignIn(request: signInReq)
    check(signInOffered.passkeys.count == 1 && signInOffered.passkeys[0].userName == "alice@passkey.example", "iOS passkey sign-in lists the created passkey")
    let chosenPasskey = signInOffered.passkeys[0]
    check(fails({
        try device.iosSignInWithPasskey(request: signInReq, itemId: chosenPasskey.itemId, credentialId: chosenPasskey.credentialId, verified: false)
    }) { if case .NotVerified = $0 { true } else { false } }, "iOS passkey assertion requiring verification is refused without it")
    let assertion = try device.iosSignInWithPasskey(request: signInReq, itemId: chosenPasskey.itemId, credentialId: chosenPasskey.credentialId, verified: true)
    check(
        assertion.rpId == "passkey.example"
            && assertion.credentialId == createdPasskey.credentialId
            && assertion.userHandle == Data([1, 2, 3, 4])
            && assertion.authenticatorData.count >= 37
            && (assertion.authenticatorData[32] & 0x05) == 0x05
            && !assertion.signature.isEmpty,
        "iOS passkey assertion returns UV=1 authenticatorData and DER signature"
    )
    let otherSiteSignIn = try device.iosPasskeySignIn(request: IosPasskeyAssertionRequest(
        rpId: "other.example",
        clientDataHash: clientHash,
        allowedCredentialIds: [],
        verification: .preferred
    ))
    check(otherSiteSignIn.passkeys.isEmpty, "another site sees no passkeys from passkey.example")

    // FIDO CXF 1.0 portable export and import round-trip through generated Swift bindings.
    let folderURL = URL(fileURLWithPath: folder)
    let cxfWithPk = folderURL.appendingPathComponent("ios-export.cxf.json")
    let cxfNoPk = folderURL.appendingPathComponent("ios-export-no-pk.cxf.json")
    check(fails({
        try device.exportFidoCxfToFile(currentPassword: "wrong password", path: cxfWithPk.path, includePasskeys: true)
    }) { if case .InvalidCredentials = $0 { true } else { false } }, "FIDO CXF export rejects a wrong password")
    check(!FileManager.default.fileExists(atPath: cxfWithPk.path), "rejected FIDO CXF export leaves no file")
    let exportedCxf = try device.exportFidoCxfToFile(currentPassword: password, path: cxfWithPk.path, includePasskeys: true)
    check(exportedCxf.items >= 3 && exportedCxf.passkeys == 1 && exportedCxf.skippedPasskeys == 0, "FIDO CXF export includes live items and passkey")
    check(fails({
        try device.exportFidoCxfToFile(currentPassword: password, path: cxfWithPk.path, includePasskeys: true)
    }) { if case .FileExists = $0 { true } else { false } }, "FIDO CXF export refuses to overwrite an existing file")
    let exportedNoPk = try device.exportFidoCxfToFile(currentPassword: password, path: cxfNoPk.path, includePasskeys: false)
    check(exportedNoPk.items == exportedCxf.items && exportedNoPk.passkeys == 0 && exportedNoPk.skippedPasskeys == 1, "FIDO CXF export omits passkeys when unchecked")
    let beforeCxfCount = try device.items().count
    let previewCxf = try device.previewFidoCxfFile(path: cxfWithPk.path, fileName: "ios-export.cxf.json")
    check(previewCxf.file == "ios-export.cxf.json" && previewCxf.items == exportedCxf.items && previewCxf.passkeys == 1 && previewCxf.warnings.isEmpty, "FIDO CXF preview reads counts and passkeys without warnings")
    check((try device.items().count) == beforeCxfCount, "FIDO CXF preview writes nothing until confirmed")
    device.cancelImport()
    check(fails({ try device.confirmImport() }) { if case .NoImport = $0 { true } else { false } }, "confirming after cancelImport returns NoImport")
    _ = try device.previewFidoCxfFile(path: cxfWithPk.path, fileName: "ios-export.cxf.json")
    let addedCxf = try device.confirmImport()
    let afterCxfCount = try device.items().count
    check(addedCxf == exportedCxf.items && afterCxfCount == beforeCxfCount + Int(addedCxf), "confirmImport adds all previewed CXF items")
    check(fails({ try device.confirmImport() }) { if case .NoImport = $0 { true } else { false } }, "confirmImport is single-use")
    let badCxf = folderURL.appendingPathComponent("bad.json")
    try "not json".write(to: badCxf, atomically: true, encoding: .utf8)
    check(fails({ try device.previewFidoCxfFile(path: badCxf.path, fileName: "bad.json") }) { if case .InvalidImport = $0 { true } else { false } }, "malformed CXF file returns InvalidImport")
    try? FileManager.default.removeItem(at: cxfWithPk)
    try? FileManager.default.removeItem(at: cxfNoPk)
    try? FileManager.default.removeItem(at: badCxf)

    // Biometric 32-byte wrapping key unlock (skips Argon2id) and invalidation on password change.
    device.lock()
    let wrappingKey = try device.unlockForBiometric(password: password)
    check(wrappingKey.count == 32 && device.state() == .unlocked, "unlockForBiometric returns a 32-byte wrapping key and unlocks")
    device.lock()
    check(fails({ try device.unlockWithKey(wrappingKey: Data(repeating: 0xAA, count: 32)) }) { if case .InvalidCredentials = $0 { true } else { false } }, "a wrong wrapping key is refused")
    try device.unlockWithKey(wrappingKey: wrappingKey)
    check(device.state() == .unlocked, "unlockWithKey unlocks without Argon2id")

    // 2-of-2 release list parsing and fail-closed verification via UniFFI.
    let releasesJson = Data("""
    [
        {"tag_name": "desktop-v9.9.9", "draft": false, "prerelease": false},
        {"tag_name": "android-v0.5.2", "draft": false, "prerelease": false, "published_at": "2026-12-14T00:00:00Z", "assets": [
            {"name": "release-manifest.json"},
            {"name": "release-manifest.json.sig"},
            {"name": "apk-contents.sha256.sigstore.json"}
        ]}
    ]
    """.utf8)
    let releaseSummary = try parseAndroidReleaseList(currentVersion: "0.5.1", githubReleasesJson: releasesJson)
    check(releaseSummary.available && releaseSummary.latest == "0.5.2" && releaseSummary.has2of2Assets, "parseAndroidReleaseList finds newest 2-of-2 mobile release")
    check(fails({
        try verifyAndroidReleaseUpdate(
            currentVersion: "0.5.1",
            manifestBytes: Data("{}".utf8),
            manifestSigBytes: Data("{}".utf8),
            sigstoreBundleBytes: Data("{}".utf8)
        )
    }) { if case .UpdateVerificationFailed = $0 { true } else { false } }, "verifyAndroidReleaseUpdate fails closed on invalid inputs")

    // The password changes, given the current one.
    let newPassword = "a new password for this phone"
    check(fails({ try device.changePassword(currentPassword: "not the password", newPassword: newPassword) }) { if case .InvalidCredentials = $0 { true } else { false } }, "a wrong current password changes nothing")
    check(fails({ try device.changePassword(currentPassword: password, newPassword: "eleven char") }) { if case .PasswordTooShort = $0 { true } else { false } }, "a short new password is refused")
    try device.changePassword(currentPassword: password, newPassword: newPassword)
    device.lock()
    check(fails({ try device.unlock(password: password) }) { if case .InvalidCredentials = $0 { true } else { false } }, "the old password no longer unlocks")
    check(fails({ try device.unlockWithKey(wrappingKey: wrappingKey) }) { if case .InvalidCredentials = $0 { true } else { false } }, "the old wrapping key no longer unlocks after password change")
    try device.unlock(password: newPassword)
    check(device.state() == .unlocked, "the new password unlocks")
    device.lock()
    check(fails({ try device.password(id: "fixture-bank") }) { if case .Locked = $0 { true } else { false } }, "locking hides the passwords again")

    // Multi-vault registry, simultaneous unlock, and zero-plaintext cross-vault Copy/Move with attachments (ADR-0005).
    let mvRoot = folderURL.appendingPathComponent("mv-root-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: mvRoot, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: mvRoot) }
    try FileManager.default.copyItem(at: folderURL.appendingPathComponent("vault.sqlite3"), to: mvRoot.appendingPathComponent("vault.sqlite3"))

    let initialSlots = try listVaultSlots(dataDir: mvRoot.path)
    check(initialSlots.count == 1 && initialSlots[0].slotId == "default" && initialSlots[0].name == "Personal", "zero-migration registry exposes single default Personal slot")
    check(vaultBadgeColors().contains("cobalt") && vaultBadgeColors().contains("amber"), "vaultBadgeColors exposes semantic allowlist")

    let workSlot = try createVaultSlot(dataDir: mvRoot.path, name: "Work", badgeColor: "amber")
    check(workSlot.slotId != "default" && workSlot.name == "Work" && workSlot.badgeColor == "amber", "createVaultSlot registers isolated second slot")
    let renamedWork = try renameVaultSlot(dataDir: mvRoot.path, slotId: workSlot.slotId, name: "Work Team", badgeColor: "emerald")
    check(renamedWork.name == "Work Team" && renamedWork.badgeColor == "emerald", "renameVaultSlot updates display metadata")

    let secondVaultSrc: URL? = CommandLine.arguments.count > 2 ? URL(fileURLWithPath: CommandLine.arguments[2]) : nil
    let workSourceUrl = secondVaultSrc ?? mvRoot.appendingPathComponent("vault.sqlite3")
    let workPassword = secondVaultSrc != nil ? password : newPassword
    try FileManager.default.copyItem(
        at: workSourceUrl,
        to: URL(fileURLWithPath: workSlot.folderPath).appendingPathComponent("vault.sqlite3")
    )
    let mvPersonal = try Device.open(folder: mvRoot.path, keystore: NoKeystore())
    let mvWork = try Device.open(folder: workSlot.folderPath, keystore: NoKeystore())
    try mvPersonal.unlock(password: newPassword)
    try mvWork.unlock(password: workPassword)
    check(mvPersonal.state() == .unlocked && mvWork.state() == .unlocked, "two vault slots unlock simultaneously")

    let mvDraft = ItemDraft(
        title: "CrossVault Item",
        kind: .login,
        username: "shared-user",
        url: "https://crossvault.example.test",
        notes: "moved across vaults",
        favorite: false,
        tags: ["shared"],
        password: "cross-vault-secret-🔑",
        oneTimeCodeSecret: nil,
        card: nil,
        identity: nil,
        customFields: []
    )
    let mvItemId = try mvPersonal.createItem(draft: mvDraft)
    let mvAttFile = mvRoot.appendingPathComponent("mv-note.txt")
    try "vault attachment bytes".write(to: mvAttFile, atomically: true, encoding: .utf8)
    let mvItemRev = try mvPersonal.item(id: mvItemId).revision
    _ = try mvPersonal.attachFile(itemId: mvItemId, expectedRevision: mvItemRev, sourcePath: mvAttFile.path, filename: "mv-note.txt", mimeType: "text/plain")
    let mvRevAfterAttach = try mvPersonal.item(id: mvItemId).revision

    check(fails({
        try copyOrMoveItemBetweenDevices(source: mvPersonal, dest: mvPersonal, itemId: mvItemId, expectedRevision: mvRevAfterAttach, moveItem: false)
    }) { if case .InvalidItem = $0 { true } else { false } }, "copying into the same vault is refused")

    if secondVaultSrc != nil {
        let copiedRes = try copyOrMoveItemBetweenDevices(source: mvPersonal, dest: mvWork, itemId: mvItemId, expectedRevision: mvRevAfterAttach, moveItem: false)
        check(!copiedRes.moved && !copiedRes.destItemId.isEmpty, "cross-vault copy returns destination item id")
        check(try mvWork.password(id: copiedRes.destItemId) == "cross-vault-secret-🔑", "cross-vault copy preserves secret without plaintext FFI transfer")
        let copiedItem = try mvWork.item(id: copiedRes.destItemId)
        let copiedAtts = copiedItem.attachments
        let copiedAttText = copiedAtts.count == 1 ? try mvWork.readAttachmentText(itemId: copiedRes.destItemId, attachmentId: copiedAtts[0].id) : ""
        check(copiedAtts.count == 1 && copiedAttText == "vault attachment bytes", "cross-vault copy re-encrypts attachment under destination vault")
        check((try mvPersonal.items().contains { $0.id == mvItemId }), "cross-vault copy keeps source item")

        let movedRes = try copyOrMoveItemBetweenDevices(source: mvPersonal, dest: mvWork, itemId: mvItemId, expectedRevision: mvRevAfterAttach, moveItem: true)
        let movedItem = try mvWork.item(id: movedRes.destItemId)
        check(movedRes.moved && movedItem.attachments.count == 1, "cross-vault move succeeds with attachment")
        check(!(try mvPersonal.items().contains { $0.id == mvItemId }), "cross-vault move soft-deletes source item")
        check((try mvWork.items().contains { $0.id == movedRes.destItemId }), "cross-vault move writes item into destination")
    }

    mvPersonal.lock()
    mvWork.lock()
    let remainingSlots = try removeVaultSlot(dataDir: mvRoot.path, slotId: workSlot.slotId)
    let listedAfterRemove = try listVaultSlots(dataDir: mvRoot.path)
    check(remainingSlots.count == 1 && listedAfterRemove.count == 1, "removeVaultSlot removes the second slot")
    check(fails({ try removeVaultSlot(dataDir: mvRoot.path, slotId: "default") }) { if case .InvalidItem = $0 { true } else { false } }, "removing the last remaining vault slot is refused")
} catch {
    print("FAILED: \(error)")
    exit(1)
}
print("OK \(passed) checks")
