// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import XCTest

/// Writing on the phone through the app's screens, over the real shared
/// code, on a copy of the frozen format 7 vault: new items, edits,
/// deletions, and what is left to a computer.
final class EditTests: UITestCase {
    private func unlocked() -> XCUIApplication {
        let app = launchApp(vault: frozenVault)
        unlock(in: app)
        XCTAssert(app.buttons["item:Bank"].waitForExistence(timeout: 30))
        return app
    }

    private func field(_ identifier: String, in app: XCUIApplication) -> XCUIElement {
        app.descendants(matching: .any)[identifier].firstMatch
    }

    private func type(_ text: String, into identifier: String, in app: XCUIApplication) {
        let field = field(identifier, in: app)
        field.waitAndTap()
        field.typeText(text)
    }

    /// Empties a text field and types `text` into it: the field is tapped at
    /// its end, where the deleting starts from.
    private func replace(_ identifier: String, with text: String, in app: XCUIApplication) {
        let field = field(identifier, in: app)
        XCTAssert(field.waitForExistence(timeout: 20))
        field.coordinate(withNormalizedOffset: CGVector(dx: 0.98, dy: 0.5)).tap()
        let current = (field.value as? String) ?? ""
        field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: current.count) + text)
    }

    /// Copies the open item's password, pastes it into the stand-in app, and
    /// returns what arrived there. Leaving the app locks it.
    private func pastedPassword(from app: XCUIApplication) -> String {
        app.buttons["copy-password"].waitAndTap()
        fixture.launch()
        let username = fixture.textFields["fixture-username"]
        username.waitAndTap(timeout: startTimeout)
        username.press(forDuration: 1.2)
        fixture.menuItems["Paste"].waitAndTap()
        let filled = fixture.staticTexts["filled"]
        let deadline = Date().addingTimeInterval(10)
        while filled.label == "|" && Date() < deadline { Thread.sleep(forTimeInterval: 0.25) }
        return String(filled.label.dropLast())
    }

    /// Back in the app after leaving it, unlocked and on `title`.
    private func backTo(_ title: String, in app: XCUIApplication) {
        app.activate()
        unlock(in: app)
        app.buttons["item:\(title)"].waitAndTap(timeout: 30)
    }

    func testALoginIsCreatedEditedAndDeleted() {
        let app = unlocked()
        app.buttons["new-item"].tap()
        XCTAssert(field("edit-title", in: app).waitForExistence(timeout: 10))
        XCTAssertFalse(app.buttons["save"].isEnabled)
        type("Forum", into: "edit-title", in: app)
        type("me@forum.example.test", into: "edit-username", in: app)
        type("https://forum.example.test", into: "edit-url", in: app)
        // It comes with a password made for it (masked by default), which the owner replaces.
        XCTAssert(app.staticTexts["password-made"].exists)
        app.buttons["clear-password"].tap()
        type("forum password", into: "edit-password", in: app)
        app.buttons["save"].tap()
        // The new item opens.
        XCTAssert(app.staticTexts["detail-username"].waitForLabel("me@forum.example.test"))
        XCTAssertEqual(pastedPassword(from: app), "forum password")

        // An edit keeps the password it does not change.
        backTo("Forum", in: app)
        XCTAssert(app.buttons["edit"].waitForExistence(timeout: 15))
        capture("edit-1-item")
        app.buttons["edit"].tap()
        XCTAssert(field("edit-username", in: app).waitForExistence(timeout: 10))
        capture("edit-2-editor")
        replace("edit-username", with: "someone else", in: app)
        app.buttons["save"].tap()
        XCTAssert(app.staticTexts["detail-username"].waitForLabel("someone else"))
        XCTAssertEqual(pastedPassword(from: app), "forum password")

        // Deleting asks first.
        backTo("Forum", in: app)
        app.buttons["delete"].waitAndTap()
        XCTAssert(app.alerts.buttons["Keep"].firstMatch.waitForExistence(timeout: 10))
        capture("edit-3-delete")
        app.alerts.buttons["Keep"].firstMatch.tap()
        XCTAssert(app.staticTexts["detail-username"].waitForExistence(timeout: 5))
        app.buttons["delete"].tap()
        app.alerts.buttons["Delete"].firstMatch.waitAndTap()
        XCTAssert(app.buttons["item:Bank"].waitForExistence(timeout: 15))
        XCTAssert(app.buttons["item:Forum"].waitForNonExistence(timeout: 10))
    }

    /// Makes a login with the password typed over the one made for it; it is left open.
    private func makeLogin(_ title: String, _ username: String, _ password: String, in app: XCUIApplication) {
        app.buttons["new-item"].tap()
        XCTAssert(field("edit-title", in: app).waitForExistence(timeout: 10))
        type(title, into: "edit-title", in: app)
        type(username, into: "edit-username", in: app)
        app.buttons["clear-password"].tap()
        type(password, into: "edit-password", in: app)
        app.buttons["save"].tap()
        XCTAssert(app.staticTexts["detail-username"].waitForLabel(username))
    }

    func testLoginsWithAWeakOrSharedPasswordAreMarkedFilteredAndToldWhy() {
        let app = unlocked()
        makeLogin("Shared one", "anna", "Zq7!rT9#vLm2qXa", in: app)
        app.buttons["back"].tap()
        makeLogin("Shared two", "bert", "Zq7!rT9#vLm2qXa", in: app)
        app.buttons["back"].tap()
        makeLogin("Weak one", "carl", "kjhdsfpq", in: app)
        // Its own note, told in the detail it opens in.
        let note = app.descendants(matching: .any)["attention-note"].firstMatch
        XCTAssert(note.waitForExistence(timeout: 15))
        XCTAssert(note.label.contains("uses one kind of character"), note.label)
        app.buttons["back"].tap()

        // The last of the chips is past the screen's edge until the row is moved.
        let attention = app.buttons["filter-attention"]
        XCTAssert(attention.waitForExistence(timeout: 15))
        let edge = app.windows.firstMatch.frame.width
        for _ in 0..<3 where attention.frame.maxX > edge - 8 { app.buttons["filter-all"].swipeLeft() }
        attention.tap()
        XCTAssert(app.buttons["filter-attention"].isSelected)
        XCTAssert(app.buttons["item:Shared one"].waitForExistence(timeout: 15))
        XCTAssert(app.buttons["item:Shared two"].exists)
        XCTAssert(app.buttons["item:Weak one"].exists)
        XCTAssertFalse(app.buttons["item:Bank"].exists)
        XCTAssert(app.staticTexts["attention:Shared two"].exists)

        app.buttons["item:Shared two"].tap()
        let shared = app.descendants(matching: .any)["attention-note"].firstMatch
        XCTAssert(shared.waitForExistence(timeout: 10))
        XCTAssert(shared.label.contains("also used by another login"), shared.label)
        // A password edited alone, with the list as it was, clears the mark.
        app.buttons["edit"].tap()
        XCTAssert(field("edit-password", in: app).waitForExistence(timeout: 10))
        replace("edit-password", with: "a-different-Strong#4-x", in: app)
        app.buttons["save"].tap()
        // Saved, and opened again; back on the list, with the filter still on, only the weak one is left.
        XCTAssert(app.staticTexts["detail-username"].waitForExistence(timeout: 15))
        app.buttons["back"].tap()
        XCTAssert(app.buttons["item:Shared two"].waitForNonExistence(timeout: 15))
        XCTAssertFalse(app.buttons["item:Shared one"].exists)
        XCTAssert(app.buttons["item:Weak one"].exists)
        XCTAssert(app.staticTexts["attention:Weak one"].exists)
    }

    func testACardIsMadeAndEditedByItsOwnFieldsKeepingWhatWasLeftBlank() {
        let app = unlocked()
        app.buttons["new-item"].tap()
        XCTAssert(field("edit-title", in: app).waitForExistence(timeout: 10))
        app.segmentedControls["edit-kind"].buttons["Card"].tap()
        // A card asks for a card's fields, not a login's.
        XCTAssertFalse(field("edit-username", in: app).exists)
        type("Travel card", into: "edit-title", in: app)
        type("Alex Northstar", into: "edit-cardholder", in: app)
        type("5555555555554440", into: "edit-number", in: app)
        XCTAssert(app.staticTexts["number-check"].waitForExistence(timeout: 10))
        replace("edit-number", with: "5555555555554444", in: app)
        XCTAssert(app.staticTexts["number-check"].waitForNonExistence(timeout: 10))
        XCTAssertEqual(field("edit-brand", in: app).value as? String, "Mastercard")
        type("11", into: "edit-expiry-month", in: app)
        type("2030", into: "edit-expiry-year", in: app)
        type("987", into: "edit-security-code", in: app)
        capture("edit-card")
        app.buttons["save"].tap()
        XCTAssert(app.staticTexts["card-number"].waitForLabel("•••• 4444"))
        XCTAssertEqual(app.staticTexts["card-expiry"].label, "11 / 2030")
        XCTAssertEqual(app.staticTexts["card-cardholder"].label, "Alex Northstar")
        XCTAssertFalse(app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", "5555")).firstMatch.exists)

        // An edit that leaves the number and code blank keeps them.
        app.buttons["edit"].tap()
        XCTAssert(field("edit-cardholder", in: app).waitForExistence(timeout: 10))
        replace("edit-cardholder", with: "A. Northstar", in: app)
        app.buttons["save"].tap()
        XCTAssert(app.staticTexts["card-cardholder"].waitForLabel("A. Northstar"))
        XCTAssertEqual(app.staticTexts["card-number"].label, "•••• 4444")
        XCTAssert(app.staticTexts["card-code"].exists)
    }

    func testAGeneratedPasswordIsSavedAndASecureNoteHasOnlyItsText() {
        let app = unlocked()
        app.buttons["new-item"].tap()
        type("Router", into: "edit-title", in: app)
        // A new login comes with a password made for it, masked until revealed.
        XCTAssert(app.staticTexts["password-made"].exists)
        app.buttons["show-password"].waitAndTap()
        let made = (field("edit-password", in: app).value as? String) ?? ""
        XCTAssertNotNil(made.wholeMatch(of: #/[^lIO01]{20}/#), made)
        app.buttons["generate"].waitAndTap()
        let generated = (field("edit-password", in: app).value as? String) ?? ""
        XCTAssertEqual(generated.count, 20)
        XCTAssertNotEqual(generated, made)
        app.buttons["save"].tap()
        XCTAssert(app.buttons["copy-password"].waitForExistence(timeout: 15))
        XCTAssertEqual(pastedPassword(from: app), generated)

        app.activate()
        unlock(in: app)
        app.buttons["new-item"].waitAndTap(timeout: 30)
        app.buttons["Secure note"].waitAndTap()
        XCTAssertFalse(field("edit-username", in: app).exists)
        XCTAssertFalse(field("edit-password", in: app).exists)
        type("Recovery codes", into: "edit-title", in: app)
        type("first code\nsecond code", into: "edit-notes", in: app)
        capture("edit-4-note")
        app.buttons["save"].tap()
        XCTAssert(app.staticTexts["detail-notes"].waitForLabel("first code\nsecond code"))
        XCTAssertFalse(app.buttons["copy-password"].exists)
    }

    /// The generator's options, opened under the password, make the
    /// password again at each change, and are kept for the next new item;
    /// Clear leaves none.
    func testTheGeneratorsChoiceIsMadeUnderThePasswordAndKept() {
        let app = unlocked()
        app.buttons["new-item"].tap()
        XCTAssert(field("edit-title", in: app).waitForExistence(timeout: 10))
        app.buttons["generator-open"].waitAndTap()
        for kind in ["A–Z", "a–z", "!@#$"] {
            let toggle = app.switches["generator-kind:\(kind)"]
            XCTAssert(toggle.waitForExistence(timeout: 10), kind)
            if !toggle.isHittable { app.swipeUp() }
            toggle.switches.firstMatch.exists ? toggle.switches.firstMatch.tap() : toggle.tap()
        }
        // The last kind cannot be turned off.
        XCTAssertFalse(app.switches["generator-kind:0–9"].isEnabled)
        app.buttons["show-password"].waitAndTap()
        let password = { (self.field("edit-password", in: app).value as? String) ?? "" }
        XCTAssertNotNil(password().wholeMatch(of: #/[0-9]{20}/#), password())
        app.sliders["generator-length"].adjust(toNormalizedSliderPosition: 0)
        XCTAssert(app.staticTexts["generator-length-shown"].waitForLabel("Length 8"))
        XCTAssertNotNil(password().wholeMatch(of: #/[0-9]{8}/#), password())

        // Kept: the next new item's password is made with it.
        app.buttons["cancel-edit"].tap()
        app.buttons["new-item"].waitAndTap()
        XCTAssert(field("edit-title", in: app).waitForExistence(timeout: 10))
        app.buttons["show-password"].waitAndTap()
        XCTAssertNotNil(password().wholeMatch(of: #/[0-9]{8}/#), password())
        app.buttons["clear-password"].tap()
        XCTAssertEqual(password(), "")
        XCTAssertFalse(app.staticTexts["password-made"].exists)
        type("No password", into: "edit-title", in: app)
        app.buttons["save"].tap()
        XCTAssert(app.buttons["edit"].waitForExistence(timeout: 15))
        XCTAssertFalse(app.buttons["copy-password"].exists)
    }

    func testTheGeneratorSwitchesToPassphraseMode() {
        let app = unlocked()
        app.buttons["new-item"].tap()
        XCTAssert(field("edit-title", in: app).waitForExistence(timeout: 10))
        app.buttons["generator-open"].waitAndTap()
        app.buttons["generator-mode:passphrase"].waitAndTap()
        app.buttons["show-password"].waitAndTap()
        let password = { (self.field("edit-password", in: app).value as? String) ?? "" }
        XCTAssertEqual(password().split(separator: "-").count, 5, password())
        let cap = app.switches["generator-capitalize"]
        XCTAssert(cap.waitForExistence(timeout: 10))
        if !cap.isHittable { app.swipeUp() }
        cap.switches.firstMatch.exists ? cap.switches.firstMatch.tap() : cap.tap()
        let num = app.switches["generator-include-number"]
        if !num.isHittable { app.swipeUp() }
        num.switches.firstMatch.exists ? num.switches.firstMatch.tap() : num.tap()
        let updated = password()
        let parts = updated.split(separator: "-")
        XCTAssertEqual(parts.count, 5, updated)
        XCTAssertTrue(parts.allSatisfy { $0.first?.isUppercase == true }, updated)
        XCTAssertEqual(updated.filter(\.isNumber).count, 1, updated)
        app.buttons["cancel-edit"].tap()
    }

    func testAnItemInConflictIsLeftToAComputer() {
        let app = unlocked()
        app.buttons["item:Shared, as this device has it"].tap()
        XCTAssert(app.buttons["back"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.buttons["edit"].exists)
        XCTAssertFalse(app.buttons["delete"].exists)
    }

    func testASaveOfAnItemThatChangedMeanwhileKeepsWhatWasTypedOnTopOfIt() {
        // As the editor opens for Bank, a second device object on the same
        // folder changes its notes (App/TestSupport.swift), as a sync would.
        let app = XCUIApplication()
        app.launchEnvironment["OSM_TEST_VAULT"] = frozenVault
        app.launchEnvironment["OSM_TEST_BIOMETRICS"] = "off"
        app.launchEnvironment["OSM_TEST_CHANGE_WHILE_EDITING"] = "fixture-bank|changed elsewhere|\(fixturePassword)"
        app.launch()
        unlock(in: app)
        app.buttons["item:Bank"].waitAndTap(timeout: 30)
        app.buttons["edit"].waitAndTap()
        replace("edit-username", with: "changed here", in: app)
        app.buttons["save"].tap()

        // Refused, the edit stays open: what was typed is kept, on top of the
        // item as it is now, and what changed elsewhere is named.
        let note = field("changed-elsewhere", in: app)
        XCTAssert(note.waitForExistence(timeout: 15))
        XCTAssert(note.label.contains("It changed its notes."), note.label)
        XCTAssertEqual(field("edit-username", in: app).value as? String, "changed here")
        // The notes are further down the form, which shows only what fits.
        let notes = field("edit-notes", in: app)
        for _ in 0..<5 where !notes.waitForExistence(timeout: 3) { app.swipeUp() }
        XCTAssertEqual(notes.value as? String, "changed elsewhere")

        // Saved again, both changes stand.
        app.buttons["save"].tap()
        XCTAssert(app.staticTexts["detail-username"].waitForLabel("changed here"))
        XCTAssert(app.staticTexts["detail-notes"].waitForLabel("changed elsewhere"))
    }

    func testPasswordHealthIsCheckedOnceAtUnlockAndSkippedOnReads() {
        let logPath = "/tmp/osm-ios-health-\(UUID().uuidString).log"
        defer { try? FileManager.default.removeItem(atPath: logPath) }
        func healthChecks() -> Int {
            guard let text = try? String(contentsOfFile: logPath, encoding: .utf8) else { return 0 }
            return text.split(separator: "\n").count
        }

        let app = XCUIApplication()
        app.launchEnvironment["OSM_TEST_VAULT"] = frozenVault
        app.launchEnvironment["OSM_TEST_BIOMETRICS"] = "off"
        app.launchEnvironment["OSM_TEST_HEALTH_LOG"] = logPath
        app.launch()
        unlock(in: app)
        XCTAssert(app.buttons["item:Bank"].waitForExistence(timeout: 30))
        // Unlock publishes items immediately and computes passwordHealth once in a
        // follow-up turn, not a second time when goOnline finishes.
        let healthDeadline = Date().addingTimeInterval(15)
        while healthChecks() < 1 && Date() < healthDeadline {
            Thread.sleep(forTimeInterval: 0.1)
        }
        XCTAssertEqual(healthChecks(), 1)

        // Opening an item, copying its password, viewing history, and viewing deleted are reads.
        app.buttons["item:Bank"].tap()
        app.buttons["copy-password"].waitAndTap()
        let history = app.buttons["history"]
        for _ in 0..<6 where !(history.exists && history.isHittable) { app.swipeUp() }
        history.waitAndTap()
        XCTAssert(app.staticTexts["said-0"].waitForExistence(timeout: 15))
        app.buttons["back"].waitAndTap()
        app.buttons["back"].waitAndTap()
        app.buttons["settings"].waitAndTap()
        let deleted = app.buttons["recently-deleted"]
        for _ in 0..<6 where !(deleted.exists && deleted.isHittable) { app.swipeUp() }
        deleted.waitAndTap()
        XCTAssert(app.staticTexts["deleted:A note that was deleted"].waitForExistence(timeout: 15))
        app.buttons["back"].waitAndTap()
        app.buttons["back"].waitAndTap()
        XCTAssertEqual(healthChecks(), 1)

        // Editing a password invalidates health and checks it again once.
        app.buttons["item:Bank"].waitAndTap()
        app.buttons["edit"].waitAndTap()
        replace("edit-password", with: "another-Strong#9-pass", in: app)
        app.buttons["save"].tap()
        XCTAssert(app.staticTexts["detail-username"].waitForExistence(timeout: 15))
        XCTAssertEqual(healthChecks(), 2)
    }

    func testTagsLiveTotpAndQrScan() {
        let app = XCUIApplication()
        app.launchEnvironment["OSM_TEST_VAULT"] = frozenVault
        app.launchEnvironment["OSM_TEST_BIOMETRICS"] = "off"
        app.launchEnvironment["OSM_TEST_SCANNED_TOTP"] = "otpauth://totp/Cloud:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=6&period=30"
        app.launch()
        unlock(in: app)
        app.buttons["item:Bank"].waitAndTap(timeout: 30)

        // Bank displays a live 6-digit TOTP code and countdown.
        let bankCode = app.staticTexts["detail-totp-code"]
        XCTAssert(bankCode.waitForExistence(timeout: 15))
        let ready = NSPredicate { _, _ in
            bankCode.label.wholeMatch(of: #/[0-9]{3} [0-9]{3}/#) != nil
        }
        expectation(for: ready, evaluatedWith: bankCode)
        waitForExpectations(timeout: 10)
        let bankRemaining = app.staticTexts["detail-totp-remaining"]
        XCTAssert(bankRemaining.waitForExistence(timeout: 5))
        XCTAssertNotNil(bankRemaining.label.wholeMatch(of: #/[0-9]+s/#), bankRemaining.label)
        app.buttons["back"].waitAndTap()

        // Create a login using the 2FA QR scanner and tags.
        app.buttons["new-item"].waitAndTap()
        XCTAssert(field("edit-title", in: app).waitForExistence(timeout: 10))
        type("Cloud 2FA", into: "edit-title", in: app)
        let scan = app.buttons["scan-totp-qr"]
        for _ in 0..<5 where !(scan.exists && scan.isHittable) { app.swipeUp() }
        scan.waitAndTap()
        let tags = field("edit-tags", in: app)
        for _ in 0..<5 where !(tags.exists && tags.isHittable) { app.swipeUp() }
        type("infra, work, INFRA", into: "edit-tags", in: app)
        app.buttons["save"].tap()

        let createdCode = app.staticTexts["detail-totp-code"]
        XCTAssert(createdCode.waitForExistence(timeout: 15))
        let createdReady = NSPredicate { _, _ in
            createdCode.label.wholeMatch(of: #/[0-9]{3} [0-9]{3}/#) != nil
        }
        expectation(for: createdReady, evaluatedWith: createdCode)
        waitForExpectations(timeout: 10)
        let detailTags = app.staticTexts["detail-tags"]
        for _ in 0..<5 where !detailTags.exists { app.swipeUp() }
        XCTAssert(detailTags.waitForLabel("#infra, #work"))

        // Back to list: tag filter chip narrows the list.
        app.buttons["back"].waitAndTap()
        let chip = app.buttons["tag:infra"]
        XCTAssert(chip.waitForExistence(timeout: 15))
        chip.tap()
        XCTAssert(app.buttons["item:Cloud 2FA"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.buttons["item:Mail"].exists)
    }

    func testAnIdentityIsMadeAndEditedByItsOwnFields() {
        let app = unlocked()
        func scrollUp() {
            app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.45))
                .press(forDuration: 0.05, thenDragTo: app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.18)))
        }
        func scrollDown() {
            app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.25))
                .press(forDuration: 0.05, thenDragTo: app.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.55)))
        }
        app.buttons["new-item"].waitAndTap()
        XCTAssert(field("edit-title", in: app).waitForExistence(timeout: 10))
        app.segmentedControls["edit-kind"].buttons["Identity"].tap()
        type("Travel Passport", into: "edit-title", in: app)
        type("Ada", into: "edit-id-first-name", in: app)
        type("Lovelace", into: "edit-id-last-name", in: app)
        let email = field("edit-id-email", in: app)
        for _ in 0..<8 where !(email.exists && email.isHittable) { scrollUp() }
        type("ada@example.test", into: "edit-id-email", in: app)
        let passport = field("edit-id-passport", in: app)
        for _ in 0..<16 where !(passport.exists && passport.isHittable) { scrollUp() }
        type("P-987654", into: "edit-id-passport", in: app)
        app.buttons["save"].tap()

        XCTAssert(app.staticTexts["identity-name"].waitForLabel("Ada Lovelace", timeout: 15))
        XCTAssert(app.staticTexts["identity-email"].waitForLabel("ada@example.test", timeout: 10))
        let masked = app.staticTexts["identity-passport"]
        for _ in 0..<6 where !masked.exists { scrollUp() }
        XCTAssert(masked.waitForLabel("••••••••", timeout: 10))
        XCTAssertFalse(app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", "P-987654")).firstMatch.exists)

        // Editing keeps the stored passport number when left blank and updates phone.
        let edit = app.buttons["edit"]
        for _ in 0..<6 where !(edit.exists && edit.isHittable) { scrollDown() }
        edit.waitAndTap()
        let phone = field("edit-id-phone", in: app)
        for _ in 0..<10 where !(phone.exists && phone.isHittable) { scrollUp() }
        type("+44-1234", into: "edit-id-phone", in: app)
        app.buttons["save"].tap()
        XCTAssert(app.staticTexts["identity-phone"].waitForLabel("+44-1234", timeout: 15))
        let stillMasked = app.staticTexts["identity-passport"]
        for _ in 0..<6 where !stillMasked.exists { scrollUp() }
        XCTAssert(stillMasked.waitForLabel("••••••••", timeout: 10))
    }
}
