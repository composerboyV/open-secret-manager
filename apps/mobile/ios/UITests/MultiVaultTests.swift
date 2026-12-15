// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import XCTest

/// Live iOS Simulator UI tests for ADR-0005 multi-vault workspaces and ADR-0004
/// in-editor file attachment controls over the real UniFFI vault engine.
final class MultiVaultTests: UITestCase {
    private func field(_ identifier: String, in app: XCUIApplication) -> XCUIElement {
        app.descendants(matching: .any)[identifier].firstMatch
    }

    private func type(_ text: String, into identifier: String, in app: XCUIApplication) {
        let el = field(identifier, in: app)
        el.waitAndTap()
        el.typeText(text)
    }

    private func replace(_ identifier: String, with text: String, in app: XCUIApplication) {
        let el = field(identifier, in: app)
        XCTAssert(el.waitForExistence(timeout: 20))
        el.coordinate(withNormalizedOffset: CGVector(dx: 0.98, dy: 0.5)).tap()
        let current = (el.value as? String) ?? ""
        el.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: current.count) + text)
    }

    func testMultiVaultSimultaneousUnlockCopyMoveAndLockAll() {
        let cardsVault = Bundle(for: MultiVaultTests.self).path(forResource: "cards-vault", ofType: "sqlite3")!
        let app = launchApp(
            vault: frozenVault,
            secondVault: (name: "Work", color: "amber", path: cardsVault)
        )
        unlock(in: app)
        XCTAssert(app.buttons["item:Bank"].waitForExistence(timeout: 30))

        // Switcher shows Personal (default) and Work.
        let personalChip = app.buttons["vault-chip:default"]
        let workChip = app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'vault-chip:' AND identifier != 'vault-chip:default'")).firstMatch
        XCTAssert(personalChip.waitForExistence(timeout: 15))
        XCTAssert(workChip.waitForExistence(timeout: 15))

        // Switch to Work and unlock it simultaneously alongside Personal.
        workChip.tap()
        unlock(in: app)
        XCTAssert(app.buttons["item:Bank"].waitForExistence(timeout: 30))

        // Topbar lock button reflects multiple unlocked vaults ("Lock all").
        let lockButton = app.buttons["lock"]
        XCTAssert(lockButton.waitForExistence(timeout: 10))
        XCTAssertEqual(lockButton.label, "Lock all")

        // Switch back to Personal (already unlocked without re-entering password).
        personalChip.tap()
        XCTAssert(app.buttons["item:Bank"].waitForExistence(timeout: 15))

        // Create a unique item in Personal and verify the in-editor Attach file button exists.
        app.buttons["new-item"].waitAndTap()
        XCTAssert(field("edit-title", in: app).waitForExistence(timeout: 15))
        type("CrossVault Note", into: "edit-title", in: app)
        let attachButton = app.buttons["editor-attach-file"]
        for _ in 0..<4 where !attachButton.exists { app.swipeUp() }
        XCTAssert(attachButton.waitForExistence(timeout: 10), "in-editor attach file button missing")
        app.buttons["save"].waitAndTap()
        XCTAssert(app.buttons["transfer-item"].waitForExistence(timeout: 15))

        // Copy item from Personal into unlocked Work.
        app.buttons["transfer-item"].tap()
        let confirmTransfer = app.buttons["confirm-transfer-item"]
        XCTAssert(confirmTransfer.waitForExistence(timeout: 15))
        confirmTransfer.tap()
        XCTAssert(confirmTransfer.waitForNonExistence(timeout: 15))

        // Verify copied item appears in Work while staying in Personal.
        app.buttons["back"].waitAndTap()
        XCTAssert(app.buttons["item:CrossVault Note"].waitForExistence(timeout: 15))
        workChip.tap()
        XCTAssert(app.buttons["item:CrossVault Note"].waitForExistence(timeout: 15))

        // Move item from Personal into Work; it disappears from Personal.
        personalChip.tap()
        app.buttons["item:CrossVault Note"].waitAndTap(timeout: 15)
        app.buttons["transfer-item"].waitAndTap(timeout: 15)
        app.buttons["Move"].firstMatch.waitAndTap(timeout: 10)
        app.buttons["confirm-transfer-item"].waitAndTap(timeout: 15)
        XCTAssert(app.buttons["item:Bank"].waitForExistence(timeout: 15))
        XCTAssert(app.buttons["item:CrossVault Note"].waitForNonExistence(timeout: 10))

        // Lock all locks both Personal and Work at once.
        app.buttons["lock"].waitAndTap(timeout: 10)
        XCTAssert(app.secureTextFields["password"].firstMatch.waitForExistence(timeout: 15))
        workChip.tap()
        XCTAssert(app.secureTextFields["password"].firstMatch.waitForExistence(timeout: 15))
    }

    func testVaultWorkspacesSettingsCreateRenameAndRemoveSlot() {
        let app = launchApp(vault: frozenVault)
        unlock(in: app)
        XCTAssert(app.buttons["item:Bank"].waitForExistence(timeout: 30))

        // With 1 slot, the switcher strip stays hidden.
        XCTAssertFalse(app.buttons["vault-chip:default"].exists)

        // Open Settings -> Vault workspaces -> Add vault.
        app.buttons["settings"].waitAndTap(timeout: 15)
        app.buttons["settings-add-vault"].waitAndTap(timeout: 15)
        type("Family", into: "vault-name-input", in: app)
        app.buttons["vault-color:emerald"].waitAndTap(timeout: 10)
        app.buttons["confirm-add-vault"].waitAndTap(timeout: 15)

        // New slot becomes active on its join screen and switcher appears.
        let personalChip = app.buttons["vault-chip:default"]
        let familyChip = app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'vault-chip:' AND identifier != 'vault-chip:default'")).firstMatch
        XCTAssert(personalChip.waitForExistence(timeout: 15))
        XCTAssert(familyChip.waitForExistence(timeout: 15))
        XCTAssert(app.descendants(matching: .any)["invitation"].firstMatch.waitForExistence(timeout: 15))

        // Switch back to Personal -> Settings -> Manage Family slot -> rename -> remove.
        personalChip.tap()
        XCTAssert(app.buttons["item:Bank"].waitForExistence(timeout: 15))
        app.buttons["settings"].waitAndTap(timeout: 15)
        let familySetting = app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH 'vault-setting:' AND identifier != 'vault-setting:default'")).firstMatch
        familySetting.waitAndTap(timeout: 15)
        replace("manage-vault-name", with: "Shared Family", in: app)
        app.buttons["save-vault-changes"].waitAndTap(timeout: 15)
        XCTAssert(familySetting.waitForExistence(timeout: 15))
        XCTAssertTrue(familySetting.label.contains("Shared Family"), familySetting.label)

        // Remove Shared Family slot with explicit confirmation.
        familySetting.tap()
        let removeButton = app.buttons["remove-vault"]
        for _ in 0..<3 where !removeButton.exists { app.swipeUp() }
        removeButton.waitAndTap(timeout: 10)
        app.buttons["confirm-remove-vault"].waitAndTap(timeout: 10)
        XCTAssert(familySetting.waitForNonExistence(timeout: 15))

        // Back to single slot: switcher disappears.
        app.buttons["back"].waitAndTap(timeout: 10)
        XCTAssert(app.buttons["item:Bank"].waitForExistence(timeout: 15))
        XCTAssertFalse(app.buttons["vault-chip:default"].exists)
    }
}
