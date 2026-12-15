// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app

import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextClearance
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.opensecretmanager.vault.Asks
import org.opensecretmanager.vault.Requester
import org.opensecretmanager.vault.createVaultSlot

/**
 * Live Android emulator Compose E2E tests for ADR-0005 multi-vault workspaces,
 * unified multi-vault autofill attribution, and ADR-0004 in-editor attachment UI.
 */
@OptIn(ExperimentalTestApi::class)
@RunWith(AndroidJUnit4::class)
class MultiVaultTest {
    @get:Rule
    val compose = createAndroidComposeRule<MainActivity>()

    private val password = "fixture password, not a secret"
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val session = (instrumentation.targetContext.applicationContext as VaultApp).session

    @Before
    fun lockingAtOnce() {
        StayUnlocked.millisForTests = 0L
    }

    @After
    fun lockingAsChosen() {
        StayUnlocked.millisForTests = null
    }

    private fun waitFor(tag: String) = compose.waitUntilAtLeastOneExists(hasTestTag(tag), 30_000)

    private fun waitUntilGone(tag: String) = compose.waitUntilDoesNotExist(hasTestTag(tag), 30_000)

    private fun text(tag: String): String =
        compose.onNodeWithTag(tag).fetchSemanticsNode().config[SemanticsProperties.Text].joinToString("")

    private fun queryUnifiedMail(): Pair<List<AttributedItem>, Int>? {
        val latch = CountDownLatch(1)
        val out = AtomicReference<Pair<List<AttributedItem>, Int>?>(null)
        session.offeredWithVault(
            Requester.Page(listOf("https://mail.example.test")),
            Asks.LOGIN,
        ) {
            out.set(it)
            latch.countDown()
        }
        assertTrue("offeredWithVault timed out", latch.await(15, TimeUnit.SECONDS))
        return out.get()
    }

    @Test
    fun multiVaultSimultaneousUnlockUnifiedAutofillCopyMoveAndLockAll() {
        lateinit var workSlotId: String
        Generator.forget(instrumentation.targetContext)
        session.reopenForTests { folder ->
            BiometricUnlock(instrumentation.targetContext).disable()
            instrumentation.context.assets.open("format-7-vault.sqlite3").use { input ->
                File(folder, "vault.sqlite3").outputStream().use { output -> input.copyTo(output) }
            }
            val work = createVaultSlot(folder.path, "Work", "amber")
            workSlotId = work.slotId
            BiometricUnlock(instrumentation.targetContext, workSlotId).disable()
            instrumentation.context.assets.open("cards-vault.sqlite3").use { input ->
                File(work.folderPath, "vault.sqlite3").outputStream().use { output -> input.copyTo(output) }
            }
        }

        // Unlock Personal first.
        waitFor("locked")
        compose.onNodeWithTag("password").performTextInput(password)
        compose.onNodeWithTag("unlock").performScrollTo().performClick()
        waitFor("item:Bank")
        waitFor("vault-switcher")
        waitFor("vault-chip:default")
        waitFor("vault-chip:$workSlotId")

        // Unified autofill reports 1 unlocked match (Personal) + 1 locked vault hint.
        val oneUnlocked = queryUnifiedMail()
        assertNotNull(oneUnlocked)
        assertEquals(listOf("Personal"), oneUnlocked!!.first.map { it.vaultName })
        assertEquals(1, oneUnlocked.second)

        // Switch to Work and unlock it simultaneously alongside Personal.
        compose.onNodeWithTag("vault-chip:$workSlotId").performClick()
        waitFor("locked")
        compose.onNodeWithTag("password").performTextInput(password)
        compose.onNodeWithTag("unlock").performScrollTo().performClick()
        waitFor("item:Bank")

        // Topbar lock button now reads "Lock all".
        assertEquals("Lock all", text("lock"))

        // Unified autofill now finds matches across BOTH simultaneously unlocked vaults with 0 locked.
        val bothUnlocked = queryUnifiedMail()
        assertNotNull(bothUnlocked)
        assertEquals(setOf("Personal", "Work"), bothUnlocked!!.first.map { it.vaultName }.toSet())
        assertEquals(0, bothUnlocked.second)

        // Switch back to Personal without re-entering password.
        compose.onNodeWithTag("vault-chip:default").performClick()
        waitFor("item:Bank")

        // Create a unique item in Personal and verify the in-editor Attach file button exists.
        compose.onNodeWithTag("new-item").performClick()
        waitFor("edit-title")
        compose.onNodeWithTag("edit-title").performTextInput("CrossVault Note")
        compose.onNodeWithTag("editor-attach-file").performScrollTo().assertExists()
        compose.onNodeWithTag("save").performClick()
        waitFor("transfer-item")

        // Copy item from Personal to Work.
        compose.onNodeWithTag("transfer-item").performScrollTo().performClick()
        waitFor("confirm-transfer-item")
        compose.onNodeWithTag("transfer-mode-copy").performClick()
        compose.onNodeWithTag("confirm-transfer-item").performClick()
        waitUntilGone("confirm-transfer-item")

        // Item remains in Personal and appears in Work.
        compose.onNodeWithTag("back").performClick()
        waitFor("item:CrossVault Note")
        compose.onNodeWithTag("vault-chip:$workSlotId").performClick()
        waitFor("item:CrossVault Note")

        // Move item from Personal to Work; item is removed from Personal.
        compose.onNodeWithTag("vault-chip:default").performClick()
        waitFor("item:CrossVault Note")
        compose.onNodeWithTag("item:CrossVault Note").performClick()
        waitFor("transfer-item")
        compose.onNodeWithTag("transfer-item").performScrollTo().performClick()
        waitFor("confirm-transfer-item")
        compose.onNodeWithTag("transfer-mode-move").performClick()
        compose.onNodeWithTag("confirm-transfer-item").performClick()
        waitFor("item:Bank")
        assertEquals(0, compose.onAllNodesWithTag("item:CrossVault Note").fetchSemanticsNodes().size)

        // Unified Lock all locks both Personal and Work and clears unified autofill.
        compose.onNodeWithTag("lock").performClick()
        waitFor("locked")
        assertNull(queryUnifiedMail())
        compose.onNodeWithTag("vault-chip:$workSlotId").performClick()
        waitFor("locked")
    }

    @Test
    fun vaultWorkspacesSettingsCreateRenameAndRemoveSlot() {
        Generator.forget(instrumentation.targetContext)
        session.reopenForTests { folder ->
            BiometricUnlock(instrumentation.targetContext).disable()
            instrumentation.context.assets.open("format-7-vault.sqlite3").use { input ->
                File(folder, "vault.sqlite3").outputStream().use { output -> input.copyTo(output) }
            }
        }
        waitFor("locked")
        compose.onNodeWithTag("password").performTextInput(password)
        compose.onNodeWithTag("unlock").performClick()
        waitFor("item:Bank")

        // Single vault: switcher strip is hidden.
        assertEquals(0, compose.onAllNodesWithTag("vault-switcher").fetchSemanticsNodes().size)

        // Open Settings -> Vault workspaces -> Add vault ("Family", emerald).
        compose.onNodeWithTag("settings").performClick()
        waitFor("settings-add-vault")
        compose.onNodeWithTag("settings-add-vault").performScrollTo().performClick()
        waitFor("vault-name-input")
        compose.onNodeWithTag("vault-name-input").performTextInput("Family")
        compose.onNodeWithTag("vault-color:emerald").performClick()
        compose.onNodeWithTag("confirm-add-vault").performClick()

        // New slot becomes active on join screen and switcher strip appears.
        waitFor("vault-switcher")
        waitFor("invitation")
        val familySlotId = session.state.value.slots.first { it.slotId != BiometricUnlock.DEFAULT_SLOT_ID }.slotId

        // Switch back to Personal -> Settings -> rename Family -> remove it.
        compose.onNodeWithTag("vault-chip:default").performClick()
        waitFor("item:Bank")
        compose.onNodeWithTag("settings").performClick()
        waitFor("vault-setting:$familySlotId")
        compose.onNodeWithTag("vault-setting:$familySlotId").performScrollTo().performClick()
        waitFor("manage-vault-name")
        compose.onNodeWithTag("manage-vault-name").performTextClearance()
        compose.onNodeWithTag("manage-vault-name").performTextInput("Shared Family")
        compose.onNodeWithTag("save-vault-changes").performClick()
        waitUntilGone("manage-vault-name")
        assertTrue(session.state.value.slots.any { it.slotId == familySlotId && it.name == "Shared Family" })

        // Remove the second slot with explicit confirmation.
        compose.onNodeWithTag("vault-setting:$familySlotId").performScrollTo().performClick()
        waitFor("remove-vault")
        compose.onNodeWithTag("remove-vault").performClick()
        waitFor("confirm-remove-vault")
        compose.onNodeWithTag("confirm-remove-vault").performClick()
        waitUntilGone("vault-setting:$familySlotId")

        // Removal closes Settings and returns to the single remaining slot: switcher disappears.
        waitFor("item:Bank")
        assertEquals(0, compose.onAllNodesWithTag("vault-switcher").fetchSemanticsNodes().size)
    }
}
