// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app

import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.lifecycle.Lifecycle
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * A vault that becomes unlocked while the app is away from the screen, as a
 * join that finishes after the owner left the app leaves it, is held to the
 * rule for leaving the screen from then: it locks at once with "At once"
 * chosen, and otherwise once the time chosen has passed. The join itself
 * needs a computer to join (JoinDesktopTest); here the vault is unlocked
 * through the session with no screen of the app started, which is what a
 * finishing join does. The set-up is AppTest's.
 */
@OptIn(ExperimentalTestApi::class)
@RunWith(AndroidJUnit4::class)
class OffScreenUnlockLockTest {
    @get:Rule
    val compose = createAndroidComposeRule<MainActivity>()

    private val password = "fixture password, not a secret"
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val session = (instrumentation.targetContext.applicationContext as VaultApp).session

    private fun withTheFrozenVault() = session.reopenForTests { folder ->
        BiometricUnlock(instrumentation.targetContext).disable()
        instrumentation.context.assets.open("format-7-vault.sqlite3").use { input ->
            File(folder, "vault.sqlite3").outputStream().use { output -> input.copyTo(output) }
        }
    }

    @Before
    fun lockingAtOnce() {
        StayUnlocked.millisForTests = 0L
        StayUnlocked.lockScreenForTests = null
    }

    @After
    fun lockingAsChosen() {
        StayUnlocked.millisForTests = null
        StayUnlocked.lockScreenForTests = null
        // Not left unlocked for the next test, whatever this one found.
        session.lock()
    }

    /** Waits up to [millis] for the session to show [screen]; whether it did. */
    private fun becomes(screen: Screen, millis: Long): Boolean {
        val deadline = System.currentTimeMillis() + millis
        while (session.state.value.screen != screen && System.currentTimeMillis() < deadline) Thread.sleep(200)
        return session.state.value.screen == screen
    }

    @Test
    fun aVaultUnlockedWhileTheAppIsAwayWithAtOnceChosenLocksAtOnce() {
        withTheFrozenVault()
        compose.waitUntilAtLeastOneExists(hasTestTag("locked"), 30_000)
        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        val locksBefore = session.state.value.locks
        val backgrounded = System.currentTimeMillis() + 15_000
        while (session.state.value.locks == locksBefore && System.currentTimeMillis() < backgrounded) Thread.sleep(100)

        // Unlocked with no screen of the app started: the unlock takes, and
        // locks again at once.
        val unlocksBefore = session.state.value.locks
        instrumentation.runOnMainSync { session.unlock(password) }
        val deadline = System.currentTimeMillis() + 30_000
        while (session.state.value.locks == unlocksBefore && System.currentTimeMillis() < deadline) Thread.sleep(100)
        assertTrue("the unlock was not locked again", session.state.value.locks > unlocksBefore)
        assertTrue("still ${session.state.value.screen}", becomes(Screen.LOCKED, 5_000))
    }

    @Test
    fun aVaultUnlockedWhileTheAppIsAwayLocksOnceTheTimeChosenHasPassed() {
        withTheFrozenVault()
        compose.waitUntilAtLeastOneExists(hasTestTag("locked"), 30_000)
        val stay = 2_000L
        StayUnlocked.millisForTests = stay

        // The app leaves the screen while the vault is not unlocked, as it is
        // while a join waits for the other devices.
        val locksBefore = session.state.value.locks
        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        // onBackground (some 700 ms after the stop) and its own call have run
        // before the unlock is asked for. At HEAD that call locks the locked
        // vault again, which VaultSession.lockVault counts. A build whose call
        // does not lock it is given the whole 15 s.
        val backgrounded = System.currentTimeMillis() + 15_000
        while (session.state.value.locks == locksBefore && System.currentTimeMillis() < backgrounded) Thread.sleep(100)
        assertEquals(Screen.LOCKED, session.state.value.screen)

        // The vault becomes unlocked with no screen of the app started, as a
        // finishing join leaves it.
        instrumentation.runOnMainSync { session.unlock(password) }
        compose.waitUntil(30_000) { session.state.value.screen == Screen.UNLOCKED }
        val unlockedAt = System.currentTimeMillis()

        // Well past the time chosen, the app still away: locked by its timer...
        if (becomes(Screen.LOCKED, stay + 8_000)) return
        // ...or, at the latest, by the clock check that the screen turning on makes.
        instrumentation.runOnMainSync { session.onScreenOn() }
        if (becomes(Screen.LOCKED, 5_000)) return
        val after = (System.currentTimeMillis() - unlockedAt) / 1000
        throw AssertionError(
            "unlocked while the app was away from the screen, the vault was still ${session.state.value.screen} " +
                "$after s later, with $stay ms chosen",
        )
    }
}
