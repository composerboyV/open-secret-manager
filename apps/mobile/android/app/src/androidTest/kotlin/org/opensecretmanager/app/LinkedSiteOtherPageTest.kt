// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app

import android.app.UiAutomation
import android.graphics.Bitmap
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.Configurator
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.UiObject2
import androidx.test.uiautomator.Until
import java.io.File
import org.junit.After
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestName
import org.junit.runner.RunWith
import org.opensecretmanager.app.autofill.LinkedSites
import org.opensecretmanager.app.autofill.PendingSave
import org.opensecretmanager.app.autofill.Requester

/**
 * The logins of a site that says an app is its own are suggested on that
 * app's own screens, not on a page the app shows that says it is another
 * site. The set-up and helpers are AutofillTest's, copied because they are
 * private there.
 */
@RunWith(AndroidJUnit4::class)
class LinkedSiteOtherPageTest {
    init {
        Configurator.getInstance().uiAutomationFlags = UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES
    }

    private val password = "fixture password, not a secret"
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val session = (context.applicationContext as VaultApp).session
    private val device = UiDevice.getInstance(instrumentation)
    private var previousService: String? = null
    private val animationScales = listOf("window_animation_scale", "transition_animation_scale", "animator_duration_scale")
    private var previousScales = emptyList<String>()
    private val keyboard = Keyboard(::shell)

    @get:Rule
    val test = TestName()

    /** The same connection as the [device]'s: another set of flags would replace it. */
    private val automation: UiAutomation
        get() = instrumentation.getUiAutomation(UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES)

    private fun shell(command: String): String =
        ParcelFileDescriptor.AutoCloseInputStream(automation.executeShellCommand(command))
            .bufferedReader().use { it.readText() }

    @Before
    fun withTheServiceAndTheFrozenVault() {
        previousService = shell("settings get secure autofill_service").trim()
            .takeIf { it.isNotEmpty() && it != "null" && !it.startsWith("${context.packageName}/") }
        shell("settings put secure autofill_service ${context.packageName}/.autofill.VaultAutofillService")
        previousScales = animationScales.map { shell("settings get global $it").trim() }
        animationScales.forEach { shell("settings put global $it 0") }
        keyboard.use("PlainKeyboard")
        context.getSharedPreferences("app-logins", 0).edit().clear().commit()
        Requester.trustedForTests.clear()
        forgetLinks()
        PendingSave.forgetForTests()
        StayUnlocked.millisForTests = 0L
        StayUnlocked.lockScreenForTests = null
        session.reopenForTests { folder ->
            BiometricUnlock(context).disable()
            instrumentation.context.assets.open("format-7-vault.sqlite3").use { input ->
                File(folder, "vault.sqlite3").outputStream().use { output -> input.copyTo(output) }
            }
        }
    }

    @After
    fun putTheServiceBack() {
        Requester.trustedForTests.clear()
        forgetLinks()
        PendingSave.forgetForTests()
        StayUnlocked.millisForTests = null
        StayUnlocked.lockScreenForTests = null
        shell("am force-stop $FIXTURE")
        keyboard.putBack()
        shell(previousService?.let { "settings put secure autofill_service $it" } ?: "settings delete secure autofill_service")
        animationScales.zip(previousScales).forEach { (name, scale) ->
            shell(if (scale.isEmpty() || scale == "null") "settings delete global $name" else "settings put global $name $scale")
        }
        Configurator.getInstance().uiAutomationFlags = 0
    }

    /** No site says the stand-in is its own, and the owner set it to open no site's links. */
    private fun forgetLinks() {
        shell("pm set-app-links --package $FIXTURE 0 all")
        shell("pm set-app-links-user-selection --user cur --package $FIXTURE false all")
    }

    /** Fails with [message], leaving what the screen shows, its window tree, and the message in [FAILURES]. */
    private fun fail(message: String): Nothing {
        val folder = context.getExternalFilesDir("failures")!!
        val name = "${test.methodName}-${System.currentTimeMillis()}"
        runCatching {
            File(folder, "$name.png").outputStream().use { output ->
                automation.takeScreenshot()?.compress(Bitmap.CompressFormat.PNG, 100, output)
            }
        }
        runCatching { File(folder, "$name.xml").outputStream().use { device.dumpWindowHierarchy(it) } }
        File(folder, "$name.txt").writeText("$message\n")
        shell("mkdir -p $FAILURES")
        shell("cp ${folder.path}/$name.png ${folder.path}/$name.xml ${folder.path}/$name.txt $FAILURES/")
        throw AssertionError(message)
    }

    private fun find(selector: BySelector, timeout: Long = 15_000): UiObject2 =
        device.wait(Until.findObject(selector), timeout) ?: fail("nothing matches $selector")

    private fun mine(tag: String) = By.res(tag).pkg(context.packageName)

    private fun waitUntil(what: String, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + 15_000
        while (!condition() && System.currentTimeMillis() < deadline) Thread.sleep(100)
        if (!condition()) fail("waited for $what")
    }

    /** As AutofillTest's: opens the stand-in's form, chooses "unlock to fill" under its field, and unlocks. */
    private fun askToFill(activity: String, origin: String? = null, field: String = "username", extras: String = "") {
        openAndFind(OFFER, activity, origin, field, extras).click()
        find(mine("password"), 60_000)
        find(mine("password")).text = password
        find(mine("unlock")).click()
        find(mine("asker"))
    }

    /** As AutofillTest's: opens the stand-in's form, taps its field, and finds [entry] in the system's list. */
    private fun openAndFind(entry: BySelector, activity: String, origin: String? = null, field: String = "username", extras: String = ""): UiObject2 {
        device.wakeUp()
        shell("am start -W -S -n $FIXTURE/.$activity" + (origin?.let { " --es origin $it" } ?: "") + extras)
        val form = if (origin == null) By.res(FIXTURE, field) else By.clazz("android.widget.EditText").pkg(FIXTURE)
        find(form, 30_000).click()
        return device.wait(Until.findObject(entry), 30_000) ?: run {
            find(form).click()
            find(entry, 30_000)
        }
    }

    private fun assertLockedAgain() {
        val deadline = System.currentTimeMillis() + 15_000
        while (session.state.value.screen != Screen.LOCKED && System.currentTimeMillis() < deadline) Thread.sleep(100)
        if (session.state.value.screen != Screen.LOCKED) fail("not locked again: ${session.state.value.screen}")
    }

    /**
     * Android verified example.test as the stand-in's own site, and the vault
     * has Mail, saved for https://mail.example.test. The stand-in, which is no
     * trusted browser, shows in its web view a page that says it is
     * shop.elsewhere.test. The fill screen names the app and the domain it
     * claims, and it does not suggest Mail as the login of "a site that names
     * the app as its app".
     */
    @Test
    fun anotherSitesPageInTheAppsWebViewIsNotSuggestedTheLoginsOfTheAppsOwnSite() {
        assumeTrue("app links are verified for each site from Android 12 on", Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
        shell("pm set-app-links --package $FIXTURE 2 example.test")
        waitUntil("Android to report example.test as verified for the stand-in") {
            "example.test" in LinkedSites.of(context, FIXTURE)
        }

        askToFill("WebLoginActivity", "https://shop.elsewhere.test")
        // The app, which says it shows another site.
        // Read again until it holds: the screen is drawn again as the offer arrives.
        waitUntil("the screen to name the domain the app claims") {
            device.findObject(mine("claimed"))?.let { runCatching { it.text }.getOrNull() }
                .orEmpty().contains("shop.elsewhere.test")
        }
        // The offer has been read and shown: this button comes with it.
        find(mine("choose-another"))
        val linked = device.wait(Until.hasObject(mine("linked")), 3_000) == true
        val mail = device.findObject(mine("fill:Mail")) != null
        if (linked || mail) {
            fail(
                "a page that says it is shop.elsewhere.test was suggested the logins of the app's verified " +
                    "site example.test (linked heading: $linked, Mail offered: $mail)",
            )
        }
        find(mine("cancel")).click()
        assertLockedAgain()
    }

    /**
     * The same app showing a page of its own site, one under the domain
     * Android verified: that page is still suggested the site's login.
     */
    @Test
    fun aPageOfTheAppsOwnSiteInItsWebViewIsStillSuggestedItsLogins() {
        assumeTrue("app links are verified for each site from Android 12 on", Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
        shell("pm set-app-links --package $FIXTURE 2 example.test")
        waitUntil("Android to report example.test as verified for the stand-in") {
            "example.test" in LinkedSites.of(context, FIXTURE)
        }

        askToFill("WebLoginActivity", "https://mail.example.test")
        find(mine("linked"))
        find(mine("fill:Mail"))
        find(mine("cancel")).click()
        assertLockedAgain()
    }

    private companion object {
        const val FIXTURE = "org.opensecretmanager.loginfixture"

        /** The service's offer under a field, to unlock and fill it. */
        val OFFER: BySelector = By.text("Open Secret Manager · unlock to fill")

        /** Where a failed wait leaves what it saw, on the device. */
        const val FAILURES = "/data/local/tmp/osm-failures"
    }
}
