// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app

import android.content.Context
import android.content.Intent
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.opensecretmanager.vault.parseAndroidReleaseList
import org.opensecretmanager.vault.verifyAndroidReleaseUpdate
import java.io.ByteArrayOutputStream
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/**
 * Opt-in 2-of-2 verified update check for Android (ADR-0003).
 *
 * - Never runs on its own unless the owner explicitly enables periodic checks
 *   in Settings (default OFF, aligned with PRIVACY.md and F-Droid Inclusion Policy).
 * - Adds zero Gradle dependencies (uses platform [HttpsURLConnection]) and zero
 *   APK installation permissions (never requests `REQUEST_INSTALL_PACKAGES`),
 *   preserving single-APK reproducible parity with F-Droid.
 * - Delegates all JSON parsing, semver comparison, canonical URL construction,
 *   and 2-of-2 cryptographic verification (offline hybrid Ed25519 + ML-DSA-65
 *   plus GitHub Actions Sigstore SLSA v1/Rekor) to `osm-update-verify` via
 *   `osm-mobile` UniFFI.
 */
object UpdateChecker {
    private const val PREFS_NAME = "osm_updates"
    private const val KEY_PERIODIC_ENABLED = "periodic_check_enabled"
    private const val KEY_LAST_CHECK_MS = "last_check_ms"
    private const val CHECK_INTERVAL_MS = 24L * 60L * 60L * 1000L

    private const val RELEASES_API_URL =
        "https://api.github.com/repos/tksuns12/open-secret-manager/releases?per_page=20"
    private const val MAX_API_BYTES = 512 * 1024
    private const val MAX_MANIFEST_BYTES = 64 * 1024
    private const val MAX_SIG_BYTES = 16 * 1024
    private const val MAX_SIGSTORE_BYTES = 256 * 1024
    private const val MAX_REDIRECTS = 2
    private const val TIMEOUT_MS = 10_000

    private val ALLOWED_ASSET_HOSTS = setOf(
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    )

    const val FDROID_URL = "https://f-droid.org/packages/org.opensecretmanager.app/"
    const val OBTAINIUM_DEEP_LINK =
        "obtainium://add/https://github.com/tksuns12/open-secret-manager"
    const val OBTAINIUM_FALLBACK_URL = "https://obtainium.imranr.dev/"
    const val PINNED_CERT_DISPLAY =
        "17:26:C7:48:A0:13:35:9D:39:E8:81:18:23:05:19:F0:86:8A:E8:05:EC:1F:9D:86:E2:8C:B5:D5:47:0F:B9:E2"

    fun isPeriodicEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_PERIODIC_ENABLED, false)

    fun setPeriodicEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_PERIODIC_ENABLED, enabled)
            .apply()
    }

    fun shouldRunPeriodicCheck(context: Context, nowMs: Long = System.currentTimeMillis()): Boolean {
        if (!isPeriodicEnabled(context)) return false
        val last = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getLong(KEY_LAST_CHECK_MS, 0L)
        return last <= 0L || (nowMs - last) >= CHECK_INTERVAL_MS
    }

    fun markChecked(context: Context, nowMs: Long = System.currentTimeMillis()) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putLong(KEY_LAST_CHECK_MS, nowMs)
            .apply()
    }

    suspend fun checkForUpdates(currentVersion: String): AndroidUpdateResult =
        withContext(Dispatchers.IO) {
            val apiBytes = fetchHttps(
                url = RELEASES_API_URL,
                maxBytes = MAX_API_BYTES,
                allowAssetRedirects = false,
                githubApiHeaders = true,
            )
            val summary = parseAndroidReleaseList(currentVersion, apiBytes)
            if (!summary.available) {
                return@withContext AndroidUpdateResult(
                    current = summary.current,
                    latest = summary.latest,
                    available = false,
                    releaseUrl = summary.releaseUrl,
                    publishedAt = summary.publishedAt,
                    verified2of2 = false,
                    apkName = null,
                    apkSha256 = null,
                    signingCertSha256 = PINNED_CERT_DISPLAY,
                    manifestKeyId = null,
                    rekorLogIndex = null,
                    verificationNote = null,
                )
            }

            if (!summary.has2of2Assets) {
                return@withContext AndroidUpdateResult(
                    current = summary.current,
                    latest = summary.latest,
                    available = true,
                    releaseUrl = summary.releaseUrl,
                    publishedAt = summary.publishedAt,
                    verified2of2 = false,
                    apkName = null,
                    apkSha256 = null,
                    signingCertSha256 = PINNED_CERT_DISPLAY,
                    manifestKeyId = null,
                    rekorLogIndex = null,
                    verificationNote = "This release does not include a 2-of-2 signed manifest yet; update via F-Droid, Obtainium, or verify checksums manually on GitHub.",
                )
            }

            try {
                val manifestBytes = fetchHttps(
                    url = summary.manifestDownloadUrl,
                    maxBytes = MAX_MANIFEST_BYTES,
                    allowAssetRedirects = true,
                    githubApiHeaders = false,
                )
                val sigBytes = fetchHttps(
                    url = summary.manifestSigDownloadUrl,
                    maxBytes = MAX_SIG_BYTES,
                    allowAssetRedirects = true,
                    githubApiHeaders = false,
                )
                val sigstoreBytes = fetchHttps(
                    url = summary.sigstoreDownloadUrl,
                    maxBytes = MAX_SIGSTORE_BYTES,
                    allowAssetRedirects = true,
                    githubApiHeaders = false,
                )
                val verified = verifyAndroidReleaseUpdate(
                    currentVersion = currentVersion,
                    manifestBytes = manifestBytes,
                    manifestSigBytes = sigBytes,
                    sigstoreBundleBytes = sigstoreBytes,
                )
                AndroidUpdateResult(
                    current = summary.current,
                    latest = verified.version,
                    available = true,
                    releaseUrl = verified.releaseUrl,
                    publishedAt = summary.publishedAt,
                    verified2of2 = true,
                    apkName = verified.apkName,
                    apkSha256 = verified.apkSha256,
                    signingCertSha256 = PINNED_CERT_DISPLAY,
                    manifestKeyId = verified.manifestKeyId,
                    rekorLogIndex = verified.rekorLogIndex.toLong(),
                    verificationNote = null,
                )
            } catch (error: Exception) {
                AndroidUpdateResult(
                    current = summary.current,
                    latest = summary.latest,
                    available = true,
                    releaseUrl = summary.releaseUrl,
                    publishedAt = summary.publishedAt,
                    verified2of2 = false,
                    apkName = null,
                    apkSha256 = null,
                    signingCertSha256 = PINNED_CERT_DISPLAY,
                    manifestKeyId = null,
                    rekorLogIndex = null,
                    verificationNote = error.message
                        ?: "2-of-2 update verification failed; update via F-Droid or verify manually on GitHub.",
                )
            }
        }

    fun openExternalUrl(context: Context, url: String, fallbackUrl: String? = null) {
        try {
            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (_: Exception) {
            if (fallbackUrl != null) {
                runCatching {
                    context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(fallbackUrl)))
                }
            }
        }
    }

    private fun fetchHttps(
        url: String,
        maxBytes: Int,
        allowAssetRedirects: Boolean,
        githubApiHeaders: Boolean,
    ): ByteArray {
        var currentUrl = url
        var hops = 0
        while (true) {
            val parsed = URL(currentUrl)
            require(parsed.protocol == "https") { "Refused non-HTTPS URL" }
            if (allowAssetRedirects) {
                require(parsed.host in ALLOWED_ASSET_HOSTS) { "Refused redirect outside GitHub hosts" }
            }
            val conn = (parsed.openConnection() as HttpsURLConnection).apply {
                instanceFollowRedirects = false
                connectTimeout = TIMEOUT_MS
                readTimeout = TIMEOUT_MS
                requestMethod = "GET"
                setRequestProperty("User-Agent", "open-secret-manager-android/${BuildConfig.VERSION_NAME}")
                if (githubApiHeaders) {
                    setRequestProperty("Accept", "application/vnd.github+json")
                    setRequestProperty("X-GitHub-Api-Version", "2022-11-28")
                }
            }
            try {
                val code = conn.responseCode
                if (allowAssetRedirects && code in listOf(301, 302, 303, 307, 308)) {
                    require(hops < MAX_REDIRECTS) { "Too many redirects" }
                    val location = conn.getHeaderField("Location")
                        ?: error("Missing redirect location")
                    currentUrl = location
                    hops += 1
                    continue
                }
                require(code in 200..299) { "GitHub answered HTTP $code" }
                val declared = conn.contentLengthLong
                require(declared <= maxBytes.toLong()) { "Response exceeded size limit" }
                val out = ByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                conn.inputStream.use { stream ->
                    while (true) {
                        val read = stream.read(buf)
                        if (read <= 0) break
                        require(out.size() + read <= maxBytes) { "Response exceeded size limit" }
                        out.write(buf, 0, read)
                    }
                }
                return out.toByteArray()
            } finally {
                conn.disconnect()
            }
        }
    }
}

data class AndroidUpdateResult(
    val current: String,
    val latest: String,
    val available: Boolean,
    val releaseUrl: String,
    val publishedAt: String?,
    val verified2of2: Boolean,
    val apkName: String?,
    val apkSha256: String?,
    val signingCertSha256: String,
    val manifestKeyId: String?,
    val rekorLogIndex: Long?,
    val verificationNote: String?,
)
