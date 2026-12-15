// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
package org.opensecretmanager.app

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/**
 * Opt-in HIBP k-Anonymity range fetcher for Android.
 *
 * - Never runs on its own or in the background.
 * - Sends only validated 5-character uppercase SHA-1 prefixes to
 *   `https://api.pwnedpasswords.com/range/{prefix}` with `Add-Padding: true`,
 *   redirects disabled, and a strict 256 KiB per-response byte cap.
 * - Zero Gradle dependencies (uses platform [HttpsURLConnection]).
 */
object BreachChecker {
    private const val RANGE_BASE_URL = "https://api.pwnedpasswords.com/range/"
    private const val MAX_RANGE_BYTES = 256 * 1024
    private const val TIMEOUT_MS = 10_000
    private const val MAX_CONCURRENCY = 4

    fun isValidPrefix(prefix: String): Boolean =
        prefix.length == 5 && prefix.all { it in '0'..'9' || it in 'A'..'F' }

    suspend fun fetchRanges(prefixes: List<String>): Map<String, String> = withContext(Dispatchers.IO) {
        val out = LinkedHashMap<String, String>(prefixes.size)
        for (chunk in prefixes.chunked(MAX_CONCURRENCY)) {
            val batch = coroutineScope {
                chunk.map { prefix ->
                    async { prefix to fetchSingleRange(prefix) }
                }.awaitAll()
            }
            for ((prefix, body) in batch) {
                out[prefix] = body
            }
        }
        out
    }

    private fun fetchSingleRange(prefix: String): String {
        if (!isValidPrefix(prefix)) {
            throw IllegalArgumentException("invalid SHA-1 prefix")
        }
        val conn = (URL("$RANGE_BASE_URL$prefix").openConnection() as? HttpsURLConnection)
            ?: throw IllegalStateException("HTTPS required")
        conn.instanceFollowRedirects = false
        conn.connectTimeout = TIMEOUT_MS
        conn.readTimeout = TIMEOUT_MS
        conn.requestMethod = "GET"
        conn.setRequestProperty("User-Agent", "open-secret-manager")
        conn.setRequestProperty("Add-Padding", "true")
        return try {
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("HIBP answered HTTP $code")
            }
            val declared = conn.contentLengthLong
            if (declared > MAX_RANGE_BYTES.toLong()) {
                throw IllegalStateException("HIBP returned more data than expected")
            }
            val bytes = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            conn.inputStream.use { input ->
                var total = 0
                while (true) {
                    val read = input.read(buf)
                    if (read <= 0) break
                    total += read
                    if (total > MAX_RANGE_BYTES) {
                        throw IllegalStateException("HIBP returned more data than expected")
                    }
                    bytes.write(buf, 0, read)
                }
            }
            bytes.toString(Charsets.UTF_8.name())
        } finally {
            conn.disconnect()
        }
    }
}
