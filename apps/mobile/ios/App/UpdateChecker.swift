// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import Foundation

/// Outcome of an opt-in 2-of-2 verified update check (ADR-0003).
struct UpdateCheckResult: Equatable, Sendable {
    let current: String
    let latest: String
    let available: Bool
    let releaseURL: String
    let publishedAt: String?
    let verified2of2: Bool
    let manifestKeyId: String?
    let rekorLogIndex: UInt64?
    let verificationNote: String?
}

/// Fail-closed transport and policy errors for opt-in update checks.
enum UpdateCheckError: Error, LocalizedError, Equatable {
    case invalidURL
    case nonHttpsURL
    case disallowedHost(String)
    case redirectDisallowed
    case tooManyRedirects
    case httpStatus(Int)
    case responseTooLarge(Int)
    case invalidResponse

    var errorDescription: String? {
        switch self {
        case .invalidURL, .invalidResponse:
            return L("Could not check for updates")
        case .nonHttpsURL:
            return L("Refused non-HTTPS URL")
        case .disallowedHost:
            return L("Refused redirect outside GitHub hosts")
        case .redirectDisallowed:
            return L("Refused redirect on GitHub API request")
        case .tooManyRedirects:
            return L("Too many redirects")
        case let .httpStatus(code):
            return L("GitHub answered HTTP %lld", Int64(code))
        case .responseTooLarge:
            return L("Response exceeded size limit")
        }
    }
}

/// Opt-in 2-of-2 verified update check for iOS (ADR-0003).
///
/// - Default OFF: never makes any network request unless the owner taps
///   "Check for updates" in Settings or explicitly enables the 24-hour
///   periodic check toggle.
/// - Zero external dependencies (uses Foundation `URLSession` with an ephemeral
///   configuration, strict HTTPS, disabled redirects on API calls, allowlisted
///   GitHub hosts on asset redirects, and bounded streaming reads).
/// - Delegates release-list parsing, monotonic semver comparison, canonical URL
///   construction, and 2-of-2 cryptographic verification (offline hybrid
///   Ed25519 + ML-DSA-65 + GitHub Actions Sigstore SLSA v1/Rekor) to
///   `osm-update-verify` via `osm-mobile` UniFFI.
/// - Never downloads or installs binaries: iOS builds are built from source
///   with Xcode, so opening a verified release hands off to Safari on GitHub.
enum UpdateChecker {
    static let periodicEnabledKey = "osm_updates.periodic_check_enabled"
    static let lastCheckKey = "osm_updates.last_check_epoch_s"
    static let checkIntervalSeconds: TimeInterval = 24 * 60 * 60

    static let releasesApiURL = URL(
        string: "https://api.github.com/repos/tksuns12/open-secret-manager/releases?per_page=20"
    )!
    static let maxApiBytes = 512 * 1024
    static let maxManifestBytes = 64 * 1024
    static let maxSigBytes = 16 * 1024
    static let maxSigstoreBytes = 256 * 1024
    static let maxRedirects = 2
    static let timeoutSeconds: TimeInterval = 10

    static let allowedApiHosts: Set<String> = [
        "api.github.com",
    ]
    static let allowedAssetHosts: Set<String> = [
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    ]

    static var currentVersion: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String)
            .flatMap { $0.isEmpty ? nil : $0 } ?? "0.5.1"
    }

    static func isPeriodicEnabled(defaults: UserDefaults = .standard) -> Bool {
        defaults.bool(forKey: periodicEnabledKey)
    }

    static func setPeriodicEnabled(_ enabled: Bool, defaults: UserDefaults = .standard) {
        defaults.set(enabled, forKey: periodicEnabledKey)
    }

    static func shouldRunPeriodicCheck(
        defaults: UserDefaults = .standard,
        now: Date = Date()
    ) -> Bool {
        guard isPeriodicEnabled(defaults: defaults) else { return false }
        let last = defaults.double(forKey: lastCheckKey)
        return last <= 0 || (now.timeIntervalSince1970 - last) >= checkIntervalSeconds
    }

    static func markChecked(defaults: UserDefaults = .standard, now: Date = Date()) {
        defaults.set(now.timeIntervalSince1970, forKey: lastCheckKey)
    }

    static func resetPreferences(defaults: UserDefaults = .standard) {
        defaults.removeObject(forKey: periodicEnabledKey)
        defaults.removeObject(forKey: lastCheckKey)
    }

    /// Validates that `url` uses HTTPS and an allowlisted GitHub host.
    static func validateURL(_ url: URL, allowAssetRedirects: Bool) throws {
        guard url.scheme?.lowercased() == "https" else {
            throw UpdateCheckError.nonHttpsURL
        }
        guard let host = url.host?.lowercased(), !host.isEmpty else {
            throw UpdateCheckError.invalidURL
        }
        let allowed = allowAssetRedirects ? allowedAssetHosts : allowedApiHosts
        guard allowed.contains(host) else {
            throw UpdateCheckError.disallowedHost(host)
        }
    }

    /// Validates a GitHub release page URL before handing off to Safari.
    static func validatedReleaseURL(_ raw: String) -> URL? {
        guard let url = URL(string: raw),
              url.scheme?.lowercased() == "https",
              url.host?.lowercased() == "github.com",
              url.path.hasPrefix("/tksuns12/open-secret-manager/releases/") else {
            return nil
        }
        return url
    }

    /// Appends `chunk` into `buffer` while enforcing `maxBytes` strictly.
    static func appendBounded(_ chunk: Data, to buffer: inout Data, maxBytes: Int) throws {
        guard maxBytes >= 0, buffer.count <= maxBytes, chunk.count <= maxBytes - buffer.count else {
            throw UpdateCheckError.responseTooLarge(maxBytes)
        }
        buffer.append(chunk)
    }

    static func checkForUpdates(currentVersion: String = UpdateChecker.currentVersion) async throws -> UpdateCheckResult {
        let apiBytes = try await fetchHttps(
            url: releasesApiURL,
            maxBytes: maxApiBytes,
            allowAssetRedirects: false,
            githubApiHeaders: true,
            userAgentVersion: currentVersion
        )
        let summary = try parseAndroidReleaseList(
            currentVersion: currentVersion,
            githubReleasesJson: apiBytes
        )
        if !summary.available {
            return UpdateCheckResult(
                current: summary.current,
                latest: summary.latest,
                available: false,
                releaseURL: summary.releaseUrl,
                publishedAt: summary.publishedAt,
                verified2of2: false,
                manifestKeyId: nil,
                rekorLogIndex: nil,
                verificationNote: nil
            )
        }

        if !summary.has2of2Assets {
            return UpdateCheckResult(
                current: summary.current,
                latest: summary.latest,
                available: true,
                releaseURL: summary.releaseUrl,
                publishedAt: summary.publishedAt,
                verified2of2: false,
                manifestKeyId: nil,
                rekorLogIndex: nil,
                verificationNote: L("This release does not include a 2-of-2 signed manifest yet; review the release on GitHub before rebuilding.")
            )
        }

        do {
            guard let manifestURL = URL(string: summary.manifestDownloadUrl),
                  let sigURL = URL(string: summary.manifestSigDownloadUrl),
                  let sigstoreURL = URL(string: summary.sigstoreDownloadUrl) else {
                throw UpdateCheckError.invalidURL
            }
            let manifestBytes = try await fetchHttps(
                url: manifestURL,
                maxBytes: maxManifestBytes,
                allowAssetRedirects: true,
                githubApiHeaders: false,
                userAgentVersion: currentVersion
            )
            let sigBytes = try await fetchHttps(
                url: sigURL,
                maxBytes: maxSigBytes,
                allowAssetRedirects: true,
                githubApiHeaders: false,
                userAgentVersion: currentVersion
            )
            let sigstoreBytes = try await fetchHttps(
                url: sigstoreURL,
                maxBytes: maxSigstoreBytes,
                allowAssetRedirects: true,
                githubApiHeaders: false,
                userAgentVersion: currentVersion
            )
            let verified = try verifyAndroidReleaseUpdate(
                currentVersion: currentVersion,
                manifestBytes: manifestBytes,
                manifestSigBytes: sigBytes,
                sigstoreBundleBytes: sigstoreBytes
            )
            return UpdateCheckResult(
                current: summary.current,
                latest: verified.version,
                available: true,
                releaseURL: verified.releaseUrl,
                publishedAt: summary.publishedAt,
                verified2of2: true,
                manifestKeyId: verified.manifestKeyId,
                rekorLogIndex: verified.rekorLogIndex,
                verificationNote: nil
            )
        } catch {
            let reason: String
            if let mobile = error as? MobileError {
                reason = describe(mobile)
            } else if let localized = (error as? LocalizedError)?.errorDescription, !localized.isEmpty {
                reason = localized
            } else {
                reason = L("2-of-2 update verification failed; review the release manually on GitHub.")
            }
            return UpdateCheckResult(
                current: summary.current,
                latest: summary.latest,
                available: true,
                releaseURL: summary.releaseUrl,
                publishedAt: summary.publishedAt,
                verified2of2: false,
                manifestKeyId: nil,
                rekorLogIndex: nil,
                verificationNote: reason
            )
        }
    }

    static func fetchHttps(
        url: URL,
        maxBytes: Int,
        allowAssetRedirects: Bool,
        githubApiHeaders: Bool,
        userAgentVersion: String
    ) async throws -> Data {
        var currentURL = url
        var hops = 0
        while true {
            try validateURL(currentURL, allowAssetRedirects: allowAssetRedirects)
            var request = URLRequest(url: currentURL)
            request.httpMethod = "GET"
            request.timeoutInterval = timeoutSeconds
            request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            request.setValue("open-secret-manager-ios/\(userAgentVersion)", forHTTPHeaderField: "User-Agent")
            if githubApiHeaders {
                request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
                request.setValue("2022-11-28", forHTTPHeaderField: "X-GitHub-Api-Version")
            }

            let (response, body) = try await performSingleRequest(request, maxBytes: maxBytes)
            let code = response.statusCode
            if [301, 302, 303, 307, 308].contains(code) {
                guard allowAssetRedirects else {
                    throw UpdateCheckError.redirectDisallowed
                }
                guard hops < maxRedirects else {
                    throw UpdateCheckError.tooManyRedirects
                }
                guard let location = response.value(forHTTPHeaderField: "Location"),
                      let nextURL = URL(string: location, relativeTo: currentURL)?.absoluteURL else {
                    throw UpdateCheckError.invalidURL
                }
                currentURL = nextURL
                hops += 1
                continue
            }
            guard (200...299).contains(code) else {
                throw UpdateCheckError.httpStatus(code)
            }
            return body
        }
    }

    private static func performSingleRequest(
        _ request: URLRequest,
        maxBytes: Int
    ) async throws -> (HTTPURLResponse, Data) {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.timeoutIntervalForRequest = timeoutSeconds
        config.timeoutIntervalForResource = timeoutSeconds

        let collector = BoundedFetchDelegate(maxBytes: maxBytes)
        let session = URLSession(configuration: config, delegate: collector, delegateQueue: nil)
        let task = session.dataTask(with: request)

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                collector.start(task: task, session: session, continuation: continuation)
            }
        } onCancel: {
            task.cancel()
        }
    }
}

/// Streams a single HTTP response with redirects disabled and a hard byte cap,
/// failing closed and cancelling the task immediately if the limit is exceeded.
private final class BoundedFetchDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let maxBytes: Int
    private let lock = NSLock()
    private var response: HTTPURLResponse?
    private var buffer = Data()
    private var overflowError: Error?
    private var continuation: CheckedContinuation<(HTTPURLResponse, Data), Error>?
    private var session: URLSession?

    init(maxBytes: Int) {
        self.maxBytes = maxBytes
    }

    func start(
        task: URLSessionDataTask,
        session: URLSession,
        continuation: CheckedContinuation<(HTTPURLResponse, Data), Error>
    ) {
        lock.lock()
        self.session = session
        self.continuation = continuation
        lock.unlock()
        task.resume()
    }

    private func finish(with result: Result<(HTTPURLResponse, Data), Error>) {
        lock.lock()
        let cont = continuation
        continuation = nil
        let activeSession = session
        session = nil
        lock.unlock()
        activeSession?.finishTasksAndInvalidate()
        cont?.resume(with: result)
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        // Never follow redirects automatically; return the 3xx response to the caller.
        lock.lock()
        self.response = response
        lock.unlock()
        completionHandler(nil)
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        guard let http = response as? HTTPURLResponse else {
            lock.lock()
            overflowError = UpdateCheckError.invalidResponse
            lock.unlock()
            completionHandler(.cancel)
            return
        }
        if http.expectedContentLength > Int64(maxBytes) {
            lock.lock()
            overflowError = UpdateCheckError.responseTooLarge(maxBytes)
            lock.unlock()
            completionHandler(.cancel)
            return
        }
        lock.lock()
        self.response = http
        if http.expectedContentLength > 0 {
            buffer.reserveCapacity(min(Int(http.expectedContentLength), maxBytes))
        }
        lock.unlock()
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        if overflowError != nil {
            lock.unlock()
            dataTask.cancel()
            return
        }
        do {
            try UpdateChecker.appendBounded(data, to: &buffer, maxBytes: maxBytes)
            lock.unlock()
        } catch {
            overflowError = error
            buffer.removeAll(keepingCapacity: false)
            lock.unlock()
            dataTask.cancel()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock()
        let err = overflowError
        let http = response ?? (task.response as? HTTPURLResponse)
        let data = buffer
        lock.unlock()

        if let err {
            finish(with: .failure(err))
            return
        }
        if let error {
            // When `willPerformHTTPRedirection` passes `nil`, URLSession completes
            // without error and provides the 3xx response; any actual error fails closed.
            finish(with: .failure(error))
            return
        }
        guard let http else {
            finish(with: .failure(UpdateCheckError.invalidResponse))
            return
        }
        finish(with: .success((http, data)))
    }
}

/// Opt-in HIBP k-Anonymity range fetcher for iOS.
///
/// - Default OFF: runs only when the owner taps "Breached password check" in
///   Settings and confirms the privacy disclosure.
/// - Sends only validated 5-character uppercase SHA-1 prefixes to
///   `https://api.pwnedpasswords.com/range/{prefix}` with `Add-Padding: true`,
///   redirects disabled, ephemeral URLSession, and a 256 KiB per-response cap.
enum BreachChecker {
    static let rangeBaseURL = "https://api.pwnedpasswords.com/range/"
    static let maxRangeBytes = 256 * 1024
    static let timeoutSeconds: TimeInterval = 10
    static let maxConcurrency = 4

    static func isValidPrefix(_ prefix: String) -> Bool {
        guard prefix.utf8.count == 5 else { return false }
        return prefix.utf8.allSatisfy { b in
            (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x46)
        }
    }

    static func fetchRanges(prefixes: [String]) async throws -> [String: String] {
        var out: [String: String] = [:]
        out.reserveCapacity(prefixes.count)
        var index = 0
        while index < prefixes.count {
            let end = min(index + maxConcurrency, prefixes.count)
            let batch = Array(prefixes[index..<end])
            index = end
            try await withThrowingTaskGroup(of: (String, String).self) { group in
                for prefix in batch {
                    group.addTask {
                        let body = try await fetchSingleRange(prefix: prefix)
                        return (prefix, body)
                    }
                }
                for try await (prefix, body) in group {
                    out[prefix] = body
                }
            }
        }
        return out
    }

    private static func fetchSingleRange(prefix: String) async throws -> String {
        guard isValidPrefix(prefix), let url = URL(string: "\(rangeBaseURL)\(prefix)") else {
            throw UpdateCheckError.invalidURL
        }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeoutSeconds
        config.timeoutIntervalForResource = timeoutSeconds
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false

        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeoutSeconds)
        request.httpMethod = "GET"
        request.setValue("open-secret-manager", forHTTPHeaderField: "User-Agent")
        request.setValue("true", forHTTPHeaderField: "Add-Padding")

        let collector = BoundedFetchDelegate(maxBytes: maxRangeBytes)
        let session = URLSession(configuration: config, delegate: collector, delegateQueue: nil)
        let task = session.dataTask(with: request)

        let (http, data) = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                collector.start(task: task, session: session, continuation: continuation)
            }
        } onCancel: {
            task.cancel()
        }

        if (300...399).contains(http.statusCode) {
            throw UpdateCheckError.redirectDisallowed
        }
        guard (200...299).contains(http.statusCode) else {
            throw UpdateCheckError.httpStatus(http.statusCode)
        }
        guard let body = String(data: data, encoding: .utf8) else {
            throw UpdateCheckError.invalidResponse
        }
        return body
    }
}
