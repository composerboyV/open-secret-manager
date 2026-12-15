// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import Darwin
import Foundation
import LocalAuthentication
import Security

/// Unlocking with Face ID or Touch ID: a 32-byte Argon2id-derived vault
/// wrapping key, kept in the keychain on this phone only under a versioned
/// prefix, readable after a biometric check, and lost when the enrolled faces
/// or fingers change. Legacy plaintext passwords written by earlier builds
/// continue to decode transparently so existing owners keep biometric unlock
/// without re-enrolling. The app and its AutoFill extension share the item
/// through their app group.
struct BiometricUnlock {
    static let defaultSlotId = "default"
    private static let service = "org.opensecretmanager.device-password"
    static let wrappingKeyPrefix = Data("wrapping-key-v1:".utf8)
    static let wrappingKeyLength = 32

    let slotId: String

    init(slotId: String = Self.defaultSlotId) {
        self.slotId = slotId
    }

    /// Secret decoded from the keychain payload after biometric verification.
    enum Secret: Equatable {
        /// 32-byte derived vault wrapping key (instant unlock, skips Argon2id).
        case wrappingKey(Data)
        /// Legacy plaintext password stored by builds prior to wrapping-key storage.
        case legacyPassword(String)
    }

    var accountName: String {
        slotId == Self.defaultSlotId ? "device" : "device-\(slotId)"
    }

    private var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: accountName,
            kSecAttrAccessGroup as String: DeviceFolder.appGroup,
        ]
    }

    /// Encodes a 32-byte derived wrapping key with the versioned prefix for
    /// keychain storage, or returns nil if `key` is not exactly 32 bytes.
    static func encodeWrappingKey(_ key: Data) -> Data? {
        guard key.count == wrappingKeyLength else { return nil }
        var payload = Data(capacity: wrappingKeyPrefix.count + wrappingKeyLength)
        payload.append(wrappingKeyPrefix)
        payload.append(key)
        return payload
    }

    /// Decodes a keychain payload into either a versioned 32-byte wrapping key
    /// or a legacy UTF-8 password, returning nil if the bytes are neither.
    static func decodePayload(_ data: Data) -> Secret? {
        if data.count == wrappingKeyPrefix.count + wrappingKeyLength,
           data.starts(with: wrappingKeyPrefix) {
            return .wrappingKey(Data(data.dropFirst(wrappingKeyPrefix.count)))
        }
        guard let password = String(data: data, encoding: .utf8), !password.isEmpty else {
            return nil
        }
        return .legacyPassword(password)
    }

    /// Overwrites a mutable byte buffer with zeros.
    static func zero(_ data: inout Data) {
        guard !data.isEmpty else { return }
        data.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress, raw.count > 0 else { return }
            _ = memset_s(base, raw.count, 0, raw.count)
        }
    }

    /// Whether the phone can check a face or a finger at all.
    var available: Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    /// "Face ID" or "Touch ID", as the phone has it.
    var name: String {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return context.biometryType == .faceID ? "Face ID" : "Touch ID"
    }

    /// Whether a wrapping key (or legacy password) is kept, without asking for
    /// a face or a finger.
    var enabled: Bool {
        let context = LAContext()
        context.interactionNotAllowed = true
        var lookup = query
        lookup[kSecUseAuthenticationContext as String] = context
        let status = SecItemCopyMatching(lookup as CFDictionary, nil)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    /// Keeps the 32-byte derived wrapping `key` behind a biometric check and
    /// zeroes `key` before returning. Returns false if `key` is not 32 bytes
    /// or the phone has no passcode.
    @discardableResult
    func keepWrappingKey(_ key: inout Data) -> Bool {
        defer { Self.zero(&key) }
        guard var payload = Self.encodeWrappingKey(key) else { return false }
        defer { Self.zero(&payload) }
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil
        ) else { return false }
        disable()
        var item = query
        item[kSecValueData as String] = payload
        item[kSecAttrAccessControl as String] = access
        return SecItemAdd(item as CFDictionary, nil) == errSecSuccess
    }

    /// What asking for the kept biometric secret came to.
    enum Outcome: Equatable {
        /// 32-byte derived vault wrapping key (fast unlock, skips Argon2id).
        case wrappingKey(Data)
        /// Legacy plaintext password stored by an earlier build.
        case legacyPassword(String)
        /// The owner cancelled, or chose to type the password.
        case cancelled
        /// Why it did not work, as the owner reads it.
        case failed(String)
    }

    /// The kept wrapping key (or legacy password), after the phone checked a
    /// face or a finger. Blocks while the phone asks: call it off the main thread.
    func read(reason: String) -> Outcome {
        // The check first, and the item read with the context that passed
        // it: a phone's keychain requires the check for the item anyway, but
        // the simulator's does not, and this way it is asked there too.
        let context = LAContext()
        let checked = DispatchSemaphore(value: 0)
        var failure: Error?
        var passed = false
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { success, error in
            passed = success
            failure = error
            checked.signal()
        }
        checked.wait()
        guard passed else {
            switch (failure as? LAError)?.code {
            // Turned away, the password chosen, or the screen left meanwhile.
            case .userCancel?, .userFallback?, .appCancel?, .systemCancel?, .notInteractive?: return .cancelled
            case .biometryLockout?: return .failed(L("%@ is locked after too many tries · use the password", name))
            case .biometryNotEnrolled?, .biometryNotAvailable?: return .failed(L("%@ is not set up on this phone · use the password", name))
            default: return .failed(failure?.localizedDescription ?? L("%@ did not unlock", name))
            }
        }
        var lookup = query
        lookup[kSecReturnData as String] = true
        lookup[kSecUseAuthenticationContext as String] = context
        var result: AnyObject?
        let status = SecItemCopyMatching(lookup as CFDictionary, &result)
        guard status == errSecSuccess, var data = result as? Data else {
            if status == errSecUserCanceled { return .cancelled }
            // The check passed but the item is gone or unusable, as when the
            // enrolled faces or fingers changed: forget it, so that the next
            // unlock is with the password.
            if status != errSecInteractionNotAllowed { disable() }
            return .failed(L("Unlock with the password once: the enrolled faces or fingers changed"))
        }
        result = nil
        defer { Self.zero(&data) }
        guard let secret = Self.decodePayload(data) else {
            disable()
            return .failed(L("Unlock with the password once: the enrolled faces or fingers changed"))
        }
        switch secret {
        case let .wrappingKey(key): return .wrappingKey(key)
        case let .legacyPassword(password): return .legacyPassword(password)
        }
    }

    /// What verifying the owner directly with Face ID or Touch ID came to
    /// (for passkey user verification, independent of whether a password is
    /// kept for unlock).
    enum VerificationOutcome {
        case verified
        case cancelled
        case fallback
        case unavailable
        case failed(String)
    }

    /// Verifies the owner with Face ID or Touch ID only (never the device
    /// passcode). Blocks while the system asks: call it off the main thread.
    func verify(reason: String) -> VerificationOutcome {
        let context = LAContext()
        context.localizedFallbackTitle = L("Use vault password")
        var canError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &canError) else {
            switch (canError as? LAError)?.code {
            case .biometryLockout?: return .failed(L("%@ is locked after too many tries · use the vault password", name))
            default: return .unavailable
            }
        }
        let checked = DispatchSemaphore(value: 0)
        var failure: Error?
        var passed = false
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { success, error in
            passed = success
            failure = error
            checked.signal()
        }
        checked.wait()
        if passed { return .verified }
        switch (failure as? LAError)?.code {
        case .userFallback?: return .fallback
        case .userCancel?, .appCancel?, .systemCancel?, .notInteractive?: return .cancelled
        case .biometryLockout?: return .failed(L("%@ is locked after too many tries · use the vault password", name))
        case .biometryNotEnrolled?, .biometryNotAvailable?: return .unavailable
        default: return .failed(failure?.localizedDescription ?? L("%@ did not verify", name))
        }
    }

    func disable() {
        SecItemDelete(query as CFDictionary)
    }
}

/// Single-use reference wrapper around a sensitive key buffer so Swift closure
/// captures do not retain extra copies and the bytes are always wiped even on
/// cancellation or early error.
final class BiometricKeyBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private var bytes: Data?

    init(_ data: Data) {
        self.bytes = data
    }

    func take() -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard let data = bytes else { return Data() }
        bytes = nil
        return data
    }

    func wipe() {
        lock.lock()
        var data = bytes
        bytes = nil
        lock.unlock()
        if var unwrapped = data {
            data = nil
            BiometricUnlock.zero(&unwrapped)
        }
    }

    deinit {
        wipe()
    }
}
