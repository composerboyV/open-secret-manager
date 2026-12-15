// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import AuthenticationServices
import Foundation

/// Who asks for a login, as the system tells the AutoFill extension. The
/// system names a web page by its address, and an app by the web domains
/// Apple verified the app is associated with or, from iOS 26.2, by its App
/// ID; before that an app with no associated domain is named by nothing.
enum FillRequester: Equatable {
    /// A page, or an app, of these origins (`https://host[:port]`).
    case origins([String])
    /// An app the system names by its App ID.
    case app(id: String, name: String)
    /// An address that is not an https origin this extension can read: one
    /// over http, one with a user name, one with no host or a host it
    /// refuses, or one it cannot read at all. Nothing is filled, whatever
    /// else the request names.
    case refused(String)
    /// Nothing named: the owner chooses a login, warned.
    case unnamed

    private static func normalizedHost(_ raw: String?) -> String? {
        guard let raw, !raw.isEmpty else { return nil }
        let host = raw.lowercased()
        if host.contains("*") || host.contains("/") || host.contains("@") || host.contains("%")
            || host.rangeOfCharacter(from: .whitespacesAndNewlines) != nil {
            return nil
        }
        if host.hasPrefix("[") || host.hasSuffix("]") {
            guard host.hasPrefix("[") && host.hasSuffix("]") && host.count > 2 else { return nil }
            return host
        }
        if host.contains(":") { return nil }
        return host
    }

    init(_ identifiers: [ASCredentialServiceIdentifier]) {
        var origins: [String] = []
        var app: (id: String, name: String)?
        var refused: String?
        for identifier in identifiers {
            switch identifier.type {
            case .domain:
                let raw = identifier.identifier.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !raw.isEmpty,
                      !raw.contains("*"), !raw.contains("/"), !raw.contains("@"),
                      !raw.contains(":"), !raw.contains("?"), !raw.contains("#"),
                      raw.rangeOfCharacter(from: .whitespacesAndNewlines) == nil,
                      let components = URLComponents(string: "https://\(raw)"),
                      components.user == nil, components.password == nil,
                      let host = Self.normalizedHost(components.encodedHost)
                else { continue }
                origins.append("https://\(host)")
            case .URL:
                // An address that is there but not an https origin read in
                // full is refused, never taken for no address: that would
                // offer the page every login.
                // Read as a browser writes it: one left unencoded where
                // RFC 3986 asks for it, as `|` in a query, is still read.
                guard let url = URL(string: identifier.identifier),
                      let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
                      components.scheme?.lowercased() == "https",
                      components.user == nil, components.password == nil,
                      let host = Self.normalizedHost(components.encodedHost)
                else {
                    refused = refused ?? identifier.identifier
                    continue
                }
                if let port = components.port, port != 443 {
                    origins.append("https://\(host):\(port)")
                } else {
                    origins.append("https://\(host)")
                }
            default:
                if #available(iOS 26.2, *), identifier.type == .app {
                    // A save request names the app `app://<App ID>`: one key
                    // for the app, whichever request names it.
                    var id = identifier.identifier
                    if id.hasPrefix("app://") { id.removeFirst("app://".count) }
                    app = (id, identifier.displayName ?? id)
                }
            }
        }
        var seen = Set<String>()
        origins = origins.filter { seen.insert($0).inserted }
        if let refused {
            self = .refused(refused)
        } else if !origins.isEmpty {
            self = .origins(origins)
        } else if let app {
            self = .app(id: app.id, name: app.name)
        } else {
            self = .unnamed
        }
    }
}

extension FillRequester {
    /// Who asks, as the vault decides what it is offered, filled, and saved
    /// into: an app by its App ID, which the vault keeps the logins the
    /// owner chose for it by. None for an address refused, which is filled
    /// nothing.
    var asked: Requester? {
        switch self {
        case let .origins(origins): return .page(origins: origins)
        case let .app(id, _): return .app(key: id, linkedDomains: [])
        case .unnamed: return .unnamed
        case .refused: return nil
        }
    }
}

/// Where builds before the vault kept them, the extension held the logins
/// the owner chose for each app: in the shared user defaults, by App ID,
/// the key the vault keeps them by now. They move into the device once, as
/// the app or the extension opens it, and are then gone from there.
enum EarlierAppLogins {
    private static let key = "app-logins"

    static func move(into device: Device) {
        guard let defaults = UserDefaults(suiteName: DeviceFolder.appGroup),
              let earlier = defaults.dictionary(forKey: key) else { return }
        let chosen = earlier.compactMapValues { $0 as? [String] }
        // Only once the device has them: a failure leaves them for the next open.
        if !chosen.isEmpty, (try? device.importAppChoices(chosen: chosen)) == nil { return }
        defaults.removeObject(forKey: key)
    }
}
