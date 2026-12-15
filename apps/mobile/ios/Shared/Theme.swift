// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import SwiftUI
import UIKit

// Unified Open Secret Manager warm theme across Desktop, Browser Extension,
// Android, and iOS: Warm Paper (#FAF7F0) in light appearance and Warm Obsidian
// (#11100E) in dark appearance, with Amber (#DDA45B / #7A4E1A) accents tuned
// for WCAG 2.1 AA contrast. System fonts only; nothing is downloaded or bundled.

enum AppThemeMode: String, CaseIterable, Identifiable {
    case system
    case light
    case dark

    var id: String { rawValue }
}

/// Shared reactive theme preference persisted in the app group so both the main
/// app (including PrivacyCover) and the AutoFill extension follow the same choice.
final class ThemeSettings: ObservableObject {
    static let shared = ThemeSettings()
    private static let key = "app-theme"

    @Published var preference: AppThemeMode {
        didSet {
            let defaults = UserDefaults(suiteName: DeviceFolder.appGroup)
            if preference == .system {
                defaults?.removeObject(forKey: Self.key)
            } else {
                defaults?.set(preference.rawValue, forKey: Self.key)
            }
        }
    }

    var colorScheme: ColorScheme? {
        switch preference {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }

    private init() {
        let raw = UserDefaults(suiteName: DeviceFolder.appGroup)?.string(forKey: Self.key)
        self.preference = raw.flatMap(AppThemeMode.init(rawValue:)) ?? .system
    }

    func reload() {
        let raw = UserDefaults(suiteName: DeviceFolder.appGroup)?.string(forKey: Self.key)
        let stored = raw.flatMap(AppThemeMode.init(rawValue:)) ?? .system
        if stored != preference {
            preference = stored
        }
    }
}

extension Color {
    /// A colour that is `light` in the light appearance and `dark` in the dark one.
    init(light: UInt32, dark: UInt32) {
        self.init(uiColor: UIColor { traits in
            UIColor(rgb: traits.userInterfaceStyle == .dark ? dark : light)
        })
    }
}

private extension UIColor {
    convenience init(rgb: UInt32) {
        self.init(
            red: CGFloat((rgb >> 16) & 0xFF) / 255,
            green: CGFloat((rgb >> 8) & 0xFF) / 255,
            blue: CGFloat(rgb & 0xFF) / 255,
            alpha: 1
        )
    }
}

enum OSM {
    static let accent = Color(light: 0x7A4E1A, dark: 0xDDA45B)
    static let background = Color(light: 0xFAF7F0, dark: 0x11100E)
    /// Crisp elevated card surface sitting on `background`.
    static let card = Color(light: 0xFFFFFF, dark: 0x1C1A16)
    static let subtle = Color(light: 0xEFE8D8, dark: 0x24211C)
    static let hairline = Color(light: 0xDBD1BE, dark: 0x312D26)
    static let good = Color(light: 0x267847, dark: 0x86B768)
    static let warnBackground = Color(light: 0xF6E7CE, dark: 0x281F14)
    static let warnForeground = Color(light: 0x663D0F, dark: 0xF2C683)
    static let warnBorder = Color(light: 0xD4B07C, dark: 0x694B2D)
    static let dangerBackground = Color(light: 0xFAE5E0, dark: 0x2D1E1A)
    static let dangerForeground = Color(light: 0x8C2314, dark: 0xF4B7A2)
    static let dangerBorder = Color(light: 0xDFA497, dark: 0x6C3D32)

    /// The tint behind an item's mark, and the colour of the mark, by kind.
    static func kind(_ kind: ItemKind) -> (tint: Color, ink: Color) {
        switch kind {
        case .login: (Color(light: 0xF5E2C1, dark: 0x342A1E), Color(light: 0x6B4111, dark: 0xE6B46E))
        case .secureNote: (Color(light: 0xDCEBE4, dark: 0x222C29), Color(light: 0x224F42, dark: 0x9CC2B6))
        case .card: (Color(light: 0xDBEAF5, dark: 0x1D2B36), Color(light: 0x1D496B, dark: 0x9CC5E3))
        case .identity: (Color(light: 0xE7DFF5, dark: 0x29233B), Color(light: 0x4B3878, dark: 0xC1B3DE))
        }
    }

    /// Semantic vault badge color allowlist matching `osm_vault_core::VAULT_BADGE_COLORS`.
    static let vaultBadgeColorKeys: [String] = [
        "cobalt", "amber", "emerald", "rose", "violet", "teal", "coral", "slate",
    ]

    /// Adaptive color for a semantic vault badge key across light and dark appearances.
    static func vaultDotColor(_ key: String) -> Color {
        switch key {
        case "amber": Color(light: 0x9C5E14, dark: 0xE6B46E)
        case "emerald": Color(light: 0x1F7A4D, dark: 0x68C995)
        case "rose": Color(light: 0xB52B57, dark: 0xF08CA8)
        case "violet": Color(light: 0x623EB8, dark: 0xB79CF2)
        case "teal": Color(light: 0x14767A, dark: 0x5DC4C2)
        case "coral": Color(light: 0xC24A24, dark: 0xF29674)
        case "slate": Color(light: 0x526072, dark: 0xA7B2C2)
        default: Color(light: 0x215DB8, dark: 0x7CB4F8) // cobalt
        }
    }
}

/// Small colored dot identifying a vault workspace.
struct VaultDot: View {
    let colorKey: String
    var size: CGFloat = 9

    var body: some View {
        Circle()
            .fill(OSM.vaultDotColor(colorKey))
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}

/// Compact `[Vault name]` pill badge used in unified multi-vault autofill & remote prompts.
struct VaultBadge: View {
    let name: String
    let colorKey: String

    var body: some View {
        let dot = OSM.vaultDotColor(colorKey)
        HStack(spacing: 5) {
            VaultDot(colorKey: colorKey, size: 7)
            Text(name)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(dot)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(dot.opacity(0.14), in: Capsule())
        .overlay(Capsule().stroke(dot.opacity(0.35), lineWidth: 1))
    }
}

/// Quiet hint shown when one or more configured vaults are locked during unified autofill.
struct LockedVaultHint: View {
    let lockedCount: Int

    var body: some View {
        if lockedCount > 0 {
            Text(
                lockedCount == 1
                    ? L("1 locked vault not searched")
                    : L("%d locked vaults not searched", lockedCount)
            )
            .font(.caption)
            .foregroundStyle(.secondary)
            .accessibilityIdentifier("locked-vault-hint")
        }
    }
}

/// The shield with a keyhole, as the app's icon draws it.
struct BrandMark: View {
    var size: CGFloat = 44

    var body: some View {
        Canvas { context, canvas in
            let w = canvas.width
            let h = canvas.height
            var shield = Path()
            shield.move(to: CGPoint(x: w * 0.5, y: h * 0.06))
            shield.addLine(to: CGPoint(x: w * 0.86, y: h * 0.2))
            shield.addLine(to: CGPoint(x: w * 0.86, y: h * 0.52))
            shield.addCurve(to: CGPoint(x: w * 0.5, y: h * 0.96), control1: CGPoint(x: w * 0.86, y: h * 0.74), control2: CGPoint(x: w * 0.68, y: h * 0.88))
            shield.addCurve(to: CGPoint(x: w * 0.14, y: h * 0.52), control1: CGPoint(x: w * 0.32, y: h * 0.88), control2: CGPoint(x: w * 0.14, y: h * 0.74))
            shield.addLine(to: CGPoint(x: w * 0.14, y: h * 0.2))
            shield.closeSubpath()
            context.stroke(shield, with: .foreground, style: StrokeStyle(lineWidth: w * 0.07, lineJoin: .round))
            context.fill(
                Path(ellipseIn: CGRect(x: w * 0.415, y: h * 0.335, width: w * 0.17, height: w * 0.17)),
                with: .foreground
            )
            context.fill(Path(CGRect(x: w * 0.465, y: h * 0.45, width: w * 0.07, height: h * 0.2)), with: .foreground)
        }
        .frame(width: size, height: size)
        .foregroundStyle(OSM.accent)
        .accessibilityHidden(true)
    }
}

/// An item's mark in a list: its first letter, on the colour of its kind. It
/// says nothing to a screen reader: the row's text already does.
struct ItemAvatar: View {
    let title: String
    let kind: ItemKind
    var size: CGFloat = 40

    var body: some View {
        let colours = OSM.kind(kind)
        Text(mark)
            .font(.system(size: size * 0.42, weight: .heavy))
            .foregroundStyle(colours.ink)
            .frame(width: size, height: size)
            .background(colours.tint, in: RoundedRectangle(cornerRadius: size * 0.3, style: .continuous))
            .accessibilityHidden(true)
    }

    private var mark: String {
        switch kind {
        case .card: "▭"
        case .secureNote: "≡"
        default: title.trimmingCharacters(in: .whitespaces).first.map { String($0).uppercased() } ?? "•"
        }
    }
}

/// Circular attention badge matching Desktop, Browser Extension, and Android.
/// Rendered as `Text` so XCUITest `staticTexts["attention:..."]` queries remain stable.
struct AttentionBadge: View {
    let title: String

    var body: some View {
        Text("!")
            .font(.caption.weight(.heavy))
            .foregroundStyle(Color(light: 0xFFFFFF, dark: 0x17130E))
            .frame(width: 20, height: 20)
            .background(OSM.accent, in: Circle())
            .accessibilityLabel("Needs attention")
            .accessibilityIdentifier("attention:\(title)")
    }
}

/// Small live sync status indicator dot.
struct StatusDot: View {
    let color: Color
    var size: CGFloat = 8

    var body: some View {
        Circle()
            .fill(color)
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}

extension View {
    /// A list or form on the app's own ground, its rows on cards.
    func osmList() -> some View {
        scrollContentBackground(.hidden)
            .background(OSM.background)
            .listRowBackground(OSM.card)
    }

    /// A text field on a rounded card, for screens that are not a list.
    func osmField() -> some View {
        padding(14)
            .background(OSM.card, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(OSM.hairline, lineWidth: 1))
    }

    /// A screen of free-standing content on the app's ground.
    func osmScreen() -> some View {
        background(OSM.background)
    }
}

/// A full-width button for the main action of a screen.
struct WideButtonStyle: ButtonStyle {
    var prominent = true
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.headline)
            .frame(maxWidth: .infinity, minHeight: 48)
            .foregroundStyle(prominent ? Color(light: 0xFFFFFF, dark: 0x17130E) : OSM.accent)
            .background(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(prominent ? OSM.accent : OSM.card)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .stroke(prominent ? Color.clear : OSM.hairline, lineWidth: 1)
            )
            .opacity(isEnabled ? (configuration.isPressed ? 0.8 : 1) : 0.4)
            .contentShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
    }
}

extension ButtonStyle where Self == WideButtonStyle {
    static var wide: WideButtonStyle { WideButtonStyle() }
    static var wideQuiet: WideButtonStyle { WideButtonStyle(prominent: false) }
}
