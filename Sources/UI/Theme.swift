import AppKit
import SwiftUI

/// Swift mirror of `design/stitch/gate425_design_system.md`. Views take colors, spacing, radii and
/// type from here; no hex or size literals in the view layer. Light/dark follow system appearance.
enum Theme {
    // MARK: - Colors

    enum Colors {
        // Semantic (shared across appearances).
        static let success = color(light: 0x1B6E38, dark: 0x1B6E38)
        static let onSuccess = color(light: 0xFFFFFF, dark: 0xFFFFFF)
        static let successContainer = color(light: 0xDCFCE7, dark: 0xDCFCE7)
        static let onSuccessContainer = color(light: 0x14532D, dark: 0x14532D)
        static let warning = color(light: 0x854D0E, dark: 0x854D0E)
        static let onWarning = color(light: 0xFFFFFF, dark: 0xFFFFFF)
        static let warningContainer = color(light: 0xFEF3C7, dark: 0xFEF3C7)
        static let onWarningContainer = color(light: 0x713F12, dark: 0x713F12)

        static let primary = color(light: 0x084C5F, dark: 0x98CEE5)
        static let onPrimary = color(light: 0xFFFFFF, dark: 0x003544)
        static let primaryContainer = color(light: 0x2B6478, dark: 0x2B6478)
        static let onPrimaryContainer = color(light: 0xA8DFF6, dark: 0xA8DFF6)

        static let secondary = color(light: 0x4E616A, dark: 0xB5CAD4)
        static let onSecondary = color(light: 0xFFFFFF, dark: 0x20333B)
        static let secondaryContainer = color(light: 0xCEE3ED, dark: 0x364A52)
        static let onSecondaryContainer = color(light: 0x52666E, dark: 0xA4B8C2)

        static let tertiary = color(light: 0x653D10, dark: 0xF6BB84)
        static let onTertiary = color(light: 0xFFFFFF, dark: 0x4A2800)
        static let tertiaryContainer = color(light: 0x805426, dark: 0x805426)
        static let onTertiaryContainer = color(light: 0xFFCEA2, dark: 0xFFCEA2)

        static let error = color(light: 0xBA1A1A, dark: 0xFFB4AB)
        static let onError = color(light: 0xFFFFFF, dark: 0x690005)
        static let errorContainer = color(light: 0xFFDAD6, dark: 0x93000A)
        static let onErrorContainer = color(light: 0x93000A, dark: 0xFFDAD6)

        static let background = color(light: 0xF8F9FB, dark: 0x111415)
        static let onBackground = color(light: 0x191C1D, dark: 0xE1E2E4)
        static let surface = color(light: 0xF8F9FB, dark: 0x111415)
        static let surfaceDim = color(light: 0xD9DADC, dark: 0x111415)
        static let surfaceBright = color(light: 0xFFFFFF, dark: 0x37393B)
        static let surfaceContainerLowest = color(light: 0xFFFFFF, dark: 0x0C0F10)
        static let surfaceContainerLow = color(light: 0xF3F4F5, dark: 0x191C1D)
        static let surfaceContainer = color(light: 0xEDEEEF, dark: 0x1D2021)
        static let surfaceContainerHigh = color(light: 0xE7E8EA, dark: 0x282A2C)
        static let surfaceContainerHighest = color(light: 0xE1E2E4, dark: 0x323537)
        static let onSurface = color(light: 0x191C1D, dark: 0xE1E2E4)
        static let surfaceVariant = color(light: 0xDCE4E8, dark: 0x40484C)
        static let onSurfaceVariant = color(light: 0x40484C, dark: 0xC0C8CC)
        static let outline = color(light: 0x70787C, dark: 0x8A9296)
        static let outlineVariant = color(light: 0xC0C8CC, dark: 0x40484C)

        /// Grouped card fill: lowest in light, container in dark (design system Elevation).
        static let card = color(light: 0xFFFFFF, dark: 0x1D2021)

        /// Approval TTL pill fill: surface-container in light, surface-container-high in dark (screen 7).
        static let approvalTTLPill = color(light: 0xEDEEEF, dark: 0x282A2C)
        /// Deny Request button fill: surface-container-lowest (white) in light, surface-container-high in dark.
        static let approvalDenyFill = color(light: 0xFFFFFF, dark: 0x282A2C)

        /// Biometry circle fill behind the fingerprint glyph (screen 7): secondary-container.
        static let approvalBiometryCircleFill = color(light: 0xCEE3ED, dark: 0x364A52)
        /// Prompt Touch ID primary button fill (paused state).
        static let approvalPromptFill = color(light: 0x084C5F, dark: 0x98CEE5)
        static let approvalPromptOnFill = color(light: 0xFFFFFF, dark: 0x003544)

        /// Compact outline button fill in Settings rows (Add / Check / Replace).
        static let settingsActionFill = color(light: 0xFFFFFF, dark: 0x282A2C)
        static let disabledPrimary = surfaceContainerHighest
        static let onDisabledPrimary = onSurfaceVariant
        /// Policy notice / sealed-key tip fill in Settings (surface-container-low).
        static let settingsNoticeFill = color(light: 0xF3F4F5, dark: 0x191C1D)

        // MARK: (screen 7b)
        /// Reasons-block title: on-warning-container in light, on-surface in dark (frame).
        static let broadReasonsTitle = color(light: 0x713F12, dark: 0xE1E2E4)
        /// "All repositories" chip: solid error in light; error-container + on-error-container in dark.
        static let broadAllReposChipFill = color(light: 0xBA1A1A, dark: 0x93000A)
        static let broadAllReposChipOnFill = color(light: 0xFFFFFF, dark: 0xFFDAD6)
        /// Chip border: matches fill in light (no visible edge); error in dark.
        static let broadAllReposChipBorder = color(light: 0xBA1A1A, dark: 0xFFB4AB)
        /// Deny: solid error in light; error-container / on-error-container / error border in dark.
        static let broadDenyFill = color(light: 0xBA1A1A, dark: 0x93000A)
        static let broadDenyOnFill = color(light: 0xFFFFFF, dark: 0xFFDAD6)
        static let broadDenyBorder = color(light: 0xBA1A1A, dark: 0xFFB4AB)
    }

    // MARK: - Opacity

    enum Opacity {
        static let pressedPrimary: Double = 0.8
        /// Deny shortcut hint ("Esc · ↩") — frame `opacity-90`.
        static let broadDenyShortcutHint: Double = 0.9
        /// Invisible hit-target / keyboard-shortcut host (not a painted surface).
        static let hidden: Double = 0
    }

    // MARK: - Spacing (4/8 grid)

    enum Spacing {
        /// Half of gutter-xs: chip / pill vertical padding (screen 7 `py-0.5`).
        static let gutterXXS: CGFloat = 2
        static let gutterXS: CGFloat = 4
        static let gutterSM: CGFloat = 8
        static let gutterMD: CGFloat = 12
        static let gutterLG: CGFloat = 16
        static let gutterXL: CGFloat = 24
        static let section: CGFloat = 20
        static let pageMargin: CGFloat = 20
    }

    // MARK: - Radii

    enum Radius {
        static let sm: CGFloat = 6
        static let `default`: CGFloat = 8
        static let md: CGFloat = 10
        static let lg: CGFloat = 12
        static let full: CGFloat = 9999
    }

    // MARK: - Typography (SF Pro / SF Mono at Stitch token sizes)

    enum Typography {
        /// Binding / SAS codes: SF Mono 28/700, tracking 3.
        static let displayCode: Font = .system(size: 28, weight: .bold, design: .monospaced)
        static let displayCodeTracking: CGFloat = 3
        /// Binding code may shrink to fit one line; never wraps.
        static let displayCodeMinimumScaleFactor: CGFloat = 0.5

        static let headlineMD: Font = .system(size: 18, weight: .semibold)
        static let titleSM: Font = .system(size: 14, weight: .semibold)
        static let bodyMD: Font = .system(size: 13, weight: .regular)
        static let bodySM: Font = .system(size: 12, weight: .regular)
        static let labelLG: Font = .system(size: 13, weight: .semibold)
        static let labelSM: Font = .system(size: 11, weight: .semibold)
        static let monoSM: Font = .system(size: 12, weight: .medium, design: .monospaced)
    }

    // MARK: - Layout

    enum Layout {
        /// Grants & Approvals window minimum width (design system).
        static let grantsWindowMinWidth: CGFloat = 560
        static let grantsWindowMinHeight: CGFloat = 360
        static let grantsSearchMinWidth: CGFloat = 240
        static let grantsSearchIdealWidth: CGFloat = 320
        static let grantsPageButtonWidth: CGFloat = 32
        static let grantsPageButtonHeight: CGFloat = 24
        /// Authorization Request window (Stitch screen 7: one column of max-w-6xl ≈ 560 pt).
        static let approvalWindowMinWidth: CGFloat = 520
        static let approvalWindowIdealWidth: CGFloat = 560
        static let approvalWindowMinHeight: CGFloat = 480
        static let approvalWindowDefaultHeight: CGFloat = 520
        static let statusDotSize: CGFloat = 8
        static let emptyGlyphCircle: CGFloat = 40
        /// Touch ID glyph circle on the approval panel (screen 7: 40pt / w-10).
        static let approvalBiometryCircle: CGFloat = 40
        static let hairline: CGFloat = 1
        static let titleGlyphPointSize: CGFloat = 16
        static let statusGlyphPointSize: CGFloat = 15
        static let emptyGlyphPointSize: CGFloat = 20
        /// Screen 7 header shield glyph.
        static let approvalHeaderGlyphPointSize: CGFloat = 20
        /// Screen 7 fingerprint glyph inside the biometry circle (24pt).
        static let approvalBiometryGlyphPointSize: CGFloat = 24
        /// Tight stack under the footer grant count (half gutter-xs).
        static let footerStackSpacing: CGFloat = 2
        static let emptyCopyMaxWidth: CGFloat = 360
        /// First-launch token folder window.
        static let tokenFolderPromptWidth: CGFloat = 440

        /// Chevron before End on a grant row / back on grant detail (18pt).
        static let grantRowChevronPointSize: CGFloat = 18
        /// Back chevron + End Grant control glyph (16pt) on grant detail header.
        static let grantDetailNavGlyphPointSize: CGFloat = 16
        /// Live status dot on grant detail.
        static let grantDetailLiveDotSize: CGFloat = 8
        /// Prompt Touch ID button fingerprint glyph (16pt).
        static let approvalPromptGlyphPointSize: CGFloat = 16

        static let settingsWindowMinWidth: CGFloat = 600
        static let settingsWindowIdealWidth: CGFloat = 620
        static let settingsWindowMaxWidth: CGFloat = 640
        static let settingsWindowMinHeight: CGFloat = 520
        static let settingsWindowIdealHeight: CGFloat = 640
        static let settingsWindowMaxHeight: CGFloat = 700
        static let settingsSheetMinWidth: CGFloat = 480
        static let settingsSheetWidth: CGFloat = 520
        static let settingsSheetMaxWidth: CGFloat = 540
        static let settingsSheetMaxHeight: CGFloat = 540
        static let settingsLabelPopoverWidth: CGFloat = 264
        static let settingsLabelOptionsMaxHeight: CGFloat = 136
        static let settingsLabelDashLength: CGFloat = 3
        /// App icon on Settings › About (#531).
        static let aboutIconSide: CGFloat = 96
        /// Settings section header letter-spacing (`label-sm` 0.2).
        static let settingsSectionTracking: CGFloat = 0.2
        /// Settings tab / row action glyph sizes from Stitch screens 3–6.
        static let settingsActionGlyphPointSize: CGFloat = 16
        static let settingsSourceTypeGlyphSide: CGFloat = 24
        /// GitHub App row avatar (Stitch screen 3, `w-8`).
        static let githubAppAvatarSide: CGFloat = 32
        /// Avatar preview on the GitHub App import sheet (Stitch screen 3, `w-9`).
        static let githubAppAvatarPreviewSide: CGFloat = 36
        static let settingsNoticeGlyphPointSize: CGFloat = 20
        /// Status chip dot.
        static let settingsBadgeDotSize: CGFloat = 8
        /// Import sheet minimum width (screen 3 companion). Rename and the other import sheets.
        static let settingsImportSheetMinWidth: CGFloat = 360

        /// Key glyph on a Sealed Keys row (Stitch 2c: 15–16pt).
        static let sealedKeyRowGlyphPointSize: CGFloat = 15
        /// Narrow TTL number field width (Stitch screen 4 `w-16`).
        static let settingsTTLFieldWidth: CGFloat = 64

        // MARK: (screen 7b)
        /// Reason-list bullet (`w-1.5 h-1.5` = 6 pt).
        static let broadReasonBulletSize: CGFloat = 6
    }

    enum Motion {
        static let copyConfirmation: Duration = .milliseconds(1200)
    }

    // MARK: - Helpers

    private static func color(light: UInt32, dark: UInt32) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            return nsColor(rgb: isDark ? dark : light)
        })
    }

    private static func nsColor(rgb: UInt32) -> NSColor {
        let r = CGFloat((rgb >> 16) & 0xFF) / 255
        let g = CGFloat((rgb >> 8) & 0xFF) / 255
        let b = CGFloat(rgb & 0xFF) / 255
        return NSColor(srgbRed: r, green: g, blue: b, alpha: 1)
    }
}
