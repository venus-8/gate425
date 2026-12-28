import AppKit
import SwiftUI
import Testing
@testable import Gate425

@MainActor
struct InfisicalSettingsRenderTests {
    @Test(arguments: [ColorScheme.light, .dark])
    func rendersTheAddSourceSheet(scheme: ColorScheme) throws {
        let appearance = scheme == .light ? "light" : "dark"
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("gate425-infisical-add-source-\(appearance).png")
        let view = ImportInfisicalIdentitySheet(appDelegate: Gate425AppDelegate(), replacing: nil, scrolls: false) { _ in }
            .environment(\.settingsSourceImportContext, SettingsSourceImportContext(
                kind: .constant(.infisical), label: .constant(nil), labelOptions: []
            ))
        try SettingsRender.write(view, scheme: scheme, to: url)
        print("gate425-infisical-settings png: \(url.path)")
    }

    @Test(arguments: [ColorScheme.light, .dark])
    func disabledPrimaryTextHasAtLeastThreeToOneContrast(scheme: ColorScheme) throws {
        let button = SettingsPrimaryButton(title: "Seal & Import", isEnabled: false, action: {})
            .fixedSize()
        let bitmap = try SettingsRender.bitmap(button, scheme: scheme)
        // Sample inside the rounded rect, where the only colors are the fill and glyphs.
        let inset = Int(Theme.Spacing.gutterXS * 2)
        var darkest = 1.0
        var lightest = 0.0
        for y in inset..<(bitmap.pixelsHigh - inset) {
            for x in inset..<(bitmap.pixelsWide - inset) {
                let color = try #require(bitmap.colorAt(x: x, y: y)?.usingColorSpace(.sRGB))
                let luminance = relativeLuminance(color)
                darkest = min(darkest, luminance)
                lightest = max(lightest, luminance)
            }
        }
        #expect((lightest + 0.05) / (darkest + 0.05) >= 3)
    }

    private func relativeLuminance(_ color: NSColor) -> Double {
        func linear(_ component: CGFloat) -> Double {
            let value = Double(component)
            return value <= 0.04045 ? value / 12.92 : pow((value + 0.055) / 1.055, 2.4)
        }
        return 0.2126 * linear(color.redComponent)
            + 0.7152 * linear(color.greenComponent)
            + 0.0722 * linear(color.blueComponent)
    }
}
