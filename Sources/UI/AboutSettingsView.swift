import AppKit
import BuildInfo
import SwiftUI

/// Settings → About (#531): app icon and name, version and build, and the link to the
/// public source repository.
struct AboutSettingsView: View {
    static let repositoryURL = URL(string: "https://github.com/venus-8/gate425")!

    /// The URL as its own clickable text; SwiftUI opens it in the default browser.
    static var repositoryLink: AttributedString {
        var text = AttributedString(repositoryURL.absoluteString)
        text.link = repositoryURL
        text.underlineStyle = .single
        return text
    }

    var info: BuildInfo = AppBuildInfo.current()

    var body: some View {
        VStack(spacing: Theme.Spacing.section) {
            VStack(spacing: Theme.Spacing.gutterSM) {
                Image(nsImage: NSApplication.shared.applicationIconImage)
                    .resizable()
                    .frame(width: Theme.Layout.aboutIconSide, height: Theme.Layout.aboutIconSide)
                    .accessibilityHidden(true)
                Text(verbatim: info.appName)
                    .font(Theme.Typography.headlineMD)
                    .foregroundStyle(Theme.Colors.onSurface)
                Text("Version \(info.marketingVersion) (build \(info.buildNumber))")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .monospacedDigit()
                    .textSelection(.enabled)
            }
            VStack(spacing: Theme.Spacing.gutterXS) {
                Text("The source code is open.")
                    .font(Theme.Typography.bodyMD)
                    .foregroundStyle(Theme.Colors.onSurface)
                // A text link, not `Link`: ImageRenderer cannot draw the latter in render tests.
                Text(Self.repositoryLink)
                    .font(Theme.Typography.bodyMD)
                    .tint(Theme.Colors.primary)
            }
        }
        .padding(Theme.Spacing.gutterXL)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Theme.Colors.surface)
    }
}
