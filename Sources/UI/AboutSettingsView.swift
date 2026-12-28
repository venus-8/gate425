import AppKit
import BuildInfo
import SwiftUI

/// Settings → About: app identity, build security and the public source repository.
struct AboutSettingsView: View {
    static let repositoryURL = URL(string: "https://github.com/venus-8/gate425")!

    static func buildString(for info: BuildInfo) -> String {
        info.displayString
    }

    static func keySealingDescription(biometryAvailable: Bool) -> String {
        biometryAvailable
            ? String(localized: "Secure Enclave with Touch ID")
            : String(localized: "macOS password")
    }

    @Environment(\.locale) private var locale

    var info: BuildInfo = AppBuildInfo.current()
    var policy: PolicyDocument = PolicyLoader.load(from: .main)
    var biometryAvailable: Bool = Biometry.system()

    var body: some View {
        ScrollView {
            content
        }
        .background(Theme.Colors.surface)
    }

    var content: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.section) {
            SettingsGroupedCard {
                VStack(spacing: Theme.Spacing.gutterSM) {
                    Image(nsImage: NSApplication.shared.applicationIconImage)
                        .resizable()
                        .frame(width: Theme.Layout.aboutIconSide, height: Theme.Layout.aboutIconSide)
                        .accessibilityHidden(true)
                    Text("Gate425")
                        .font(Theme.Typography.headlineMD)
                        .foregroundStyle(Theme.Colors.onSurface)
                    Text("Hardware-sealed credential broker for local AI agents.")
                        .font(Theme.Typography.bodySM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .multilineTextAlignment(.center)
                    CopyableText(info.marketingVersion, font: Theme.Typography.labelSM, foreground: Theme.Colors.onSurfaceVariant)
                }
                .frame(maxWidth: .infinity)
                .padding(Theme.Spacing.gutterLG)
            }

            aboutCard(title: String(localized: "Build & Security")) {
                aboutRow(label: String(localized: "Build")) {
                    CopyableText(Self.buildString(for: info))
                }
                SettingsCardDivider()
                aboutRow(label: String(localized: "Key Sealing")) {
                    Text(Self.keySealingDescription(biometryAvailable: biometryAvailable))
                        .font(Theme.Typography.bodySM)
                        .foregroundStyle(Theme.Colors.onSurface)
                        .multilineTextAlignment(.trailing)
                }
                SettingsCardDivider()
                aboutRow(label: String(localized: "Signed Policy Ceiling")) {
                    Text(String(localized: "\(policy.grant.maxTTLSeconds.formatted(.number.locale(locale))) s max grant lifetime"))
                        .font(Theme.Typography.bodySM)
                        .foregroundStyle(Theme.Colors.onSurface)
                        .monospacedDigit()
                }
            }

            aboutCard(title: String(localized: "Resources")) {
                aboutRow(label: String(localized: "Public repository")) {
                    Link(destination: Self.repositoryURL) {
                        Text(verbatim: Self.repositoryURL.absoluteString)
                            .font(Theme.Typography.bodySM)
                    }
                }
            }
        }
        .padding(Theme.Spacing.gutterXL)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func aboutCard<Content: View>(title: String, @ViewBuilder content: @escaping () -> Content) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            SettingsChrome.sectionHeader(title)
            SettingsGroupedCard {
                content()
            }
        }
    }

    private func aboutRow<Value: View>(label: String, @ViewBuilder value: () -> Value) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.gutterMD) {
            Text(label)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
            Spacer(minLength: Theme.Spacing.gutterSM)
            value()
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterMD)
    }
}
