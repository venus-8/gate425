import SwiftUI

/// Presentational Grants pane; bindings so render tests need no UserDefaults.
struct GrantsTTLSettingsContent: View {
    static func highRiskCaption(policyCeilingSeconds: Int, locale: Locale) -> String {
        let format = IntegerFormatStyle<Int>.number.locale(locale)
        return String(localized: "Own timer for high-risk sources (\(HighRiskGrantDuration.minSeconds.formatted(format))…\(policyCeilingSeconds.formatted(format)) s), never longer than an ordinary grant.")
    }

    static func defaultsCaption(
        minSeconds: Int, maxSeconds: Int, policyCeilingSeconds: Int, r2Seconds: Int,
        r2PolicyCeilingSeconds: Int, locale: Locale
    ) -> String {
        let range = GrantTTLRange.editedInSettings(
            minSeconds: minSeconds, maxSeconds: maxSeconds, policyCeilingSeconds: policyCeilingSeconds
        )
        let defaultSeconds = range.clampSeconds(requested: nil)
        let r2Ceiling = R2CredentialMinutes.storedSeconds(.max, policyCeilingSeconds: r2PolicyCeilingSeconds)
        let r2DefaultSeconds = R2CredentialMinutes.storedSeconds(r2Seconds, policyCeilingSeconds: r2PolicyCeilingSeconds)
        let format = IntegerFormatStyle<Int>.number.locale(locale)
        let minimum = 1.formatted(format)
        return String(localized: "A request without a lifetime gets \(defaultSeconds.formatted(format)) s. AWS credentials default to \(r2DefaultSeconds.formatted(format)) s (\(minimum)…\(r2Ceiling.formatted(format))). A live grant keeps the seconds shown at approval.")
    }

    static func signedCeilingCaption(policyCeilingSeconds: Int, locale: Locale) -> String {
        let ceiling = policyCeilingSeconds.formatted(.number.locale(locale))
        return String(localized: "Agents cannot exceed the bundled signed policy ceiling (\(ceiling) s). Longer MCP requests are clamped before biometry is prompted.")
    }

    @Environment(\.locale) private var locale

    @Binding var minSeconds: Int
    @Binding var maxSeconds: Int
    @Binding var highRiskSeconds: Int
    @Binding var r2Seconds: Int
    let policyCeilingSeconds: Int
    let r2PolicyCeilingSeconds: Int
    /// `false` for ImageRenderer snapshots (ScrollView lays out empty there).
    var scrolls: Bool = true

    var body: some View {
        Group {
            if scrolls {
                ScrollView { column }
            } else {
                column
            }
        }
        .background(Theme.Colors.surface)
    }

    private var column: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.section) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
                SettingsChrome.sectionHeader(String(localized: "Grant Lifetime"))

                SettingsGroupedCard {
                    allowedLifetimeRow
                    SettingsCardDivider()
                    highRiskRow
                    SettingsCardDivider()
                    r2MinutesRow
                }

                Text(Self.defaultsCaption(
                    minSeconds: minSeconds, maxSeconds: maxSeconds,
                    policyCeilingSeconds: policyCeilingSeconds, r2Seconds: r2Seconds,
                    r2PolicyCeilingSeconds: r2PolicyCeilingSeconds,
                    locale: locale
                ))
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .monospacedDigit()
                    .padding(.horizontal, Theme.Spacing.gutterXS)
            }

            HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                Image(systemName: "checkmark.shield")
                    .font(.system(size: Theme.Layout.settingsNoticeGlyphPointSize))
                    .foregroundStyle(Theme.Colors.primary)
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                    Text("Signed policy ceiling enforced")
                        .font(Theme.Typography.titleSM)
                        .foregroundStyle(Theme.Colors.onSurface)
                    Text(Self.signedCeilingCaption(policyCeilingSeconds: policyCeilingSeconds, locale: locale))
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(Theme.Spacing.gutterLG)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.Colors.settingsNoticeFill)
            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                    .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
            )
        }
        .padding(Theme.Spacing.gutterXL)
    }

    private var highRiskRow: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                Text("High-risk grant duration (seconds)")
                    .font(Theme.Typography.labelLG)
                    .foregroundStyle(Theme.Colors.onSurface)
                Text(GrantsTTLSettingsContent.highRiskCaption(policyCeilingSeconds: policyCeilingSeconds, locale: locale))
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .monospacedDigit()
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: Theme.Spacing.gutterMD)
            HStack(spacing: Theme.Spacing.gutterSM) {
                ttlField(value: $highRiskSeconds, accessibilityLabel: String(localized: "High-risk seconds"))
                Text("s")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterMD)
    }

    private var r2MinutesRow: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                Text("AWS credential window (seconds)")
                    .font(Theme.Typography.labelLG)
                    .foregroundStyle(Theme.Colors.onSurface)
                Text("How long a temporary AWS credential stays valid after you approve")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
            Spacer(minLength: Theme.Spacing.gutterMD)
            HStack(spacing: Theme.Spacing.gutterSM) {
                ttlField(value: $r2Seconds, accessibilityLabel: String(localized: "AWS seconds"))
                Text("s")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterMD)
    }

    /// One row: title + caption, then min/max fields in seconds.
    private var allowedLifetimeRow: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                Text("Allowed lifetime (seconds)")
                    .font(Theme.Typography.labelLG)
                    .foregroundStyle(Theme.Colors.onSurface)
                Text("Min and max grant duration an agent may request")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
            Spacer(minLength: Theme.Spacing.gutterMD)
            HStack(spacing: Theme.Spacing.gutterSM) {
                ttlField(value: $minSeconds, accessibilityLabel: String(localized: "Minimum seconds"))
                Text("to")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                ttlField(value: $maxSeconds, accessibilityLabel: String(localized: "Maximum seconds"))
                Text("s")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterMD)
    }

    private func ttlField(value: Binding<Int>, accessibilityLabel: String) -> some View {
        TextField("", value: value, format: .number.locale(locale))
            .textFieldStyle(.plain)
            .font(Theme.Typography.monoSM)
            .foregroundStyle(Theme.Colors.onSurface)
            .multilineTextAlignment(.trailing)
            .monospacedDigit()
            .frame(width: Theme.Layout.settingsTTLFieldWidth)
            .padding(.horizontal, Theme.Spacing.gutterSM)
            .padding(.vertical, Theme.Spacing.gutterXS)
            .background(Theme.Colors.surfaceContainerLow)
            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                    .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
            )
            .labelsHidden()
            .accessibilityLabel(accessibilityLabel)
    }
}

struct GrantsTTLSettingsView: View {
    @State private var minSeconds = GrantTTLRange.standard.minSeconds
    @State private var maxSeconds = GrantTTLRange.standard.maxSeconds
    @State private var highRiskSeconds = HighRiskGrantDuration.defaultSeconds
    @State private var r2Seconds = R2CredentialMinutes.defaultSeconds

    private let policy = PolicyLoader.load(from: .main)
    private var policyCeilingSeconds: Int { policy.grant.maxTTLSeconds }
    private var r2PolicyCeilingSeconds: Int { policy.grant.maxR2TTLSeconds }

    var body: some View {
        GrantsTTLSettingsContent(
            minSeconds: $minSeconds,
            maxSeconds: $maxSeconds,
            highRiskSeconds: $highRiskSeconds,
            r2Seconds: $r2Seconds,
            policyCeilingSeconds: policyCeilingSeconds,
            r2PolicyCeilingSeconds: r2PolicyCeilingSeconds
        )
        .onChange(of: minSeconds) { _, _ in
            clampAndPersist()
        }
        .onChange(of: maxSeconds) { _, _ in
            clampAndPersist()
        }
        .onChange(of: highRiskSeconds) { _, _ in
            clampAndPersist()
        }
        .onChange(of: r2Seconds) { _, _ in
            clampAndPersist()
        }
        .onAppear {
            let range = GrantTTLRange.load(from: .standard)
            minSeconds = range.minSeconds
            maxSeconds = min(range.maxSeconds, max(policyCeilingSeconds, 1))
            highRiskSeconds = HighRiskGrantDuration.loadSeconds(from: .standard, policyCeilingSeconds: policyCeilingSeconds)
            r2Seconds = R2CredentialMinutes.loadSeconds(from: .standard, policyCeilingSeconds: r2PolicyCeilingSeconds)
            clampAndPersist()
        }
    }

    /// Same bounds the steppers enforced: min ≥ 1, max ≤ policy ceiling, min ≤ max.
    private func clampAndPersist() {
        let range = GrantTTLRange.editedInSettings(
            minSeconds: minSeconds, maxSeconds: maxSeconds, policyCeilingSeconds: policyCeilingSeconds
        )
        if minSeconds != range.minSeconds { minSeconds = range.minSeconds }
        if maxSeconds != range.maxSeconds { maxSeconds = range.maxSeconds }
        GrantTTLRange.save(range, to: .standard)
        let clampedHighRisk = HighRiskGrantDuration.storedSeconds(
            highRiskSeconds, policyCeilingSeconds: policyCeilingSeconds
        )
        if highRiskSeconds != clampedHighRisk { highRiskSeconds = clampedHighRisk }
        HighRiskGrantDuration.saveSeconds(highRiskSeconds, to: .standard, policyCeilingSeconds: policyCeilingSeconds)
        let clampedR2 = R2CredentialMinutes.storedSeconds(r2Seconds, policyCeilingSeconds: r2PolicyCeilingSeconds)
        if r2Seconds != clampedR2 { r2Seconds = clampedR2 }
        R2CredentialMinutes.saveSeconds(r2Seconds, to: .standard, policyCeilingSeconds: r2PolicyCeilingSeconds)
    }
}
