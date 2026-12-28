import SwiftUI

/// Attached Settings sheet chrome. The content is the only scrolling region.
struct SettingsSheetScaffold<Trailing: View, Content: View, Footer: View>: View {
    private let title: String
    private let width: CGFloat
    private let scrolls: Bool
    private let trailing: Trailing
    private let content: Content
    private let footer: Footer
    @State private var headerHeight: CGFloat = 0
    @State private var footerHeight: CGFloat = 0
    @State private var contentHeight: CGFloat?

    init(
        title: String,
        width: CGFloat = Theme.Layout.settingsSheetWidth,
        scrolls: Bool = true,
        @ViewBuilder trailing: () -> Trailing,
        @ViewBuilder content: () -> Content,
        @ViewBuilder footer: () -> Footer
    ) {
        self.title = title
        self.width = min(max(width, Theme.Layout.settingsSheetMinWidth), Theme.Layout.settingsSheetMaxWidth)
        self.scrolls = scrolls
        self.trailing = trailing()
        self.content = content()
        self.footer = footer()
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(spacing: 0) {
                HStack(spacing: Theme.Spacing.gutterSM) {
                    Text(title)
                        .font(Theme.Typography.titleSM)
                        .accessibilityAddTraits(.isHeader)
                    Spacer(minLength: Theme.Spacing.gutterSM)
                    trailing
                }
                .padding(.horizontal, Theme.Spacing.gutterXL)
                .padding(.vertical, Theme.Spacing.gutterMD)
                SettingsCardDivider()
            }
            .background(Theme.Colors.surfaceContainerLow)
            .fixedSize(horizontal: false, vertical: true)
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { headerHeight = $0 }

            if scrolls {
                ScrollView {
                    paddedContent
                        .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { contentHeight = $0 }
                }
                .frame(height: scrollHeight)
            } else {
                paddedContent
            }

            VStack(spacing: 0) {
                SettingsCardDivider()
                footer
                    .frame(maxWidth: .infinity)
                    .padding(.horizontal, Theme.Spacing.gutterXL)
                    .padding(.vertical, Theme.Spacing.gutterMD)
            }
            .background(Theme.Colors.surfaceContainerLow)
            .fixedSize(horizontal: false, vertical: true)
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { footerHeight = $0 }
        }
        .frame(width: width)
        .frame(maxHeight: Theme.Layout.settingsSheetMaxHeight)
        .clipped()
        .foregroundStyle(Theme.Colors.onSurface)
        .background(Theme.Colors.surface)
    }

    private var paddedContent: some View {
        content
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(Theme.Spacing.gutterXL)
    }

    private var scrollHeight: CGFloat {
        let availableHeight = max(0, Theme.Layout.settingsSheetMaxHeight - headerHeight - footerHeight)
        return min(contentHeight ?? availableHeight, availableHeight)
    }
}

extension SettingsSheetScaffold where Trailing == EmptyView {
    init(
        title: String,
        width: CGFloat = Theme.Layout.settingsSheetWidth,
        scrolls: Bool = true,
        @ViewBuilder content: () -> Content,
        @ViewBuilder footer: () -> Footer
    ) {
        self.init(title: title, width: width, scrolls: scrolls, trailing: { EmptyView() }, content: content, footer: footer)
    }
}

struct SettingsFormField<Label: View, Content: View>: View {
    @ViewBuilder var label: () -> Label
    @ViewBuilder var content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            label()
                .font(Theme.Typography.labelLG)
                .foregroundStyle(Theme.Colors.onSurface)
            content()
                .settingsFormFieldChrome()
        }
    }
}

extension SettingsFormField where Label == Text {
    init(_ title: String, @ViewBuilder content: @escaping () -> Content) {
        self.init(label: { Text(title) }, content: content)
    }
}

extension View {
    func settingsInitialFieldFocus(_ focus: FocusState<Bool>.Binding) -> some View {
        defaultFocus(focus, true)
            // A type switch recreates the form without opening a new sheet.
            .onAppear { focus.wrappedValue = true }
    }

    func settingsFormFieldChrome() -> some View {
        self
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, Theme.Spacing.gutterMD)
            .padding(.vertical, Theme.Spacing.gutterXS)
            .background(Theme.Colors.surfaceContainerLow, in: RoundedRectangle(cornerRadius: Theme.Radius.sm))
            .overlay {
                RoundedRectangle(cornerRadius: Theme.Radius.sm)
                    .strokeBorder(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
            }
    }
}

/// The seal notice and keyboard-operable actions pinned below a source form.
struct SettingsSealFooter: View {
    let usesPassword: Bool
    var passwordNotice: String = UIFormatting.passwordSealNotice
    var biometricNotice: String = String(localized: "Touch ID seals in hardware on import")
    var primaryTitle: String = String(localized: "Seal & Import")
    var isPrimaryEnabled = true
    var isCancelEnabled = true
    let onCancel: () -> Void
    let onPrimary: () -> Void

    var body: some View {
        HStack(spacing: Theme.Spacing.gutterMD) {
            Label(
                usesPassword ? passwordNotice : biometricNotice,
                systemImage: usesPassword ? "lock" : "touchid"
            )
            .font(Theme.Typography.bodySM)
            .foregroundStyle(Theme.Colors.onSurfaceVariant)
            .frame(maxWidth: .infinity, alignment: .leading)
            .fixedSize(horizontal: false, vertical: true)

            SettingsOutlineButton(title: String(localized: "Cancel"), action: onCancel)
                .keyboardShortcut(.cancelAction)
                .disabled(!isCancelEnabled)
                .fixedSize()

            SettingsPrimaryButton(title: primaryTitle, isEnabled: isPrimaryEnabled, action: onPrimary)
                .keyboardShortcut(.defaultAction)
                .fixedSize()
        }
    }
}
