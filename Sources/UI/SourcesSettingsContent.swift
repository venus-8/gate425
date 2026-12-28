import AppKit
import SwiftUI

enum SourceFilter: String, CaseIterable, Identifiable {
    case all
    case github
    case kubernetes
    case infisical
    case aws
    case kv

    var id: String { rawValue }
}

enum SourceRowID: Hashable {
    case github(GitHubAppRecord.ID)
    case kubernetes(KubernetesClusterRecord.ID)
    case infisical(InfisicalIdentityRecord.ID)
    case aws(R2ProfileRecord.ID)
    case kv(KVSourceRecord.ID)

    var uuid: UUID {
        switch self {
        case .github(let id), .kubernetes(let id), .infisical(let id),
            .aws(let id), .kv(let id):
            id
        }
    }
}

struct SourceRowModel: Identifiable {
    let id: SourceRowID
    let title: String
    let kind: SettingsSourceKind
    let subtitle: String
    let avatar: Data?
    let githubApp: GitHubAppRecord?
    let kubernetes: KubernetesClusterRecord?
    let infisical: InfisicalIdentityRecord?
    let aws: R2ProfileRecord?
    var kv: KVSourceRecord? = nil
    var labels: [SourceGroup] = []

    var kindLabel: String { kind == .kubernetes ? String(localized: "k8s") : kind.shortTitle }

    var nameCopyTarget: SourceCopyTarget { SourceCopyTarget(title) }

    var uidCopyTarget: SourceCopyTarget? {
        guard let uid = kv?.uid ?? aws?.uid ?? infisical?.uidText else { return nil }
        return SourceCopyTarget(uid, display: String(localized: "UID: \(uid)"))
    }

    var keyCopyTargets: [SourceCopyTarget] {
        (kv?.keyNames ?? []).map { SourceCopyTarget($0) }
    }

    var allKeysCopyTarget: SourceCopyTarget? {
        guard let kv, kv.keyNames.count > 1 else { return nil }
        return SourceCopyTarget(KVSettingsFormatting.copyKeysText(kv), display: String(localized: "Copy all"))
    }

    var accessKeyCopyTarget: SourceCopyTarget? {
        aws?.accessKeyId.map { SourceCopyTarget($0) }
    }

    func matches(filter: SourceFilter, query: String) -> Bool {
        guard filter == .all || filter.rawValue == kind.rawValue else { return false }
        let query = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return true }
        let displayFields = [title, subtitle, kindLabel, id.uuid.uuidString]
        let identifiers = [githubApp?.appID, uidCopyTarget?.payload, accessKeyCopyTarget?.payload]
        let searchableFields = displayFields + identifiers.compactMap { $0 } + (kv?.keyNames ?? []) + labels.map(\.label)
        return searchableFields.contains { $0.localizedStandardContains(query) }
    }
}

/// The payload and display text rendered by a copy control in a source row.
struct SourceCopyTarget: Identifiable {
    let payload: String
    let display: String?

    var id: String { payload }

    init(_ payload: String, display: String? = nil) {
        self.payload = payload
        self.display = display
    }

    @MainActor
    func view(
        font: Font = Theme.Typography.monoSM,
        foreground: Color = Theme.Colors.onSurfaceVariant
    ) -> CopyableText {
        CopyableText(payload, display: display, font: font, foreground: foreground)
    }
}

/// Inventory, filter controls and provider-specific row actions for Settings → Sources.
struct SourcesSettingsContent: View {
    @Binding var filter: SourceFilter
    @State private var query = ""
    let rows: [SourceRowModel]
    let checkingGitHubID: GitHubAppRecord.ID?
    let checkingKVID: KVSourceRecord.ID?
    var checkingAWSID: R2ProfileRecord.ID? = nil
    let statusMessage: String?
    let statusIsError: Bool
    var highRiskIDs: Set<UUID> = []
    var updatingHighRisk: Set<UUID> = []
    let biometryAvailable: Bool
    var onHighRiskChange: (UUID, Bool) -> Void = { _, _ in }
    let onAdd: () -> Void
    let onEditLabel: (SettingsSourceDescriptor) -> Void
    let onCheckGitHub: (GitHubAppRecord) async -> Void
    let onRenameGitHub: (GitHubAppRecord) -> Void
    let onReplaceGitHub: (GitHubAppRecord) -> Void
    var onAvatarGitHub: (GitHubAppRecord) -> Void = { _ in }
    let onRemoveGitHub: (GitHubAppRecord) -> Void
    let onRenameKubernetes: (KubernetesClusterRecord) -> Void
    let onReplaceKubernetes: (KubernetesClusterRecord) -> Void
    let onRemoveKubernetes: (KubernetesClusterRecord) -> Void
    let onRenameInfisical: (InfisicalIdentityRecord) -> Void
    let onReplaceInfisical: (InfisicalIdentityRecord) -> Void
    let onRemoveInfisical: (InfisicalIdentityRecord) -> Void
    var onRevealInfisical: (InfisicalIdentityRecord) -> Void = { _ in }
    var onCheckAWS: (R2ProfileRecord) async -> Void = { _ in }
    let onEditAWS: (R2ProfileRecord) -> Void
    let onRemoveAWS: (R2ProfileRecord) -> Void
    let onCheckKV: (KVSourceRecord) async -> Void
    let onEditKV: (KVSourceRecord) -> Void
    let onRemoveKV: (KVSourceRecord) -> Void
    var passwordApproval: Binding<Bool>? = nil
    var scrolls = true

    private var totalCount: Int {
        rows.count
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
                header
                FilterSearchField(
                    query: $query,
                    prompt: String(localized: "Search by name, UID, label, host, or key…")
                )
                .accessibilityLabel("Search configured sources")
                filterPills
            }
            .padding(.horizontal, Theme.Spacing.gutterXL)
            .padding(.top, Theme.Spacing.gutterXL)

            if scrolls {
                ScrollView { inventory }
            } else {
                inventory
            }

            footer
                .padding(.horizontal, Theme.Spacing.gutterXL)
                .padding(.bottom, Theme.Spacing.gutterMD)
        }
        .background(Theme.Colors.surface)
    }

    var inventory: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
            if let passwordApproval {
                passwordApprovalControl(passwordApproval)
            }
            listCard
        }
        .padding(.horizontal, Theme.Spacing.gutterXL)
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            Text("Click a name, UID, or key name to copy it. Use labels to group sources.")
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
            if let statusMessage {
                Text(statusMessage)
                    .font(Theme.Typography.bodyMD)
                    .foregroundStyle(statusIsError ? Theme.Colors.error : Theme.Colors.onSurfaceVariant)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
        }
    }

    private func passwordApprovalControl(_ allowed: Binding<Bool>) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            Toggle("Allow password approval", isOn: allowed)
                .accessibilityIdentifier("allow-password-approval")
            Text(
                biometryAvailable
                    ? String(localized: "Password sources use Touch ID while it is available. Turning this off blocks new grants for them. Backups exclude password sources.")
                    : String(localized: "Allow new password sources and grants for them on this Mac. Anyone who knows your Mac password can approve. Backups exclude password sources.")
            )
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(Theme.Spacing.gutterMD)
        .background(Theme.Colors.settingsNoticeFill, in: RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
    }

    private var header: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            SettingsChrome.sectionHeader(
                String(localized: "Configured Sources (\(String(totalCount)))")
            )
            Spacer(minLength: Theme.Spacing.gutterMD)
            SettingsPrimaryButton(
                title: String(localized: "Add Source…"),
                systemImage: "plus",
                action: onAdd
            )
        }
    }

    private var filterPills: some View {
        HStack(spacing: Theme.Spacing.gutterXS) {
            filterButton(.all, label: String(localized: "All (\(String(totalCount)))"))
            filterButton(.github, label: String(localized: "GitHub"))
            filterButton(.kubernetes, label: String(localized: "k8s"))
            filterButton(.infisical, label: String(localized: "Infisical"))
            filterButton(.aws, label: String(localized: "AWS"))
            filterButton(.kv, label: String(localized: "KV"))
        }
        .padding(Theme.Spacing.gutterXS)
        .background(Theme.Colors.surfaceContainer)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }

    private func filterButton(_ value: SourceFilter, label: String) -> some View {
        let selected = filter == value
        return Button {
            filter = value
        } label: {
            Text(label)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(selected ? Theme.Colors.onSurface : Theme.Colors.onSurfaceVariant)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .background(selected ? Theme.Colors.surfaceContainerLowest : Color.clear)
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    private var listCard: some View {
        let visibleRows = rows.filter { $0.matches(filter: filter, query: query) }
        return SettingsGroupedCard {
            if visibleRows.isEmpty {
                let hasQuery = !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                HStack {
                    Text(hasQuery ? String(localized: "No sources match your search.") : emptyCopy)
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    Spacer(minLength: Theme.Spacing.gutterMD)
                    if !hasQuery {
                        SettingsPrimaryButton(
                            title: String(localized: "Add Source…"),
                            systemImage: "plus",
                            action: onAdd
                        )
                    }
                }
                .padding(Theme.Spacing.gutterLG)
            } else {
                ForEach(Array(visibleRows.enumerated()), id: \.element.id) { index, row in
                    if index > 0 { SettingsCardDivider() }
                    SourceRowView(
                        row: row,
                        highRisk: highRiskIDs.contains(row.id.uuid),
                        isUpdatingHighRisk: updatingHighRisk.contains(row.id.uuid),
                        onHighRiskChange: { onHighRiskChange(row.id.uuid, $0) },
                        isChecking: {
                            if let app = row.githubApp { return checkingGitHubID == app.id }
                            if let source = row.kv { return checkingKVID == source.id }
                            if let profile = row.aws { return checkingAWSID == profile.id }
                            return false
                        }(),
                        onCheck: {
                            if let app = row.githubApp {
                                Task { await onCheckGitHub(app) }
                            } else if let source = row.kv {
                                Task { await onCheckKV(source) }
                            } else if let profile = row.aws {
                                Task { await onCheckAWS(profile) }
                            }
                        },
                        onEdit: {
                            if let source = row.kv { onEditKV(source) }
                            else if let profile = row.aws { onEditAWS(profile) }
                        },
                        onEditLabel: {
                            onEditLabel(SettingsSourceDescriptor(id: row.id.uuid, kind: row.kind, displayName: row.title))
                        },
                        onRename: {
                            if let app = row.githubApp { onRenameGitHub(app) }
                            else if let cluster = row.kubernetes { onRenameKubernetes(cluster) }
                            else if let identity = row.infisical { onRenameInfisical(identity) }
                        },
                        onReplace: {
                            if let app = row.githubApp { onReplaceGitHub(app) }
                            else if let cluster = row.kubernetes { onReplaceKubernetes(cluster) }
                            else if let identity = row.infisical { onReplaceInfisical(identity) }
                        },
                        onAvatar: {
                            if let app = row.githubApp { onAvatarGitHub(app) }
                        },
                        onRemove: {
                            if let app = row.githubApp { onRemoveGitHub(app) }
                            else if let cluster = row.kubernetes { onRemoveKubernetes(cluster) }
                            else if let identity = row.infisical { onRemoveInfisical(identity) }
                            else if let profile = row.aws { onRemoveAWS(profile) }
                            else if let source = row.kv { onRemoveKV(source) }
                        },
                        onRevealInfisical: {
                            if let identity = row.infisical { onRevealInfisical(identity) }
                        }
                    )
                }
            }
        }
    }

    private var emptyCopy: String {
        switch filter {
        case .all:
            String(localized: "No sources yet.")
        case .github:
            String(localized: "No GitHub Apps in this filter.")
        case .kubernetes:
            String(localized: "No Kubernetes clusters in this filter.")
        case .infisical:
            String(localized: "No Infisical identities in this filter.")
        case .aws:
            String(localized: "No AWS profiles in this filter.")
        case .kv:
            String(localized: "No KV sources in this filter.")
        }
    }
}

private struct SourceRowView: View {
    let row: SourceRowModel
    let highRisk: Bool
    let isUpdatingHighRisk: Bool
    let onHighRiskChange: @MainActor (Bool) -> Void
    let isChecking: Bool
    let onCheck: () -> Void
    let onEdit: () -> Void
    let onEditLabel: () -> Void
    let onRename: () -> Void
    let onReplace: () -> Void
    let onAvatar: () -> Void
    let onRemove: () -> Void
    let onRevealInfisical: () -> Void

    private var showsCheck: Bool { row.kind == .github || row.kind == .kv || row.kind == .aws }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            HStack(spacing: Theme.Spacing.gutterSM) {
                avatar
                row.nameCopyTarget.view(font: Theme.Typography.titleSM, foreground: Theme.Colors.onSurface)
                    .lineLimit(1)
                    .truncationMode(.middle)

                kindBadge
                    .fixedSize(horizontal: true, vertical: false)
                if highRisk {
                    HighRiskSourceBadge()
                        .fixedSize(horizontal: true, vertical: false)
                }

                ForEach(row.labels.prefix(2)) { label in
                    SettingsLabelChip(name: label.label, risk: label.risk)
                        .help(Text(verbatim: label.label))
                }
                if row.labels.count > 2 {
                    let remaining = row.labels.dropFirst(2)
                    Text(verbatim: "+\(remaining.count)")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .fixedSize(horizontal: true, vertical: false)
                        .help(Text(verbatim: remaining.map(\.label).joined(separator: ", ")))
                }

                Spacer(minLength: Theme.Spacing.gutterSM)
                actions
                    .fixedSize(horizontal: true, vertical: false)
                    .layoutPriority(1)
            }
            identity
                .font(Theme.Typography.monoSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .monospacedDigit()
        }
        .padding(Theme.Spacing.gutterLG)
    }

    private var kindBadge: some View {
        SettingsSourceTypePill(kind: row.kind, title: row.kindLabel)
    }

    private var actions: some View {
        HStack(spacing: Theme.Spacing.gutterXS) {
            if showsCheck {
                SettingsOutlineButton(
                    title: isChecking ? String(localized: "Checking…") : String(localized: "Check"),
                    action: onCheck
                )
                .disabled(isChecking)
            }
            if row.kind == .kv || row.kind == .aws {
                SettingsOutlineButton(title: String(localized: "Edit"), action: onEdit)
            } else {
                editMenu
            }
            SettingsOutlineButton(title: String(localized: "Remove"), role: .destructive, action: onRemove)
        }
    }

    private var editMenu: some View {
        Menu {
            Button(String(localized: "Rename"), action: onRename)
            Button(String(localized: "Replace"), action: onReplace)
            if row.kind == .infisical {
                Button(String(localized: "Reveal secret"), action: onRevealInfisical)
            }
            if row.kind == .github {
                Button(String(localized: "Change avatar…"), action: onAvatar)
            } else {
                Button(String(localized: "Label…"), action: onEditLabel)
            }
            Divider()
            Toggle(
                String(localized: "High-risk secret"),
                isOn: Binding(get: { highRisk }, set: onHighRiskChange)
            )
            .disabled(isUpdatingHighRisk)
        } label: {
            Text("Edit")
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurface)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .background(Theme.Colors.settingsActionFill)
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                        .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                )
        }
        .menuStyle(.borderlessButton)
    }

    @ViewBuilder
    private var identity: some View {
        if let source = row.kv, let uid = row.uidCopyTarget {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: Theme.Spacing.gutterXS) {
                    uid.view()
                    passwordBadge(source.atRestMode)
                    keyNames
                }
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                    HStack(spacing: Theme.Spacing.gutterXS) {
                        uid.view()
                        passwordBadge(source.atRestMode)
                    }
                    ChipFlowLayout(spacing: Theme.Spacing.gutterXS) {
                        keyNames
                    }
                }
            }
        } else if let profile = row.aws, let uid = row.uidCopyTarget {
            HStack(spacing: Theme.Spacing.gutterXS) {
                uid.view()
                Text(verbatim: "·")
                    .accessibilityHidden(true)
                if let key = row.accessKeyCopyTarget {
                    key.view()
                        .lineLimit(1)
                        .truncationMode(.middle)
                } else {
                    Text(verbatim: R2SettingsFormatting.unknownAccessKeyId)
                        .help(String(localized: "Unknown until Check or Edit reads the sealed key"))
                }
                passwordBadge(profile.atRestMode)
            }
        } else if let uid = row.uidCopyTarget {
            HStack(spacing: Theme.Spacing.gutterXS) {
                uid.view()
                    .fixedSize(horizontal: true, vertical: false)
                Text(verbatim: "·")
                    .accessibilityHidden(true)
                subtitle
            }
        } else {
            subtitle
        }
    }

    private var subtitle: some View {
        Text(verbatim: row.subtitle)
            .textSelection(.enabled)
    }

    @ViewBuilder private var keyNames: some View {
        ForEach(row.keyCopyTargets) { target in
            target.view()
                .lineLimit(1)
                .truncationMode(.middle)
                .frame(
                    maxWidth: Theme.Layout.settingsWindowMinWidth - 2 * (Theme.Spacing.gutterXL + Theme.Spacing.gutterLG),
                    alignment: .leading
                )
        }
        if let allKeys = row.allKeysCopyTarget {
            allKeys.view(font: Theme.Typography.labelSM, foreground: Theme.Colors.primary)
                .fixedSize()
        }
    }

    @ViewBuilder
    private func passwordBadge(_ mode: VaultAtRestMode) -> some View {
        if mode == .password {
            Text(UIFormatting.atRestModeLabel(mode))
                .fixedSize(horizontal: true, vertical: false)
        }
    }

    @ViewBuilder
    private var avatar: some View {
        if let avatar = row.avatar, let image = NSImage(data: avatar) {
            Image(nsImage: image)
                .resizable()
                .scaledToFill()
                .frame(
                    width: Theme.Layout.githubAppAvatarSide,
                    height: Theme.Layout.githubAppAvatarSide
                )
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                        .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                )
        } else {
            ZStack {
                RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                    .fill(Theme.Colors.surfaceContainer)
                    .overlay(
                        RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                            .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                    )
                Image(systemName: row.kind.systemImage)
                    .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
            .frame(
                width: Theme.Layout.githubAppAvatarSide,
                height: Theme.Layout.githubAppAvatarSide
            )
        }
    }

}
