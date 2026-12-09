import SwiftUI

/// 30-day History screen inside the grants window. Loads ``HistoryStore.fetchAll`` off the
/// main actor when the screen opens; Mac filter applies; row opens ``RequestDetailView``.
struct HistoryView: View {
    let store: HistoryStore
    let macFilter: GrantsMacFilter
    let pairedRelays: [PairedRelay]
    let liveGrantIDs: Set<GrantSummary.ID>
    let onBack: () -> Void
    let onOpenGrant: (GrantSummary.ID) -> Void

    @State private var requests: [RecentGateRequest] = []
    @State private var selectedRequestID: RecentGateRequest.ID?

    private var selectedRequest: RecentGateRequest? {
        guard let selectedRequestID else { return nil }
        return requests.first { $0.id == selectedRequestID }
    }

    private var filtered: [RecentGateRequest] {
        requests.filter { macFilter.matches(host: $0.host) }
    }

    private var daySections: [HistoryDaySection] {
        HistoryDaySection.group(filtered)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let request = selectedRequest {
                RequestDetailView(
                    request: request,
                    pairedRelays: pairedRelays,
                    liveGrantID: request.grantID.flatMap { liveGrantIDs.contains($0) ? $0 : nil },
                    onBack: { selectedRequestID = nil },
                    onOpenGrant: onOpenGrant,
                    backLabel: String(localized: "History")
                )
            } else {
                HistoryListHeader(onBack: onBack)
                ScrollView {
                    HistoryListContent(
                        sections: daySections,
                        pairedRelays: pairedRelays,
                        onSelect: { selectedRequestID = $0 }
                    )
                    .padding(Theme.Spacing.gutterXL)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .background(Theme.Colors.surface)
        // Parent mounts this view when History opens; remount refreshes on reopen.
        .task {
            let rows = await store.fetchAll()
            let mapped = rows.map { HistoryEventMapping.recentGateRequest(from: $0) }
            requests = mapped
        }
    }
}

/// Back chrome for the History list (same pattern as grant / request detail headers).
struct HistoryListHeader: View {
    let onBack: () -> Void

    var body: some View {
        HStack(spacing: Theme.Spacing.gutterMD) {
            Button(action: onBack) {
                HStack(spacing: Theme.Spacing.gutterXS) {
                    Image(systemName: "chevron.left")
                        .font(.system(size: Theme.Layout.grantDetailNavGlyphPointSize, weight: .semibold))
                    Text("Grants")
                        .font(Theme.Typography.labelSM)
                }
                .foregroundStyle(Theme.Colors.primary)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            Text(String(localized: "History"))
                .font(Theme.Typography.titleSM)
                .foregroundStyle(Theme.Colors.onSurface)

            Spacer(minLength: 0)
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterSM)
        .background(Theme.Colors.surfaceContainerLow)
        .overlay(alignment: .bottom) {
            Rectangle()
                .fill(Theme.Colors.outlineVariant)
                .frame(height: Theme.Layout.hairline)
        }
    }
}

/// Day-grouped History rows. Shared shape for the live view.
struct HistoryListContent: View {
    let sections: [HistoryDaySection]
    let pairedRelays: [PairedRelay]
    var onSelect: (RecentGateRequest.ID) -> Void = { _ in }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterLG) {
            if sections.isEmpty {
                Text(String(localized: "No requests in the last 30 days"))
                    .font(Theme.Typography.bodyMD)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, Theme.Spacing.gutterSM)
            } else {
                ForEach(sections) { section in
                    VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                        Text(section.title)
                            .font(Theme.Typography.labelSM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                            .tracking(0.2)
                        VStack(spacing: 0) {
                            ForEach(Array(section.requests.enumerated()), id: \.element.id) { index, request in
                                if index > 0 {
                                    Rectangle()
                                        .fill(Theme.Colors.outlineVariant)
                                        .frame(height: Theme.Layout.hairline)
                                }
                                let label = GrantsMacFilter.hostLabel(
                                    host: request.host,
                                    pairedRelays: pairedRelays
                                )
                                RecentRequestRowView(
                                    time: request.time,
                                    primaryLabel: UIFormatting.gateRecentPrimaryLine(
                                        macName: UIFormatting.macHostDisplayName(label),
                                        clientProduct: request.clientProduct
                                    ),
                                    detailLine: UIFormatting.gateRecentDetailLine(
                                        op: request.op,
                                        target: request.target
                                    ),
                                    outcome: request.outcome,
                                    onSelect: { onSelect(request.id) }
                                )
                            }
                        }
                        .background(Theme.Colors.surfaceContainerLow)
                        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                        )
                    }
                }
            }
        }
    }
}

/// One calendar day of history rows, newest day first.
struct HistoryDaySection: Identifiable, Equatable {
    let id: Date
    let title: String
    let requests: [RecentGateRequest]

    static func group(_ requests: [RecentGateRequest], calendar: Calendar = .current) -> [HistoryDaySection] {
        let grouped = Dictionary(grouping: requests) { request in
            calendar.startOfDay(for: request.time)
        }
        return grouped.keys.sorted(by: >).map { day in
            let rows = (grouped[day] ?? []).sorted { lhs, rhs in
                if lhs.time != rhs.time { return lhs.time > rhs.time }
                return lhs.id.uuidString > rhs.id.uuidString
            }
            return HistoryDaySection(
                id: day,
                title: day.formatted(.dateTime.weekday(.wide).month(.abbreviated).day()),
                requests: rows
            )
        }
    }
}
