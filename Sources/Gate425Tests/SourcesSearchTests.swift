import AppKit
import Testing
@testable import Gate425

struct SourcesSearchTests {
    @Test(arguments: [0, 1, 2])
    func offersCopyAllOnlyForMultipleKVKeys(count: Int) {
        let id = UUID()
        var (row, _) = fixture(kind: .kv, id: id)
        row.kv = KVSourceRecord(
            id: id, name: row.title, keyNames: Array(["API_ENDPOINT", "SERVICE_TOKEN"].prefix(count)),
            keychainAccount: KVSourceRecord.keychainAccount(for: id),
            createdAt: .distantPast, updatedAt: .distantPast
        )
        #expect(row.keyCopyTargets.map(\.payload) == Array(["API_ENDPOINT", "SERVICE_TOKEN"].prefix(count)))
        #expect(row.allKeysCopyTarget?.payload == (count == 2 ? "API_ENDPOINT SERVICE_TOKEN" : nil))
    }

    @Test(arguments: SettingsSourceKind.allCases)
    @MainActor
    func matchesSourceMetadataWithinTheSelectedProvider(kind: SettingsSourceKind) throws {
        let id = try #require(UUID(uuidString: "7F3A9CB1-CF5E-4222-B07D-79D595831823"))
        let (row, expectedIdentities) = fixture(kind: kind, id: id)
        let filter = try #require(SourceFilter(rawValue: kind.rawValue))
        let otherFilter: SourceFilter = filter == .github ? .aws : .github

        #expect(row.matches(filter: .all, query: "  \(row.title.uppercased())  "))
        #expect(row.matches(filter: filter, query: id.uuidString.lowercased()))
        #expect(row.matches(filter: filter, query: "  "))
        #expect(!row.matches(filter: otherFilter, query: row.title))
        #expect(!row.matches(filter: filter, query: "missing-key"))
        if kind == .kv {
            #expect(row.matches(filter: .all, query: "  automation TEAM "))
            #expect(!row.matches(filter: .aws, query: "Automation Team"))
        }

        let pasteboard = NSPasteboard(name: .init("gate425-test-\(UUID().uuidString)"))
        defer { pasteboard.releaseGlobally() }

        #expect(VersionClipboard.copy(row.nameCopyTarget.payload, to: pasteboard))
        #expect(pasteboard.string(forType: .string) == row.title, "Name of \(kind)")

        let identities = [row.uidCopyTarget, row.accessKeyCopyTarget].compactMap { $0 } + row.keyCopyTargets
        try #require(identities.count == expectedIdentities.count, "Copy targets of \(kind)")
        for (target, expected) in zip(identities, expectedIdentities) {
            #expect(row.matches(filter: filter, query: expected))
            #expect(VersionClipboard.copy(target.payload, to: pasteboard))
            #expect(pasteboard.string(forType: .string) == expected)
        }
    }

    @Test func matchesProviderHostShownInTheSourceList() {
        let id = UUID()
        let row = SourceRowModel(
            id: .infisical(id), title: "Test", kind: .infisical, subtitle: "https://vault.example.test",
            avatar: nil, githubApp: nil, kubernetes: nil, infisical: nil, aws: nil
        )

        #expect(row.matches(filter: .infisical, query: "vault.example.test"))
        #expect(!row.matches(filter: .kubernetes, query: "vault.example.test"))
    }

    private func fixture(kind: SettingsSourceKind, id: UUID) -> (SourceRowModel, [String]) {
        switch kind {
        case .github:
            let app = GitHubAppRecord(
                id: id, appID: "12345", alias: "Long GitHub App Name " + String(repeating: "abc", count: 25),
                atRestMode: .biometric, keychainAccount: "test-app"
            )
            return (SourceRowModel(
                id: .github(id), title: app.displayName, kind: kind, subtitle: "",
                avatar: nil, githubApp: app, kubernetes: nil, infisical: nil, aws: nil
            ), [])
        case .kubernetes:
            let cluster = KubernetesClusterRecord(
                id: id, alias: "Cluster — staging", serverHost: "https://cluster.example.test",
                namespace: "agents", serviceAccount: "gate", keychainAccount: KubernetesClusterRecord.keychainAccount(for: id),
                importedAt: .distantPast
            )
            return (SourceRowModel(
                id: .kubernetes(id), title: cluster.displayName, kind: kind, subtitle: cluster.serverHost,
                avatar: nil, githubApp: nil, kubernetes: cluster, infisical: nil, aws: nil
            ), [])
        case .infisical:
            let identity = InfisicalIdentityRecord(
                id: id, alias: "Secrets — Québec", displayHost: "https://vault.example.test",
                keychainAccount: InfisicalIdentityRecord.keychainAccount(for: id), importedAt: .distantPast
            )
            return (SourceRowModel(
                id: .infisical(id), title: identity.displayName, kind: kind, subtitle: identity.displayHost,
                avatar: nil, githubApp: nil, kubernetes: nil, infisical: identity, aws: nil
            ), ["7f3a9cb1-cf5e-4222-b07d-79d595831823"])
        case .aws:
            let profile = R2ProfileRecord(
                id: id, alias: "Build storage", keychainAccount: R2ProfileRecord.keychainAccount(for: id),
                importedAt: .distantPast, accessKeyId: "AKIATESTCOPYID"
            )
            return (SourceRowModel(
                id: .aws(id), title: profile.displayName, kind: kind, subtitle: "",
                avatar: nil, githubApp: nil, kubernetes: nil, infisical: nil, aws: profile
            ), ["aws_7f3a9c", "AKIATESTCOPYID"])
        case .kv:
            let kv = KVSourceRecord(
                id: id, name: "Stage environment", keyNames: ["SERVICE_TOKEN", "API_ENDPOINT"],
                keychainAccount: KVSourceRecord.keychainAccount(for: id),
                createdAt: .distantPast, updatedAt: .distantPast
            )
            return (SourceRowModel(
                id: .kv(id), title: kv.name, kind: kind, subtitle: "",
                avatar: nil, githubApp: nil, kubernetes: nil, infisical: nil, aws: nil, kv: kv,
                labels: [
                    SourceGroup(label: "Shared", risk: .ordinary, sourceIDs: [id]),
                    SourceGroup(label: "Stage", risk: .ordinary, sourceIDs: [id]),
                    SourceGroup(label: "Automation Team", risk: .ordinary, sourceIDs: [id]),
                ]
            ), ["kv_7f3a9c", "API_ENDPOINT", "SERVICE_TOKEN"])
        }
    }
}
