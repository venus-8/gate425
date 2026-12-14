import Foundation
import Testing
@testable import Gate425

struct SourcesSearchTests {
    @Test func matchesSourceMetadataWithinTheSelectedProvider() {
        let id = UUID(uuidString: "7F3A9CB1-CF5E-4222-B07D-79D595831823")!
        let kv = KVSourceRecord(
            id: id,
            name: "Example source",
            keyNames: ["SERVICE_TOKEN"],
            keychainAccount: KVSourceRecord.keychainAccount(for: id),
            createdAt: .distantPast,
            updatedAt: .distantPast
        )
        let row = SourceRowModel(
            id: .kv(id), title: kv.name, chip: .kv, subtitle: "",
            avatar: nil, githubApp: nil, kubernetes: nil, infisical: nil, aws: nil, wallet: nil, kv: kv
        )

        #expect(row.matches(filter: .all, query: "  EXAMPLE  "))
        #expect(row.matches(filter: .kv, query: "kv_7f3a9c"))
        #expect(row.matches(filter: .kv, query: id.uuidString.lowercased()))
        #expect(row.matches(filter: .kv, query: "SERVICE_TOKEN"))
        #expect(row.matches(filter: .kv, query: "  "))
        #expect(!row.matches(filter: .github, query: "SERVICE_TOKEN"))
        #expect(!row.matches(filter: .kv, query: "missing-key"))
    }

    @Test func matchesProviderHostShownInTheSourceList() {
        let id = UUID()
        let row = SourceRowModel(
            id: .infisical(id), title: "Test", chip: .infisical, subtitle: "https://vault.example.test",
            avatar: nil, githubApp: nil, kubernetes: nil, infisical: nil, aws: nil, wallet: nil
        )

        #expect(row.matches(filter: .infisical, query: "vault.example.test"))
        #expect(!row.matches(filter: .kubernetes, query: "vault.example.test"))
    }
}
