import Foundation
import LocalAuthentication
import Testing
@testable import Gate425

struct KVFormModelTests {
    @Test func startsWithOneBlankRowAndCannotSubmit() {
        let model = KVFormModel()
        #expect(model.rows.count == 1 && model.rows[0].isBlank)
        #expect(model.pairs.isEmpty)
        #expect(!model.canSubmit)
    }

    @Test func pairsSkipBlankRowsTrimKeysAndKeepValues() {
        var model = KVFormModel()
        model.name = "app-secrets"
        model.rows = [
            KVFormRow(key: "  APP_TOKEN\n", value: " keep my spaces "),
            KVFormRow(),
            KVFormRow(key: "   ", value: ""),
            KVFormRow(key: "API_SECRET", value: "b"),
        ]
        #expect(model.pairs.map(\.key) == ["APP_TOKEN", "API_SECRET"])
        #expect(model.pairs.map(\.value) == [" keep my spaces ", "b"])
        #expect(model.canSubmit)
    }

    @Test func canSubmitNeedsNameAndARow() {
        var model = KVFormModel()
        model.rows = [KVFormRow(key: "A", value: "1")]
        #expect(!model.canSubmit)
        model.name = "   "
        #expect(!model.canSubmit)
        model.name = "x"
        #expect(model.canSubmit)
        model.rows = [KVFormRow()]
        #expect(!model.canSubmit)
    }

    @Test func addAndRemoveRows() {
        var model = KVFormModel()
        model.addRow()
        #expect(model.rows.count == 2)
        let first = model.rows[0].id
        model.removeRow(id: first)
        #expect(model.rows.count == 1 && model.rows[0].id != first)
        model.removeRow(id: model.rows[0].id)
        #expect(model.rows.count == 1 && model.rows[0].isBlank)
    }

    @Test func validateReportsTheFirstFailure() throws {
        var model = KVFormModel()
        #expect(throws: KVSourceError.nameRequired) { try model.validate() }
        model.name = "n"
        #expect(throws: KVCredential.ValidationError.noFields) { try model.validate() }
        model.rows = [KVFormRow(key: "A", value: "1"), KVFormRow(key: "A", value: "2")]
        #expect(throws: KVCredential.ValidationError.duplicateKey("A")) { try model.validate() }
        model.rows = [KVFormRow(key: "A", value: "")]
        // A row with a key and no value is not blank.
        #expect(throws: KVCredential.ValidationError.emptyValue(key: "A")) { try model.validate() }
        model.rows = [KVFormRow(key: "", value: "v")]
        #expect(throws: KVCredential.ValidationError.invalidKeyName("")) { try model.validate() }
        model.rows = [KVFormRow(key: "9X", value: "v")]
        #expect(throws: KVCredential.ValidationError.invalidKeyName("9X")) { try model.validate() }
        model.name = "  app-secrets "
        model.rows = [KVFormRow(key: "APP_TOKEN", value: "t")]
        let validated = try model.validate()
        #expect(validated.name == "app-secrets")
        #expect(validated.credential.fields == ["APP_TOKEN": "t"])
    }

    @Test func editFormFromCredentialIsSortedAndNeverEmpty() throws {
        let credential = try KVCredential(fields: ["B": "2", "A": "1"])
        let model = KVFormModel(name: "n", credential: credential)
        #expect(model.rows.map(\.key) == ["A", "B"])
        #expect(model.rows.map(\.value) == ["1", "2"])
        #expect(model.name == "n")
        #expect(KVFormModel(name: "n").rows.isEmpty)
    }
}

struct KVSettingsFormattingTests {
    private func record(keys: [String]) -> KVSourceRecord {
        KVSourceRecord(
            id: UUID(uuidString: "7F3A9C12-0000-4000-8000-000000000001")!,
            name: "app-secrets",
            keyNames: keys,
            keychainAccount: "kv-source.7f3a9c12-0000-4000-8000-000000000001",
            createdAt: Date(),
            updatedAt: Date()
        )
    }

    @Test func subtitleShowsUidCountAndKeyNamesOnly() {
        #expect(
            KVSettingsFormatting.subtitle(record(keys: ["app_token", "api_secret"]))
                == "UID: kv_7f3a9c · 2 keys (api_secret, app_token)"
        )
        #expect(KVSettingsFormatting.subtitle(record(keys: ["ONE"])) == "UID: kv_7f3a9c · 1 key (ONE)")
        #expect(
            KVSettingsFormatting.subtitle(record(keys: ["A", "B", "C", "D", "E"]))
                == "UID: kv_7f3a9c · 5 keys (A, B, C, +2)"
        )
    }

    @Test func copyKeysTextHasAllKeysSeparatedBySingleSpaces() {
        #expect(KVSettingsFormatting.copyKeysText(record(keys: ["CF_DNS_TOKEN", "HCLOUD_TOKEN"])) == "CF_DNS_TOKEN HCLOUD_TOKEN")
        #expect(KVSettingsFormatting.copyKeysText(record(keys: ["A", "B", "C", "D", "E"])) == "A B C D E")
        #expect(KVSettingsFormatting.copyKeysText(record(keys: ["ONE"])) == "ONE")
    }

    @Test func copiedLines() {
        #expect(KVSettingsFormatting.copiedLine(.name) == "Copied name.")
        #expect(KVSettingsFormatting.copiedLine(.uid) == "Copied UID.")
        #expect(KVSettingsFormatting.copiedLine(.keys) == "Copied key names.")
    }

    @Test func keysSummaryIsTheKeyHalfOfTheSubtitle() {
        #expect(KVSettingsFormatting.keysSummary(record(keys: ["A", "B", "C", "D"])) == "4 keys (A, B, C, +1)")
    }

    @Test func addFlowStartsOnTheKindOfTheSelectedFilter() {
        #expect(AddSourceKind(filter: .all) == nil)
        #expect(AddSourceKind(filter: .kv) == .kv)
        #expect(AddSourceKind(filter: .kubernetes) == .kubernetes)
        #expect(AddSourceKind(filter: .github) == .github)
        #expect(AddSourceKind(filter: .infisical) == .infisical)
        #expect(AddSourceKind(filter: .aws) == .aws)
        #expect(AddSourceKind(filter: .wallet) == .wallet)
    }

    @Test func checkLine() {
        #expect(KVSettingsFormatting.checkOKLine(name: "n", count: 2) == "n: OK · 2 keys")
        #expect(KVSettingsFormatting.checkOKLine(name: "n", count: 1) == "n: OK · 1 key")
    }

    @Test func errorSentencesNameTheProblemAndNeverTheValue() {
        #expect(KVSettingsFormatting.errorSentence(KVSourceError.nameInUse) == KVSourceError.nameInUse.errorDescription)
        let empty = KVCredential.ValidationError.emptyValue(key: "A")
        #expect(KVSettingsFormatting.errorSentence(empty) == "The value of A is empty.")
        #expect(KVSettingsFormatting.errorSentence(VaultError.cancelled) == "Touch ID was cancelled.")
        #expect(!KVSettingsFormatting.errorSentence(VaultError.keychain(-1)).isEmpty)
    }
}

@MainActor
struct KVEditFlowTests {
    @MainActor
    private final class Harness {
        let suite = "gate425-kv-edit-\(UUID().uuidString)"
        let keyStore = InfisicalMemoryKeyStore()
        var approve = true
        var biometry = true
        var confirmations = 0
        var clock = Date(timeIntervalSince1970: 1_700_000_000)
        /// Whether each handed-out authorization was still valid when the confirmation returned.
        var handedOut: [VaultAuthorization] = []

        var defaults: UserDefaults { UserDefaults(suiteName: suite)! }
        var store: KVSourceStore { KVSourceStore(defaults: defaults) }

        init() {
            UserDefaults(suiteName: suite)!.removePersistentDomain(forName: suite)
        }

        deinit {
            UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite)
        }

        func importer() -> KVSourceImporter {
            KVSourceImporter(
                secretSource: KeychainKVSecretSource(store: keyStore),
                sourceStore: store,
                biometryAvailable: { [self] in biometry },
                confirmWithBiometry: { [self] in
                    confirmations += 1
                    guard approve else { return nil }
                    let authorization = VaultAuthorization(context: LAContext())
                    handedOut.append(authorization)
                    return authorization
                },
                now: { [self] in clock }
            )
        }

        func seed() async throws -> KVSourceRecord {
            let record = try await importer().importSource(
                name: "app-secrets",
                fields: [(key: "APP_TOKEN", value: "t1"), (key: "API_SECRET", value: "s1")]
            )
            confirmations = 0
            handedOut = []
            return record
        }

        func sealed(_ record: KVSourceRecord) throws -> [String: String] {
            try KeychainKVSecretSource(store: keyStore)
                .load(for: record, authorization: VaultAuthorization(context: LAContext()))
                .fields
        }
    }

    @Test func beginEditLoadsValuesUnderOneLiveTouchID() async throws {
        let h = Harness()
        let record = try await h.seed()
        let session = try await h.importer().beginEdit(id: record.id)
        #expect(session.credential.fields == ["APP_TOKEN": "t1", "API_SECRET": "s1"])
        #expect(h.confirmations == 1)
        // The context that read the item stays valid for the Save, until the sheet ends it.
        #expect(h.handedOut.count == 1 && !h.handedOut[0].isInvalidated)
        session.end()
        #expect(h.handedOut[0].isInvalidated)
    }

    @Test func beginEditRefusals() async throws {
        let h = Harness()
        let record = try await h.seed()
        await #expect(throws: VaultError.notConfigured) { try await h.importer().beginEdit(id: UUID()) }
        h.approve = false
        await #expect(throws: VaultError.cancelled) { try await h.importer().beginEdit(id: record.id) }
        h.approve = true
        h.biometry = false
        await #expect(throws: VaultError.noBiometry) { try await h.importer().beginEdit(id: record.id) }
        h.biometry = true
        try h.keyStore.delete(account: record.keychainAccount)
        await #expect(throws: VaultError.notConfigured) { try await h.importer().beginEdit(id: record.id) }
        // A read that failed leaves no live context behind.
        #expect(h.handedOut.allSatisfy { $0.isInvalidated })
    }

    @Test func checkCountsKeysWithOneTouchIDAndEndsIt() async throws {
        let h = Harness()
        let record = try await h.seed()
        let count = try await h.importer().check(id: record.id)
        #expect(count == 2)
        #expect(h.confirmations == 1)
        #expect(h.handedOut.allSatisfy { $0.isInvalidated })
    }

    @Test func checkReportsADamagedItem() async throws {
        let h = Harness()
        let record = try await h.seed()
        var junk = Data("not json".utf8)
        try h.keyStore.store(pkcs1DER: SecretBytes.consuming(&junk), account: record.keychainAccount)
        await #expect(throws: KVCredential.ValidationError.malformedBlob) {
            try await h.importer().check(id: record.id)
        }
    }

    @Test func saveWithTheSessionNeedsNoSecondTouchID() async throws {
        let h = Harness()
        let record = try await h.seed()
        let session = try await h.importer().beginEdit(id: record.id)
        h.clock = h.clock.addingTimeInterval(60)
        let saved = try await h.importer().saveEdit(
            id: record.id,
            name: "renamed",
            fields: [(key: "APP_TOKEN", value: "t2"), (key: "NEW_KEY", value: "n")],
            session: session
        )
        #expect(h.confirmations == 1)
        #expect(saved.name == "renamed" && saved.id == record.id && saved.uid == record.uid)
        #expect(saved.keyNames == ["APP_TOKEN", "NEW_KEY"])
        #expect(saved.createdAt == record.createdAt && saved.updatedAt == h.clock)
        #expect(h.store.sources() == [saved])
        #expect(try h.sealed(saved) == ["APP_TOKEN": "t2", "NEW_KEY": "n"])
    }

    @Test func expiredEndedOrForeignSessionAsksAgain() async throws {
        let h = Harness()
        let record = try await h.seed()
        let fields = [(key: "APP_TOKEN", value: "t2")]

        let session = try await h.importer().beginEdit(id: record.id)
        h.clock = h.clock.addingTimeInterval(KVSourceImporter.editSessionLifetime + 1)
        try await h.importer().saveEdit(id: record.id, name: "app-secrets", fields: fields, session: session)
        #expect(h.confirmations == 2)

        let ended = try await h.importer().beginEdit(id: record.id)
        ended.end()
        try await h.importer().saveEdit(
            id: record.id, name: "app-secrets", fields: [(key: "APP_TOKEN", value: "t3")], session: ended
        )
        #expect(h.confirmations == 4)

        // A fresh session of a different record does not authorize this one.
        let other = try await h.importer().importSource(name: "other", fields: [(key: "O", value: "o")])
        let foreign = try await h.importer().beginEdit(id: other.id)
        let before = h.confirmations
        try await h.importer().saveEdit(
            id: record.id, name: "app-secrets", fields: [(key: "APP_TOKEN", value: "t4")], session: foreign
        )
        #expect(h.confirmations == before + 1)
        #expect(try h.sealed(record) == ["APP_TOKEN": "t4"])
    }

    @Test func aCancelledReconfirmationKeepsTheOldPair() async throws {
        let h = Harness()
        let record = try await h.seed()
        h.approve = false
        await #expect(throws: VaultError.cancelled) {
            try await h.importer().saveEdit(
                id: record.id, name: "x", fields: [(key: "K", value: "v")], session: nil
            )
        }
        #expect(h.store.sources() == [record])
        #expect(try h.sealed(record) == ["APP_TOKEN": "t1", "API_SECRET": "s1"])
    }

    @Test func nameOnlyEditNeedsNoTouchIDAndKeepsTheSecret() async throws {
        let h = Harness()
        let record = try await h.seed()
        h.clock = h.clock.addingTimeInterval(60)
        let saved = try await h.importer().saveEdit(id: record.id, name: " uno ", fields: nil, session: nil)
        #expect(h.confirmations == 0)
        #expect(saved.name == "uno" && saved.keyNames == record.keyNames && saved.updatedAt == h.clock)
        #expect(try h.sealed(saved) == ["APP_TOKEN": "t1", "API_SECRET": "s1"])
    }

    @Test func unchangedSaveWritesNothing() async throws {
        let h = Harness()
        let record = try await h.seed()
        let session = try await h.importer().beginEdit(id: record.id)
        h.clock = h.clock.addingTimeInterval(60)
        let saved = try await h.importer().saveEdit(
            id: record.id,
            name: record.name,
            fields: [(key: "API_SECRET", value: "s1"), (key: "APP_TOKEN", value: "t1")],
            session: session
        )
        #expect(saved == record)
        #expect(h.store.sources() == [record])
        #expect(h.confirmations == 1)
    }

    @Test func fieldsUnchangedButRenamedOnlyRenames() async throws {
        let h = Harness()
        let record = try await h.seed()
        let session = try await h.importer().beginEdit(id: record.id)
        let saved = try await h.importer().saveEdit(
            id: record.id,
            name: "renamed",
            fields: [(key: "API_SECRET", value: "s1"), (key: "APP_TOKEN", value: "t1")],
            session: session
        )
        #expect(saved.name == "renamed" && saved.keyNames == record.keyNames)
        #expect(h.confirmations == 1)
    }

    @Test func invalidInputWritesNothing() async throws {
        let h = Harness()
        let record = try await h.seed()
        let other = try await h.importer().importSource(name: "taken", fields: [(key: "O", value: "o")])
        let session = try await h.importer().beginEdit(id: record.id)
        let good = [(key: "APP_TOKEN", value: "t2")]

        await #expect(throws: KVSourceError.nameInUse) {
            try await h.importer().saveEdit(id: record.id, name: "TAKEN", fields: good, session: session)
        }
        await #expect(throws: KVSourceError.nameInUse) {
            try await h.importer().saveEdit(id: record.id, name: other.uid, fields: good, session: session)
        }
        await #expect(throws: KVSourceError.nameRequired) {
            try await h.importer().saveEdit(id: record.id, name: " ", fields: good, session: session)
        }
        await #expect(throws: KVCredential.ValidationError.noFields) {
            try await h.importer().saveEdit(id: record.id, name: "ok", fields: [], session: session)
        }
        await #expect(throws: KVCredential.ValidationError.duplicateKey("A")) {
            try await h.importer().saveEdit(
                id: record.id, name: "ok", fields: [(key: "A", value: "1"), (key: "A", value: "2")], session: session
            )
        }
        await #expect(throws: VaultError.notConfigured) {
            try await h.importer().saveEdit(id: UUID(), name: "ok", fields: good, session: session)
        }
        #expect(h.store.sources().first { $0.id == record.id } == record)
        #expect(try h.sealed(record) == ["APP_TOKEN": "t1", "API_SECRET": "s1"])
    }
}
