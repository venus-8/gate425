import Foundation
import LocalAuthentication
import Testing
@testable import Gate425

struct KVCredentialTests {
    private func secret(_ text: String) -> SecretBytes {
        var data = Data(text.utf8)
        return SecretBytes.consuming(&data)
    }

    @Test func roundTripKeepsEveryField() throws {
        let credential = try KVCredential(fields: [
            "CF_DNS_TOKEN": "tok'en with \"quotes\" and /slash",
            "HCLOUD_TOKEN": "héllo ✓\nline2",
        ])
        let blob = try credential.serialize()
        defer { blob.wipe() }
        let restored = try KVCredential.deserialize(blob)
        #expect(restored == credential)
        #expect(restored.keyNames == ["CF_DNS_TOKEN", "HCLOUD_TOKEN"])
    }

    @Test func serializeIsSortedEnvelope() throws {
        let blob = try KVCredential(fields: ["B": "2", "A": "1"]).serialize()
        defer { blob.wipe() }
        let text = blob.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
        #expect(text == #"{"fields":{"A":"1","B":"2"}}"#)
    }

    @Test func keyNameRule() {
        for good in ["A", "_", "_x", "CF_DNS_TOKEN", "a1_B2", String(repeating: "A", count: 128)] {
            #expect(KVCredential.isValidKeyName(good), "\(good)")
        }
        for bad in ["", "1A", "A-B", "A B", "A.B", "é", "A\n", String(repeating: "A", count: 129)] {
            #expect(!KVCredential.isValidKeyName(bad), "\(bad)")
        }
    }

    @Test func rejectsNoFieldsAndTooMany() throws {
        #expect(throws: KVCredential.ValidationError.noFields) { try KVCredential(fields: [:]) }
        var hundred: [String: String] = [:]
        for index in 0..<100 { hundred["K\(index)"] = "v" }
        _ = try KVCredential(fields: hundred)
        hundred["K100"] = "v"
        #expect(throws: KVCredential.ValidationError.tooManyFields(count: 101)) {
            try KVCredential(fields: hundred)
        }
    }

    @Test func rejectsBadKeyAndDuplicate() {
        #expect(throws: KVCredential.ValidationError.invalidKeyName("1BAD")) {
            try KVCredential(fields: ["1BAD": "v"])
        }
        #expect(throws: KVCredential.ValidationError.duplicateKey("A")) {
            try KVCredential(pairs: [(key: "A", value: "1"), (key: "A", value: "2")])
        }
    }

    @Test func valueRules() throws {
        #expect(throws: KVCredential.ValidationError.emptyValue(key: "A")) {
            try KVCredential(fields: ["A": ""])
        }
        #expect(throws: KVCredential.ValidationError.valueContainsNUL(key: "A")) {
            try KVCredential(fields: ["A": "a\u{0}b"])
        }
        // 64 KiB exactly passes; one more byte fails. Multi-byte text counts in bytes.
        _ = try KVCredential(fields: ["A": String(repeating: "x", count: 65_536)])
        #expect(throws: KVCredential.ValidationError.valueTooLarge(key: "A")) {
            try KVCredential(fields: ["A": String(repeating: "x", count: 65_537)])
        }
        #expect(throws: KVCredential.ValidationError.valueTooLarge(key: "A")) {
            try KVCredential(fields: ["A": String(repeating: "é", count: 32_769)])
        }
    }

    @Test func errorsCarryMessagesAndDescriptionRedactsValues() throws {
        #expect(KVCredential.ValidationError.invalidKeyName("1BAD").errorDescription?.contains("1BAD") == true)
        #expect(KVCredential.ValidationError.noFields.errorDescription?.isEmpty == false)
        let credential = try KVCredential(fields: ["A": "MUST-NOT-APPEAR"])
        #expect(!"\(credential)".contains("MUST-NOT-APPEAR"))
        #expect(!credential.debugDescription.contains("MUST-NOT-APPEAR"))
        #expect("\(credential)".contains("A"))
    }

    @Test func deserializeRefusesMalformedBlobs() {
        for text in ["", "not json", "[]", #"{"fields":{}}"#, #"{"fields":{"1A":"v"}}"#, #"{"other":1}"#] {
            let blob = secret(text)
            defer { blob.wipe() }
            #expect(throws: KVCredential.ValidationError.self) { try KVCredential.deserialize(blob) }
        }
    }
}

struct KVSourceRecordTests {
    private func record(name: String = "cloudflare-denis", id: UUID = UUID()) -> KVSourceRecord {
        KVSourceRecord(
            id: id,
            name: name,
            keyNames: ["HCLOUD_TOKEN", "CF_DNS_TOKEN", "CF_DNS_TOKEN"],
            keychainAccount: KVSourceRecord.keychainAccount(for: id),
            createdAt: Date(timeIntervalSince1970: 1_700_000_000),
            updatedAt: Date(timeIntervalSince1970: 1_700_000_100)
        )
    }

    @Test func uidFormat() throws {
        let id = try #require(UUID(uuidString: "7F3A9C12-0000-4000-8000-000000000000"))
        #expect(KVSourceRecord.uid(for: id) == "kv_7f3a9c")
        for _ in 0..<50 {
            let uid = KVSourceRecord.uid(for: UUID())
            #expect(uid.wholeMatch(of: /kv_[0-9a-f]{6}/) != nil, "\(uid)")
        }
    }

    @Test func keychainAccountIsKVSourceUUIDLowercase() {
        let id = UUID()
        let value = record(id: id)
        #expect(value.keychainAccount == "kv-source." + id.uuidString.lowercased())
        #expect(value.uid == KVSourceRecord.uid(for: id))
    }

    @Test func keyNamesAreSortedUnique() {
        #expect(record().keyNames == ["CF_DNS_TOKEN", "HCLOUD_TOKEN"])
    }

    @Test func codableRoundTrip() throws {
        let original = record()
        let data = try JSONEncoder().encode(original)
        #expect(try JSONDecoder().decode(KVSourceRecord.self, from: data) == original)
    }

    @Test func nameRules() throws {
        #expect(try KVSourceRecord.normalizedName("  cf  ") == "cf")
        #expect(throws: KVSourceError.nameRequired) { try KVSourceRecord.normalizedName("   ") }
        #expect(throws: KVSourceError.nameInvalid) { try KVSourceRecord.normalizedName("a\nb") }
        #expect(throws: KVSourceError.nameInvalid) {
            try KVSourceRecord.normalizedName(String(repeating: "a", count: 101))
        }
    }

    @Test func strictDecodeRefusesMismatchedAccountBadNameAndBadKeys() throws {
        func decode(_ mutate: (inout [String: Any]) -> Void) throws -> KVSourceRecord {
            let data = try JSONEncoder().encode(record())
            var object = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
            mutate(&object)
            return try JSONDecoder().decode(
                KVSourceRecord.self,
                from: JSONSerialization.data(withJSONObject: object)
            )
        }
        _ = try decode { _ in }
        #expect(throws: DecodingError.self) { try decode { $0["keychainAccount"] = "kv-source.other" } }
        #expect(throws: DecodingError.self) { try decode { $0["name"] = "  padded " } }
        #expect(throws: DecodingError.self) { try decode { $0["name"] = "" } }
        #expect(throws: DecodingError.self) { try decode { $0["keyNames"] = ["B", "A"] } }
        #expect(throws: DecodingError.self) { try decode { $0["keyNames"] = ["1BAD"] } }
    }
}

struct KVSourceStoreTests {
    private func withDefaults(_ body: (UserDefaults) throws -> Void) rethrows {
        let suite = "gate425-kv-store-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        defer { defaults.removePersistentDomain(forName: suite) }
        try body(defaults)
    }

    private func record(_ name: String, id: UUID = UUID(), keys: [String] = ["A"]) -> KVSourceRecord {
        KVSourceRecord(
            id: id,
            name: name,
            keyNames: keys,
            keychainAccount: KVSourceRecord.keychainAccount(for: id),
            createdAt: Date(timeIntervalSince1970: 1_700_000_000),
            updatedAt: Date(timeIntervalSince1970: 1_700_000_000)
        )
    }

    @Test func userDefaultsKey() {
        #expect(KVSourceStore.sourcesKey == "vault.kvSources")
    }

    @Test func roundTripUpsertAndRemove() {
        withDefaults { defaults in
            let store = KVSourceStore(defaults: defaults)
            #expect(store.sources().isEmpty)
            let first = record("one")
            let second = record("two", keys: ["B", "A"])
            store.upsert(first)
            store.upsert(second)
            #expect(store.sources() == [first, second])
            var renamed = first
            renamed.name = "uno"
            store.upsert(renamed)
            #expect(store.sources() == [renamed, second])
            store.remove(id: first.id)
            #expect(store.sources() == [second])
        }
    }

    @Test func undecodableAndRepeatedRecordsAreLeftOut() throws {
        try withDefaults { defaults in
            let store = KVSourceStore(defaults: defaults)
            let good = record("good")
            var bad = try #require(
                JSONSerialization.jsonObject(with: JSONEncoder().encode(record("bad"))) as? [String: Any]
            )
            bad["keychainAccount"] = "kv-source.wrong"
            let goodObject = try #require(
                JSONSerialization.jsonObject(with: JSONEncoder().encode(good)) as? [String: Any]
            )
            let data = try JSONSerialization.data(withJSONObject: [goodObject, bad, goodObject])
            defaults.set(data, forKey: KVSourceStore.sourcesKey)
            #expect(store.sources() == [good])
        }
    }

    @Test func nameCollisionIsCaseInsensitiveAndCoversUidAndId() {
        let one = record("Cloudflare-Denis")
        let list = [one, record("other")]
        #expect(KVSourceStore.isNameTaken("cloudflare-denis", in: list))
        #expect(KVSourceStore.isNameTaken(one.uid.uppercased(), in: list))
        #expect(KVSourceStore.isNameTaken(one.idText, in: list))
        #expect(!KVSourceStore.isNameTaken("cloudflare-denis", excluding: one.id, in: list))
        #expect(!KVSourceStore.isNameTaken("fresh", in: list))
    }

    @Test func lookupByNameIsExactAndCaseSensitive() {
        let one = record("cf")
        let two = record("hetzner")
        #expect(KVSourceStore.lookup(name: "cf", in: [one, two]) == .found(one))
        #expect(KVSourceStore.lookup(name: "CF", in: [one, two]) == .notFound)
        #expect(KVSourceStore.lookup(name: "c", in: [one, two]) == .notFound)
        #expect(KVSourceStore.lookup(name: "cf", in: []) == .notFound)
        #expect(KVSourceStore.lookup(name: "cf", in: [one, record("cf")]) == .ambiguous)
    }

    @Test func lookupByUidIsExactAndCaseSensitive() {
        let one = record("cf")
        let two = record("hetzner")
        #expect(KVSourceStore.lookup(uid: two.uid, in: [one, two]) == .found(two))
        #expect(KVSourceStore.lookup(uid: two.uid.uppercased(), in: [one, two]) == .notFound)
        #expect(KVSourceStore.lookup(uid: "kv_000000x", in: [one, two]) == .notFound)
        #expect(KVSourceStore.lookup(uid: "", in: [one, two]) == .notFound)
    }

    @Test func lookupByUidMatchingTwoRecordsIsAmbiguousNeverFirstHit() throws {
        let a = try #require(UUID(uuidString: "7F3A9C12-0000-4000-8000-000000000001"))
        let b = try #require(UUID(uuidString: "7F3A9C99-1111-4000-8000-000000000002"))
        let first = record("first", id: a)
        let second = record("second", id: b)
        #expect(first.uid == second.uid)
        #expect(KVSourceStore.lookup(uid: "kv_7f3a9c", in: [first, second]) == .ambiguous)
        #expect(KVSourceStore.lookup(name: "second", in: [first, second]) == .found(second))
    }

    @Test func storeLookupReadsUserDefaults() {
        withDefaults { defaults in
            let store = KVSourceStore(defaults: defaults)
            let one = record("cf")
            store.upsert(one)
            #expect(store.lookup(name: "cf") == .found(one))
            #expect(store.lookup(uid: one.uid) == .found(one))
            #expect(store.lookup(uid: "kv_ffffff") == .notFound)
        }
    }
}

struct KVSecretSourceTests {
    private func record() -> KVSourceRecord {
        let id = UUID()
        return KVSourceRecord(
            id: id,
            name: "cf",
            keyNames: ["A"],
            keychainAccount: KVSourceRecord.keychainAccount(for: id),
            createdAt: Date(),
            updatedAt: Date()
        )
    }

    @Test func storeLoadRemoveRoundTripUnderRecordAccount() throws {
        let keyStore = InfisicalMemoryKeyStore()
        let source = KeychainKVSecretSource(store: keyStore)
        let rec = record()
        let credential = try KVCredential(fields: ["A": "one", "B": "two"])
        try source.store(credential, for: rec)
        #expect(keyStore.accounts == [rec.keychainAccount])
        let loaded = try source.load(for: rec, authorization: VaultAuthorization(context: LAContext()))
        #expect(loaded == credential)
        try source.remove(for: rec)
        #expect(keyStore.accounts.isEmpty)
        #expect(throws: VaultError.notConfigured) {
            try source.load(for: rec, authorization: VaultAuthorization(context: LAContext()))
        }
        try source.remove(for: rec)
    }
}

@MainActor
struct KVSourceImporterTests {
    @MainActor
    private final class Harness {
        var ids: [UUID] = []
        let suite = "gate425-kv-import-\(UUID().uuidString)"
        let keyStore = InfisicalMemoryKeyStore()
        var biometry = true
        var approve = true
        var confirmations = 0
        var clock = Date(timeIntervalSince1970: 1_700_000_000)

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
                    return approve ? VaultAuthorization(context: LAContext()) : nil
                },
                now: { [self] in clock },
                makeID: { [self] in ids.isEmpty ? UUID() : ids.removeFirst() }
            )
        }

        func loaded(_ record: KVSourceRecord) throws -> KVCredential {
            try KeychainKVSecretSource(store: keyStore)
                .load(for: record, authorization: VaultAuthorization(context: LAContext()))
        }
    }

    private let fields = [(key: "CF_DNS_TOKEN", value: "t1"), (key: "HCLOUD_TOKEN", value: "t2")]

    @Test func importSealsFieldsAndAppendsRecord() async throws {
        let h = Harness()
        let record = try await h.importer().importSource(name: "  cloudflare-denis ", fields: fields)
        #expect(record.name == "cloudflare-denis")
        #expect(record.keyNames == ["CF_DNS_TOKEN", "HCLOUD_TOKEN"])
        #expect(record.createdAt == h.clock && record.updatedAt == h.clock)
        #expect(h.store.sources() == [record])
        #expect(h.keyStore.accounts == [record.keychainAccount])
        #expect(try h.loaded(record).fields == ["CF_DNS_TOKEN": "t1", "HCLOUD_TOKEN": "t2"])
        #expect(h.confirmations == 1)
    }

    @Test func validationAndNameFailuresWriteNothingAndSkipTouchID() async throws {
        let h = Harness()
        let importer = h.importer()
        await #expect(throws: KVSourceError.nameRequired) { try await importer.importSource(name: " ", fields: fields) }
        await #expect(throws: KVCredential.ValidationError.noFields) {
            try await importer.importSource(name: "a", fields: [])
        }
        await #expect(throws: KVCredential.ValidationError.invalidKeyName("1X")) {
            try await importer.importSource(name: "a", fields: [(key: "1X", value: "v")])
        }
        _ = try await importer.importSource(name: "Cf", fields: fields)
        await #expect(throws: KVSourceError.nameInUse) { try await importer.importSource(name: "cf", fields: fields) }
        #expect(h.confirmations == 1)
        #expect(h.store.sources().count == 1)
        #expect(h.keyStore.accounts.count == 1)
    }

    @Test func noBiometryOrCancelledWritesNothing() async {
        let h = Harness()
        h.biometry = false
        await #expect(throws: VaultError.noBiometry) { try await h.importer().importSource(name: "a", fields: fields) }
        h.biometry = true
        h.approve = false
        await #expect(throws: VaultError.cancelled) { try await h.importer().importSource(name: "a", fields: fields) }
        #expect(h.store.sources().isEmpty)
        #expect(h.keyStore.accounts.isEmpty)
    }

    @Test func replaceSwapsTheWholeFieldSetKeepingIdentity() async throws {
        let h = Harness()
        let original = try await h.importer().importSource(name: "cf", fields: fields)
        h.clock = h.clock.addingTimeInterval(60)
        let replaced = try await h.importer().replaceFields(id: original.id, fields: [(key: "NEW_KEY", value: "n")])
        #expect(replaced.id == original.id && replaced.uid == original.uid && replaced.name == "cf")
        #expect(replaced.createdAt == original.createdAt)
        #expect(replaced.updatedAt == h.clock)
        #expect(replaced.keyNames == ["NEW_KEY"])
        #expect(h.store.sources() == [replaced])
        #expect(try h.loaded(replaced).fields == ["NEW_KEY": "n"])
        #expect(h.confirmations == 2)
    }

    @Test func replaceRefusalsLeaveTheOldPairIntact() async throws {
        let h = Harness()
        let original = try await h.importer().importSource(name: "cf", fields: fields)
        await #expect(throws: VaultError.notConfigured) {
            try await h.importer().replaceFields(id: UUID(), fields: fields)
        }
        await #expect(throws: KVCredential.ValidationError.noFields) {
            try await h.importer().replaceFields(id: original.id, fields: [])
        }
        h.approve = false
        await #expect(throws: VaultError.cancelled) {
            try await h.importer().replaceFields(id: original.id, fields: [(key: "X", value: "x")])
        }
        #expect(h.store.sources() == [original])
        #expect(try h.loaded(original).keyNames == ["CF_DNS_TOKEN", "HCLOUD_TOKEN"])
    }

    @Test func renameNeedsNoTouchIDAndKeepsSecret() async throws {
        let h = Harness()
        let one = try await h.importer().importSource(name: "one", fields: fields)
        let two = try await h.importer().importSource(name: "two", fields: fields)
        let before = h.confirmations
        let renamed = try h.importer().rename(id: one.id, to: "  uno ")
        #expect(renamed.name == "uno" && renamed.id == one.id)
        #expect(h.store.sources().map(\.name) == ["uno", "two"])
        #expect(try h.importer().rename(id: one.id, to: "uno") == renamed)
        #expect(throws: KVSourceError.nameInUse) { try h.importer().rename(id: one.id, to: "TWO") }
        #expect(throws: KVSourceError.nameInUse) { try h.importer().rename(id: one.id, to: two.uid) }
        #expect(throws: KVSourceError.nameRequired) { try h.importer().rename(id: one.id, to: "") }
        #expect(throws: VaultError.notConfigured) { try h.importer().rename(id: UUID(), to: "x") }
        #expect(h.confirmations == before)
        #expect(try h.loaded(renamed).fields == ["CF_DNS_TOKEN": "t1", "HCLOUD_TOKEN": "t2"])
    }

    @Test func uidCollisionAtImportDerivesAFreshId() async throws {
        let h = Harness()
        let taken = try #require(UUID(uuidString: "7F3A9C12-0000-4000-8000-000000000001"))
        let colliding = try #require(UUID(uuidString: "7F3A9C99-1111-4000-8000-000000000002"))
        let fresh = try #require(UUID(uuidString: "AAAAAA99-1111-4000-8000-000000000003"))
        h.ids = [taken]
        let first = try await h.importer().importSource(name: "one", fields: fields)
        #expect(first.id == taken && first.uid == "kv_7f3a9c")
        h.ids = [colliding, colliding, fresh]
        let second = try await h.importer().importSource(name: "two", fields: fields)
        #expect(second.id == fresh && second.uid == "kv_aaaaaa")
        #expect(h.store.lookup(uid: "kv_7f3a9c") == .found(first))
        #expect(h.store.lookup(uid: "kv_aaaaaa") == .found(second))
        let uids = Set(h.store.sources().map(\.uid))
        #expect(uids.count == 2)
    }

    @Test func removeDeletesKeychainItemAndRecord() async throws {
        let h = Harness()
        let one = try await h.importer().importSource(name: "one", fields: fields)
        let two = try await h.importer().importSource(name: "two", fields: fields)
        try h.importer().remove(id: one.id)
        #expect(h.store.sources() == [two])
        #expect(h.keyStore.accounts == [two.keychainAccount])
        #expect(throws: VaultError.notConfigured) { try h.importer().remove(id: one.id) }
    }
}
