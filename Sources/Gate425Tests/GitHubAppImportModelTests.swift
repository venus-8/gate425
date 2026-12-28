import Foundation
import Testing
@testable import Gate425

/// Choosing the key file must not start the import (Touch ID); the primary button does,
/// and the avatar chosen meanwhile is saved with the new App.
@MainActor
@Suite(.serialized)
struct GitHubAppImportModelTests {
    private static let png = Data(base64Encoded: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")!
    private static let keyFile = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("key.pem")

    private final class Calls: @unchecked Sendable {
        var count = 0
        var lastAppID: String?
        var lastAlias: String?
    }

    private func makeModel(calls: Calls, fail: Bool = false) -> GitHubAppImportModel {
        GitHubAppImportModel(replacing: nil) { _, appID, alias, _ in
            calls.count += 1
            calls.lastAppID = appID
            calls.lastAlias = alias
            if fail { throw CocoaError(.fileReadUnknown) }
            return GitHubAppRecord(
                id: UUID(), appID: appID, alias: alias, atRestMode: .biometric,
                keychainAccount: "github-app-private-key", keyFingerprintSHA256: nil,
                keyBits: nil, keyImportedAt: nil
            )
        }
    }

    @Test func pickingTheKeyDoesNotImport() {
        let calls = Calls()
        let model = makeModel(calls: calls)
        model.appID = "29110"
        #expect(!model.canSubmit)
        model.pickKey(Self.keyFile)
        #expect(calls.count == 0)
        #expect(model.keyFile == Self.keyFile)
        #expect(!model.canSubmit, "the App needs a name")
        model.alias = "  "
        #expect(!model.canSubmit)
        model.alias = "mini-bot"
        #expect(model.canSubmit)
    }

    @Test func submitImportsOnceAndReturnsTheChosenAvatar() async {
        let calls = Calls()
        let model = makeModel(calls: calls)
        model.appID = " 29110 "
        model.alias = "ci"
        model.pickKey(Self.keyFile)
        model.avatarPick = .ready(Self.png)
        let done = await model.submit(describe: { $0.localizedDescription })
        #expect(calls.count == 1)
        #expect(calls.lastAlias == "ci")
        #expect(done?.avatar == Self.png)
        #expect(done?.record.appID == " 29110 ")
    }

    @Test func submitWithoutKeyOrAppIDDoesNothing() async {
        let calls = Calls()
        let model = makeModel(calls: calls)
        model.appID = "1"
        #expect(await model.submit(describe: { $0.localizedDescription }) == nil)
        model.appID = ""
        model.pickKey(Self.keyFile)
        #expect(await model.submit(describe: { $0.localizedDescription }) == nil)
        #expect(calls.count == 0)
    }

    @Test func failedImportKeepsTheFormAndReportsTheError() async {
        let calls = Calls()
        let model = makeModel(calls: calls, fail: true)
        model.appID = "1"
        model.alias = "ci"
        model.pickKey(Self.keyFile)
        model.avatarPick = .ready(Self.png)
        #expect(await model.submit(describe: { _ in "boom" }) == nil)
        #expect(model.errorMessage == "boom")
        #expect(model.keyFile == Self.keyFile)
        #expect(model.avatarPick == .ready(Self.png))
    }

    @Test func avatarStoreReplaceSetsChangesAndRemoves() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("gate425-avatar-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = GitHubAppAvatarStore(directory: directory)
        let id = UUID()
        try store.replace(Self.png, for: id)
        #expect(store.load(id) == Self.png)
        let other = Self.png + Data([0])
        try store.replace(other, for: id)
        #expect(store.load(id) == other)
        try store.replace(nil, for: id)
        #expect(store.load(id) == nil)
    }

    @Test func avatarLoadFromFileAcceptsImagesOnly() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("gate425-avatar-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let image = directory.appendingPathComponent("a.png")
        let text = directory.appendingPathComponent("a.txt")
        try Self.png.write(to: image)
        try Data("hello".utf8).write(to: text)
        #expect(GitHubAppAvatar.load(file: image) == .image(Self.png))
        #expect(GitHubAppAvatar.load(file: text) == .missing)
        #expect(GitHubAppAvatar.load(file: image, maxBytes: 4) == .missing)
        #expect(GitHubAppAvatar.load(file: directory.appendingPathComponent("none.png")) == .missing)
    }
}
