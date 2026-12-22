import Foundation
import Testing
@testable import Gate425

/// Reads the entitlements files from the source tree the tests were built from.
@Suite struct EntitlementsTests {
    /// `Gate425/`: this file is in `Sources/Gate425Tests/`.
    private static let codeFolder = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()

    private static func entitlements(_ path: String) throws -> [String: Any] {
        let data = try Data(contentsOf: codeFolder.appendingPathComponent(path))
        let plist = try PropertyListSerialization.propertyList(from: data, format: nil)
        return try #require(plist as? [String: Any])
    }

    /// App Review asks about or rejects temporary exceptions (#509).
    @Test func noEntitlementsFileCarriesATemporaryException() throws {
        var files: [String] = []
        for folder in ["Resources", "go"] {
            let enumerator = try #require(
                FileManager.default.enumerator(atPath: Self.codeFolder.appendingPathComponent(folder).path)
            )
            for case let name as String in enumerator where name.hasSuffix(".entitlements") {
                files.append("\(folder)/\(name)")
            }
        }
        #expect(files.contains("Resources/Gate425.entitlements"))
        #expect(files.contains("Resources/Gate425CLI.entitlements"))
        for file in files {
            for key in try Self.entitlements(file).keys {
                #expect(!key.contains("temporary-exception"), "\(file): \(key)")
            }
        }
    }

    @Test func theAppMayWriteAChosenFolderAndKeepIt() throws {
        let app = try Self.entitlements("Resources/Gate425.entitlements")
        #expect(app["com.apple.security.files.user-selected.read-write"] as? Bool == true)
        #expect(app["com.apple.security.files.bookmarks.app-scope"] as? Bool == true)
    }

    @Test func theToolClaimsOnlyTheSandboxAndTheAppGroup() throws {
        let tool = try Self.entitlements("Resources/Gate425CLI.entitlements")
        #expect(Set(tool.keys) == ["com.apple.security.app-sandbox", "com.apple.security.application-groups"])
    }

    /// A third App Sandbox key beside `inherit` aborts the process at start.
    @Test func theResumeImageOnlyInheritsTheSandbox() throws {
        let image = try Self.entitlements("Resources/Gate425Resume.entitlements")
        #expect(Set(image.keys) == ["com.apple.security.app-sandbox", "com.apple.security.inherit"])
    }
}
