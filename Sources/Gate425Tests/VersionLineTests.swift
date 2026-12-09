import Foundation
import Testing
@testable import Gate425

@Suite
struct VersionLineTests {
    @Test func versionLineFormatsMarketingBuildAndRevision() {
        let info: [String: Any] = [
            "CFBundleShortVersionString": "0.0.0",
            "CFBundleVersion": "14",
            "GitRevision": "abc1234",
        ]
        #expect(VersionLine.line(info: info) == "gate425 0.0.0 (14) · abc1234")
        #expect(VersionLine.line(info: ["CFBundleShortVersionString": "0.0.0"]) == nil)
    }

    @Test func versionLineServerFieldsOmitMissingKeys() {
        let full: [String: Any] = [
            "CFBundleShortVersionString": "0.0.0",
            "CFBundleVersion": "14",
            "GitRevision": "abc1234",
        ]
        #expect(VersionLine.serverFields(info: full) == [
            "version": "0.0.0",
            "build": "14",
            "commit": "abc1234",
        ])
        #expect(VersionLine.serverFields(info: ["CFBundleShortVersionString": "1.2.3"]) == [
            "version": "1.2.3",
        ])
        #expect(VersionLine.serverFields(info: nil) == [:])
        #expect(VersionLine.catalogBuildLabel(from: [
            "version": "0.0.0",
            "build": "14",
            "commit": "abc1234",
        ]) == "gate425 0.0.0 (14)")
        #expect(VersionLine.catalogBuildLabel(from: ["version": "0.0.0"]) == nil)
        #expect(VersionLine.versionObject([:]) == nil)
        #expect(VersionLine.versionObject(["version": "1.2.3"]) == .object([
            "version": .string("1.2.3"),
        ]))
        #expect(VersionLine.versionObject([
            "version": "0.0.0",
            "build": "14",
            "commit": "abc1234",
            "extra": "ignored",
        ]) == .object([
            "version": .string("0.0.0"),
            "build": .string("14"),
            "commit": .string("abc1234"),
        ]))
    }

    @Test func bundleLocationFollowsASymlinkIntoTheAppLayout() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("gate425-bundle-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let executable = root.appendingPathComponent("Gate425.app/Contents/MacOS/gate425")
        try FileManager.default.createDirectory(
            at: executable.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        FileManager.default.createFile(atPath: executable.path, contents: Data())
        let link = root.appendingPathComponent("via-symlink")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: executable)

        let expected = root.appendingPathComponent("Gate425.app").resolvingSymlinksInPath().path
        #expect(BundleLocation.appBundleURL(executable: link)?.path == expected)

        let loose = root.appendingPathComponent("loose")
        FileManager.default.createFile(atPath: loose.path, contents: Data())
        #expect(BundleLocation.appBundleURL(executable: loose) == nil)
    }
}
