import Foundation
import Security
import Testing
@testable import Gate425

@Suite
struct MCPResumeTests {
    @Test func payloadRoundTrips() throws {
        let original = MCPResume.Payload(clientName: "claude 1.2", line: #"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)
        let encoded = try #require(MCPResume.encode(original))
        let decoded = try #require(MCPResume.decode(encoded))
        #expect(decoded == original)
    }

    @Test func payloadRoundTripsWithNilClientName() throws {
        let original = MCPResume.Payload(clientName: nil, line: "ping-line")
        let encoded = try #require(MCPResume.encode(original))
        let decoded = try #require(MCPResume.decode(encoded))
        #expect(decoded.clientName == nil)
        #expect(decoded.line == "ping-line")
    }

    @Test func garbagePayloadDecodesToNil() {
        #expect(MCPResume.decode("") == nil)
        #expect(MCPResume.decode("!!!") == nil)
        #expect(MCPResume.decode(Data("{}".utf8).base64EncodedString()) == nil)
        let wrongVersion = Data(#"{"v":2,"clientName":null,"line":"x"}"#.utf8).base64EncodedString()
        #expect(MCPResume.decode(wrongVersion) == nil)
        let badName = Data(#"{"v":1,"clientName":123,"line":"x"}"#.utf8).base64EncodedString()
        #expect(MCPResume.decode(badName) == nil)
    }

    @Test func oversizedClientNameIsCapped() throws {
        let long = String(repeating: "a", count: 100)
        #expect(MCPResume.cappedClientName(long)?.count == Gate425MCPSession.maxClientNameLength)

        let encoded = try #require(MCPResume.encode(MCPResume.Payload(clientName: long, line: "x")))
        let decoded = try #require(MCPResume.decode(encoded))
        #expect(decoded.clientName?.count == Gate425MCPSession.maxClientNameLength)
        #expect(decoded.clientName == String(long.prefix(Gate425MCPSession.maxClientNameLength)))
    }

    @Test func decideReexecsOnlyWhenDevInoDifferAndFileExists() {
        let launch = MCPResume.Identity(path: "/tmp/gate425", device: 1, inode: 100)
        #expect(MCPResume.decide(launch: launch, current: nil) == .stay)
        #expect(
            MCPResume.decide(
                launch: launch,
                current: MCPResume.Identity(path: "/tmp/gate425", device: 1, inode: 100)
            ) == .stay
        )
        #expect(
            MCPResume.decide(
                launch: launch,
                current: MCPResume.Identity(path: "/tmp/gate425", device: 1, inode: 200)
            ) == .reexec
        )
        #expect(
            MCPResume.decide(
                launch: launch,
                current: MCPResume.Identity(path: "/tmp/gate425", device: 2, inode: 100)
            ) == .reexec
        )
    }

    /// Never `gate425` itself: a sandboxed process that execs it can trap before `main` (#556).
    @Test func resumeImageSitsBesideTheRunningExecutable() {
        let folder = "/Applications/Gate425.app/Contents/MacOS"
        #expect(MCPResume.resumeImagePath(launchPath: "\(folder)/gate425") == "\(folder)/gate425-resume")
        // The image execs its own successor after the next reinstall.
        #expect(MCPResume.resumeImagePath(launchPath: "\(folder)/gate425-resume") == "\(folder)/gate425-resume")
    }

    @Test func theBuiltAppCarriesTheResumeImage() {
        let image = MCPResumeTests.executable(MCPResume.resumeImageName)
        #expect(FileManager.default.isExecutableFile(atPath: image.path(percentEncoded: false)))
    }

    @Test(.enabled(
        if: !MCPResumeTests.signing("gate425").entitlements.isEmpty,
        "an unsigned build has no entitlements to read"
    ))
    func theSignedResumeImageInheritsTheSandboxAndKeepsTheToolIdentifier() {
        let image = MCPResumeTests.signing(MCPResume.resumeImageName)
        #expect(image.identifier == AgentChannelIdentity.cliSigningIdentifier)
        #expect(
            image.entitlements.subtracting(["com.apple.security.get-task-allow"])
                == ["com.apple.security.app-sandbox", "com.apple.security.inherit"]
        )
    }

    /// An executable in the hosting app's `Contents/MacOS`.
    private static func executable(_ name: String) -> URL {
        Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/\(name)", isDirectory: false)
    }

    private static func signing(_ name: String) -> (identifier: String?, entitlements: Set<String>) {
        var code: SecStaticCode?
        var info: CFDictionary?
        guard SecStaticCodeCreateWithPath(executable(name) as CFURL, SecCSFlags(), &code) == errSecSuccess,
              let code,
              SecCodeCopySigningInformation(
                  code, SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSRequirementInformation), &info
              ) == errSecSuccess,
              let values = info as? [String: Any]
        else { return (nil, []) }
        let entitlements = values[kSecCodeInfoEntitlementsDict as String] as? [String: Any] ?? [:]
        return (values[kSecCodeInfoIdentifier as String] as? String, Set(entitlements.keys))
    }
}
