import Foundation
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
}
