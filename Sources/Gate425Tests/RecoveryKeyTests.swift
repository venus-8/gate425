import AppKit
import Foundation
import Testing
@testable import Gate425

/// The text form of a backup's key, and what the Copy button leaves on the pasteboard.
struct RecoveryKeyTests {
    private func bytes(_ key: RecoveryKey) -> Data {
        key.bytes.withUnsafeBytes { Data($0) }
    }

    @Test func textIsFourteenGroupsOfFourThatParseBack() throws {
        for _ in 0..<50 {
            let key = try RecoveryKey.generate()
            let groups = key.text.split(separator: "-")
            #expect(groups.count == 14)
            #expect(groups.allSatisfy { $0.count == 4 })
            #expect(try bytes(RecoveryKey.parse(key.text)) == bytes(key))
        }
    }

    @Test func keysAreNotRepeated() throws {
        #expect(try bytes(RecoveryKey.generate()) != bytes(RecoveryKey.generate()))
    }

    @Test func parsingIgnoresCaseSpacesAndDashes() throws {
        let key = try RecoveryKey.generate()
        let plain = key.text.replacingOccurrences(of: "-", with: "")
        for variant in [
            plain,
            plain.lowercased(),
            key.text.lowercased().replacingOccurrences(of: "-", with: "  "),
            " \n" + key.text.replacingOccurrences(of: "-", with: " – ") + "\n",
        ] {
            #expect(try bytes(RecoveryKey.parse(variant)) == bytes(key))
        }
    }

    @Test func oneWrongCharacterIsATypoNotAnotherKey() throws {
        let plain = Array(try RecoveryKey.generate().text.replacingOccurrences(of: "-", with: ""))
        for index in plain.indices {
            var changed = plain
            changed[index] = changed[index] == "A" ? "B" : "A"
            #expect(throws: RecoveryKey.ParseError.checksumMismatch) {
                try RecoveryKey.parse(String(changed))
            }
        }
    }

    @Test func otherMistakesAreNamed() throws {
        let plain = try RecoveryKey.generate().text.replacingOccurrences(of: "-", with: "")
        #expect(throws: RecoveryKey.ParseError.empty) { try RecoveryKey.parse("  - ") }
        #expect(throws: RecoveryKey.ParseError.wrongLength(55)) { try RecoveryKey.parse(String(plain.dropLast())) }
        #expect(throws: RecoveryKey.ParseError.wrongLength(57)) { try RecoveryKey.parse(plain + "A") }
        #expect(throws: RecoveryKey.ParseError.invalidCharacter("0")) { try RecoveryKey.parse("0" + plain.dropFirst()) }
    }

    @MainActor
    @Test func copyIsMarkedConcealedAndClearedLater() async throws {
        let pasteboard = NSPasteboard(name: NSPasteboard.Name("gate425-tests-\(UUID().uuidString)"))
        defer { pasteboard.releaseGlobally() }
        RecoveryKeyPasteboard.copy("SYNTHETIC-KEY", to: pasteboard, clearingAfter: .milliseconds(100))
        #expect(pasteboard.string(forType: .string) == "SYNTHETIC-KEY")
        #expect(pasteboard.types?.contains(RecoveryKeyPasteboard.concealedType) == true)
        try await Task.sleep(for: .milliseconds(600))
        #expect(pasteboard.string(forType: .string) == nil)
    }

    @MainActor
    @Test func clearingLeavesWhatWasCopiedSince() async throws {
        let pasteboard = NSPasteboard(name: NSPasteboard.Name("gate425-tests-\(UUID().uuidString)"))
        defer { pasteboard.releaseGlobally() }
        RecoveryKeyPasteboard.copy("SYNTHETIC-KEY", to: pasteboard, clearingAfter: .milliseconds(100))
        pasteboard.clearContents()
        pasteboard.setString("something else", forType: .string)
        try await Task.sleep(for: .milliseconds(600))
        #expect(pasteboard.string(forType: .string) == "something else")
    }
}
