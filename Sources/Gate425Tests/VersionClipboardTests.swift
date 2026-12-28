import AppKit
import Testing
@testable import Gate425

struct VersionClipboardTests {
    /// The general pasteboard is shared with the owner and other sessions on the machine:
    /// the test only reads its change count, never writes it.
    @Test @MainActor
    func copyWritesExactStringToTheGivenPasteboardOnly() {
        let board = NSPasteboard(name: .init("gate425-test-\(UUID().uuidString)"))
        defer { board.releaseGlobally() }
        let generalChanges = NSPasteboard.general.changeCount

        let payload = "Gate425 v0.1.0 (87)"
        #expect(VersionClipboard.copy(payload, to: board))

        #expect(board.string(forType: .string) == payload)
        #expect(NSPasteboard.general.changeCount == generalChanges)

        #expect(VersionClipboard.copy("kv_d2809c", to: board))
        #expect(board.string(forType: .string) == "kv_d2809c")
        #expect(NSPasteboard.general.changeCount == generalChanges)
    }
}
