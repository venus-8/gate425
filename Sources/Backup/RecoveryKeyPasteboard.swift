import AppKit

/// The Copy button of the recovery key: marked concealed for clipboard managers and cleared
/// after 60 s (and at quit) unless something else was copied meanwhile. The mark is a
/// convention; any process of the owner can read the pasteboard until it is cleared.
@MainActor
enum RecoveryKeyPasteboard {
    static let concealedType = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
    static let lifetime: Duration = .seconds(60)

    private static var pending: (pasteboard: NSPasteboard, changeCount: Int)?

    static func copy(_ text: String, to pasteboard: NSPasteboard = .general, clearingAfter delay: Duration = lifetime) {
        // Universal Clipboard would hand the key to the owner's other devices.
        pasteboard.prepareForNewContents(with: .currentHostOnly)
        pasteboard.declareTypes([.string, concealedType], owner: nil)
        pasteboard.setString(text, forType: .string)
        pasteboard.setString("", forType: concealedType)
        let changeCount = pasteboard.changeCount
        pending = (pasteboard, changeCount)
        Task {
            try? await Task.sleep(for: delay)
            clear(pasteboard, ifUnchangedSince: changeCount)
        }
    }

    /// Quit must not leave the key behind.
    static func clearPending() {
        guard let pending else { return }
        clear(pending.pasteboard, ifUnchangedSince: pending.changeCount)
    }

    private static func clear(_ pasteboard: NSPasteboard, ifUnchangedSince changeCount: Int) {
        guard pasteboard.changeCount == changeCount else { return }
        pasteboard.clearContents()
    }
}
