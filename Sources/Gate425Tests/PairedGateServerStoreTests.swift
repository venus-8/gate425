import Foundation
import Testing
@testable import Gate425

@MainActor
struct PairedGateServerStoreTests {
    @Test func inMemoryRoundTripAndUnpair() {
        let store = InMemoryPairedGateServerStore()
        #expect(store.load() == nil)

        let server = PairedGateServer(
            gateMacID: "mac-book",
            gateName: "gate425 on MacBook",
            relayID: UUID(),
            trustKey: Data(repeating: 0x22, count: 32),
            pairedAt: Date(timeIntervalSince1970: 1_800_000_000)
        )
        #expect(store.save(server))
        #expect(store.load() == server)

        #expect(store.save(nil))
        #expect(store.load() == nil)
    }

    @Test func appModeDefaultsToGate() {
        let suite = "test.gate425.mode.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        #expect(AppModeSetting.load(from: defaults) == .gate)
        AppModeSetting.save(.relay, to: defaults)
        #expect(AppModeSetting.load(from: defaults) == .relay)
        AppModeSetting.save(.gate, to: defaults)
        #expect(AppModeSetting.load(from: defaults) == .gate)
    }
}
