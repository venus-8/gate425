import Foundation
import Testing
@testable import Gate425

@MainActor
struct PairedRelayStoreTests {
    @Test func inMemoryAddAndRemove() {
        let store = InMemoryPairedRelayStore()
        #expect(store.load().isEmpty)

        let relay = PairedRelay(
            relayID: UUID(),
            name: "mini",
            trustKey: Data(repeating: 0x11, count: 32),
            pairedAt: Date(timeIntervalSince1970: 1_800_000_000)
        )
        #expect(store.save([relay]))
        #expect(store.load() == [relay])

        #expect(store.save([]))
        #expect(store.load().isEmpty)
    }

    @Test func pairedNetworkClientMapsToRelay() {
        let client = PairedNetworkClient(
            clientID: UUID(),
            deviceName: "Mac mini",
            pairedAt: Date(timeIntervalSince1970: 1),
            trustKey: Data(repeating: 7, count: 32)
        )
        let relay = PairedRelay(client)
        #expect(relay.relayID == client.clientID)
        #expect(relay.name == client.deviceName)
        #expect(relay.trustKey == client.trustKey)
        #expect(relay.pairedAt == client.pairedAt)
        #expect(relay.id == relay.relayID)
    }
}
