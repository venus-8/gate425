import Foundation
import Observation

/// Public Mac-side surface for remote-gate relay pairing and listening.
///
/// Wraps ``GateRelayCoordinator``. Shares the same `approval.macID` UserDefaults key as the phone
/// path so both listeners advertise one Mac identity.
@MainActor
@Observable
final class GateRelayHost {
    @ObservationIgnored private let coordinator: GateRelayCoordinator

    init(coordinator: GateRelayCoordinator) {
        self.coordinator = coordinator
    }

    /// Shipping wiring: gate425 Bonjour types, keychain paired-relays store, broker bridge.
    static func live(broker: Broker, defaults: UserDefaults = .standard) -> GateRelayHost {
        let key = "approval.macID"
        let macID = defaults.string(forKey: key) ?? {
            let fresh = UUID().uuidString
            defaults.set(fresh, forKey: key)
            return fresh
        }()
        let host = Host.current().localizedName ?? "Mac"
        let macName = "gate425 on \(host)"
        let transport = NWApprovalHost(macID: macID, macName: macName, services: .relay)
        let coordinator = GateRelayCoordinator(
            transport: transport,
            store: KeychainPairedRelayStore(),
            broker: BrokerRelayDispatcher(broker: broker),
            macID: macID,
            macName: macName
        )
        return GateRelayHost(coordinator: coordinator)
    }

    var macID: String { coordinator.macID }
    var pairedRelays: [PairedRelay] { coordinator.relays }
    var pairing: GateRelayCoordinator.PairingState { coordinator.pairing }
    var pairingNotice: String? { coordinator.pairingNotice }
    /// Relay ids with a verified session right now. For the Connected Relay Macs section.
    var connectedRelayIDs: Set<UUID> { coordinator.connectedRelayIDs }

    /// Starts the session listener when at least one relay is paired (coordinator enforces).
    func start() {
        coordinator.start()
    }

    func stop() {
        coordinator.stop()
    }

    /// Opens the SAS pairing window for a Mac client. `onCode` receives the 8-digit code when it
    /// appears; call ``confirmPairing(matches:)`` or ``cancelPairing()``.
    func openPairingWindow(onCode: @escaping @MainActor (String) -> Void) {
        coordinator.onPairingCode = onCode
        coordinator.openPairingWindow()
    }

    func confirmPairing(matches: Bool) {
        coordinator.confirmPairing(matches: matches)
    }

    func cancelPairing() {
        coordinator.cancelPairing()
    }

    func removeRelay(_ relayID: UUID) {
        coordinator.removeRelay(relayID)
    }
}
