import Foundation
import Observation

/// Public mini-side surface for relay mode: pairing with a gate, session, forwarding.
@MainActor
@Observable
final class RelayClientHost {
    @ObservationIgnored private let coordinator: RelayClientCoordinator

    init(coordinator: RelayClientCoordinator) {
        self.coordinator = coordinator
    }

    /// Shipping wiring: keychain gate-server store, Bonjour browser, live TLS links.
    static func live(defaults: UserDefaults = .standard) -> RelayClientHost {
        let key = "approval.macID"
        let macID = defaults.string(forKey: key) ?? {
            let fresh = UUID().uuidString
            defaults.set(fresh, forKey: key)
            return fresh
        }()
        let host = Host.current().localizedName ?? "Mac"
        let deviceName = "gate425 on \(host)"
        let browser = RelayMacBrowser(ownMacID: macID)
        let coordinator = RelayClientCoordinator(
            store: KeychainPairedGateServerStore(),
            browser: browser,
            links: LiveRelayClientLinkFactory(),
            ownMacID: macID,
            deviceName: deviceName
        )
        return RelayClientHost(coordinator: coordinator)
    }

    var pairedGate: PairedGateServer? { coordinator.pairedGate }
    var pairing: RelayClientCoordinator.PairingUIState { coordinator.pairing }
    var reachability: RelayClientCoordinator.Reachability { coordinator.reachability }
    var waitingCalls: [RelayForwardedCall] { coordinator.waitingCalls }
    var recentCalls: [RelayForwardedCall] { coordinator.recentCalls }
    var hostGrants: [RelayHostGrantRow] { coordinator.hostGrants }
    var coordinatorForGateway: RelayClientCoordinator { coordinator }

    func refreshHostGrants() async {
        await coordinator.refreshHostGrants()
    }

    func start() {
        coordinator.start()
    }

    func stop() {
        coordinator.stop()
    }

    func beginPairing() {
        coordinator.beginPairing()
    }

    func confirmPairing(matches: Bool) {
        coordinator.confirmPairing(matches: matches)
    }

    func cancelPairing() {
        coordinator.cancelPairing()
    }

    func unpair() {
        coordinator.unpair()
    }
}
