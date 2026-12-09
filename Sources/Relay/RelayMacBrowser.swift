import Foundation
import Network
import os

/// A gate425 Mac seen on the local network.
struct RelayDiscoveredGate: Identifiable, Equatable, Sendable {
    enum Service: Equatable, Sendable {
        /// `_gate425-relay._tcp`: reachable for a paired relay.
        case session
        /// `_gate425-pair._tcp` during a "Pair Mac…" window (TXT `pk=mac-client`).
        case pairing
    }

    /// The TXT `mid`, or the service name when absent.
    let macID: String
    let name: String
    let service: Service
    let endpoint: NWEndpoint

    var id: String { "\(service == .session ? "s" : "p"):\(macID):\(name)" }
}

/// What the coordinator starts while pairing or resolving a session. Tests supply their own so a
/// unit test never opens a Bonjour browse.
@MainActor
protocol RelayMacBrowsing: AnyObject {
    var onResults: (([RelayDiscoveredGate]) -> Void)? { get set }
    func start()
    func stop()
}

/// Browses gate425 Bonjour types. Filters out this Mac (by its own `mid`) and, on the pairing
/// service, every window that is not a "Pair Mac…" window (`pk=mac-client`).
@MainActor
final class RelayMacBrowser: RelayMacBrowsing {
    private static let logger = Logger(subsystem: "app.gate425", category: "relay-client")

    var onResults: (([RelayDiscoveredGate]) -> Void)?

    private let ownMacID: String?
    private var sessionBrowser: NWBrowser?
    private var pairingBrowser: NWBrowser?
    private var session: [RelayDiscoveredGate] = []
    private var pairing: [RelayDiscoveredGate] = []

    init(ownMacID: String?) {
        self.ownMacID = ownMacID
    }

    func start() {
        guard sessionBrowser == nil else { return }
        sessionBrowser = browse(ApprovalPairing.relayServiceType) { [weak self] in
            self?.session = $0
            self?.publish()
        }
        pairingBrowser = browse(ApprovalPairing.relayPairingServiceType) { [weak self] in
            self?.pairing = $0
            self?.publish()
        }
        Self.logger.notice("browser: started")
    }

    func stop() {
        sessionBrowser?.cancel()
        pairingBrowser?.cancel()
        sessionBrowser = nil
        pairingBrowser = nil
        session = []
        pairing = []
        publish()
    }

    private func publish() {
        onResults?(session + pairing)
    }

    private func browse(
        _ type: String,
        update: @escaping @MainActor ([RelayDiscoveredGate]) -> Void
    ) -> NWBrowser {
        let isPairing = type == ApprovalPairing.relayPairingServiceType
        let ownMacID = ownMacID
        let browser = NWBrowser(for: .bonjourWithTXTRecord(type: type, domain: nil), using: .tcp)
        browser.browseResultsChangedHandler = { results, _ in
            let gates: [RelayDiscoveredGate] = results.compactMap { result in
                guard case .service(let name, _, _, _) = result.endpoint else { return nil }
                var txt: NWTXTRecord?
                if case .bonjour(let record) = result.metadata { txt = record }
                let macID = txt?[ApprovalPairing.macIDTXTKey].flatMap { $0.isEmpty ? nil : $0 } ?? name
                if let ownMacID, macID == ownMacID { return nil }
                if isPairing,
                   txt?[ApprovalPairing.pairingKindTXTKey] != PairingPeerKind.macClient.rawValue
                {
                    return nil
                }
                return RelayDiscoveredGate(
                    macID: macID,
                    name: name,
                    service: isPairing ? .pairing : .session,
                    endpoint: result.endpoint
                )
            }
            Task { @MainActor in update(gates) }
        }
        browser.stateUpdateHandler = { state in
            let description = String(describing: state)
            Task { @MainActor in
                Self.logger.notice(
                    "browser: \(type, privacy: .public) state=\(description, privacy: .public)"
                )
            }
        }
        browser.start(queue: .main)
        return browser
    }
}

/// Test double: push results with ``publish(_:)``. Optional ``gatesOnStart`` fires on ``start``.
@MainActor
final class FakeRelayMacBrowser: RelayMacBrowsing {
    var onResults: (([RelayDiscoveredGate]) -> Void)?
    /// When non-empty, ``start`` publishes these immediately (session resolve / pairing tests).
    var gatesOnStart: [RelayDiscoveredGate] = []
    private(set) var started = false
    private(set) var stopped = false
    private(set) var startCount = 0

    func start() {
        started = true
        startCount += 1
        if !gatesOnStart.isEmpty {
            onResults?(gatesOnStart)
        }
    }

    func stop() {
        stopped = true
        onResults?([])
    }

    func publish(_ gates: [RelayDiscoveredGate]) {
        onResults?(gates)
    }
}
