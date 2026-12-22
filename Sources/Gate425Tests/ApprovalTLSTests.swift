import Network
import XCTest
@testable import Gate425

/// The TLS-PSK session parameters over a real loopback handshake, no Bonjour: the
/// right key connects and the Mac reads the client's peer ID back as the server name; an
/// identity the Mac does not hold, or a known identity with the wrong key, never completes the
/// handshake. The same three facts were verified on hardware; this
/// keeps them true for this app's parameters.
final class ApprovalTLSTests: XCTestCase {
    /// Thread-safe holder for what the Network callbacks report, which run on `queue`.
    private final class Box<Value>: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: Value
        init(_ value: Value) { stored = value }
        var value: Value {
            get { lock.withLock { stored } }
            set { lock.withLock { stored = newValue } }
        }
        func mutate(_ body: (inout Value) -> Void) { lock.withLock { body(&stored) } }
    }

    private let queue = DispatchQueue(label: "app.passsumo.tests.tls")
    private var listener: NWListener?
    private let accepted = Box<[NWConnection]>([])

    override func tearDown() {
        listener?.cancel()
        accepted.value.forEach { $0.cancel() }
        accepted.value = []
        super.tearDown()
    }

    /// A listener holding `keys`; returns its port and an expectation fulfilled with the server
    /// name of the first connection whose handshake completes on the Mac's side.
    private func startListener(
        keys: [(String, Data)], serverSide: XCTestExpectation, serverName: @escaping @Sendable (String?) -> Void
    ) throws -> NWEndpoint.Port {
        let index = ApprovalPairedKeyIndex()
        index.replace(with: keys.map { (identity: $0.0, key: $0.1) })
        let listener = try NWListener(using: ApprovalTLS.listenerParameters(index: index, queue: queue), on: .any)
        let ready = expectation(description: "listener ready")
        listener.stateUpdateHandler = { state in
            if case .ready = state { ready.fulfill() }
        }
        let accepted = self.accepted
        let queue = self.queue
        listener.newConnectionHandler = { connection in
            accepted.mutate { $0.append(connection) }
            connection.stateUpdateHandler = { state in
                guard case .ready = state else { return }
                let metadata = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata
                serverName(metadata.flatMap { ApprovalTLS.serverName(from: $0.securityProtocolMetadata) })
                serverSide.fulfill()
            }
            connection.start(queue: queue)
        }
        self.listener = listener
        listener.start(queue: queue)
        wait(for: [ready], timeout: 5)
        return try XCTUnwrap(listener.port)
    }

    /// Connects as `approverID` with `trustKey`; returns whether the client side became ready.
    private func clientConnects(port: NWEndpoint.Port, approverID: UUID, trustKey: Data) -> Bool {
        let connection = NWConnection(
            to: .hostPort(host: "127.0.0.1", port: port),
            using: ApprovalTLS.sessionClientParameters(approverID: approverID, trustKey: trustKey)
        )
        let settled = expectation(description: "client settled")
        let outcome = Box<Bool?>(nil)
        connection.stateUpdateHandler = { state in
            let result: Bool?
            switch state {
            case .ready: result = true
            case .failed, .waiting: result = false
            default: result = nil
            }
            guard let result else { return }
            var first = false
            outcome.mutate {
                if $0 == nil {
                    $0 = result
                    first = true
                }
            }
            if first { settled.fulfill() }
        }
        connection.start(queue: queue)
        wait(for: [settled], timeout: 5)
        connection.cancel()
        return outcome.value ?? false
    }

    func testThePairedKeyConnectsAndTheMacReadsThePeerIDAsServerName() throws {
        let approverID = UUID()
        let key = Data(repeating: 0x42, count: 32)
        let serverSide = expectation(description: "Mac side ready")
        let seen = Box<String?>(nil)
        let port = try startListener(keys: [(approverID.uuidString, key)], serverSide: serverSide) { seen.value = $0 }
        XCTAssertTrue(clientConnects(port: port, approverID: approverID, trustKey: key))
        wait(for: [serverSide], timeout: 5)
        XCTAssertEqual(seen.value, approverID.uuidString)
    }

    func testAnIdentityTheMacDoesNotHoldIsRefused() throws {
        let serverSide = expectation(description: "Mac side never ready")
        serverSide.isInverted = true
        let port = try startListener(keys: [(UUID().uuidString, Data(repeating: 0x42, count: 32))], serverSide: serverSide) { _ in }
        XCTAssertFalse(clientConnects(port: port, approverID: UUID(), trustKey: Data(repeating: 0x42, count: 32)))
        wait(for: [serverSide], timeout: 1)
    }

    func testAKnownIdentityWithTheWrongKeyIsRefused() throws {
        let approverID = UUID()
        let serverSide = expectation(description: "Mac side never ready")
        serverSide.isInverted = true
        let port = try startListener(keys: [(approverID.uuidString, Data(repeating: 0x42, count: 32))], serverSide: serverSide) { _ in }
        XCTAssertFalse(clientConnects(port: port, approverID: approverID, trustKey: Data(repeating: 0x43, count: 32)))
        wait(for: [serverSide], timeout: 1)
    }

    func testARemovedPeerIsRefusedByTheLiveIndexBeforeAnyRebuild() throws {
        let approverID = UUID()
        let key = Data(repeating: 0x42, count: 32)
        let index = ApprovalPairedKeyIndex()
        index.replace(with: [(identity: approverID.uuidString, key: key)])
        let listener = try NWListener(using: ApprovalTLS.listenerParameters(index: index, queue: queue), on: .any)
        let ready = expectation(description: "listener ready")
        listener.stateUpdateHandler = { if case .ready = $0 { ready.fulfill() } }
        let accepted = self.accepted
        let queue = self.queue
        listener.newConnectionHandler = { connection in
            accepted.mutate { $0.append(connection) }
            connection.start(queue: queue)
        }
        self.listener = listener
        listener.start(queue: queue)
        wait(for: [ready], timeout: 5)
        // The PSK is still in this listener's TLS options; the selection block reads the index.
        index.replace(with: [])
        XCTAssertFalse(clientConnects(port: try XCTUnwrap(listener.port), approverID: approverID, trustKey: key))
    }

    // MARK:: the Mac's listeners accept local-link peers only

    func testTheSessionListenerAcceptsLocalLinkPeersOnly() {
        let parameters = ApprovalTLS.listenerParameters(index: ApprovalPairedKeyIndex(), queue: queue)
        XCTAssertTrue(parameters.acceptLocalOnly)
    }

    func testThePairingListenerAcceptsLocalLinkPeersOnly() {
        XCTAssertTrue(ApprovalTLS.pairingListenerParameters().acceptLocalOnly)
    }

    func testOutgoingParametersAreNotLimitedToTheLocalLink() {
        XCTAssertFalse(ApprovalTLS.pairingParameters().acceptLocalOnly)
        XCTAssertFalse(ApprovalTLS.sessionClientParameters(approverID: UUID(), trustKey: Data(repeating: 0x42, count: 32)).acceptLocalOnly)
    }

    /// The flag must not cut off a same-host peer: the pairing listener still takes a loopback TCP connection.
    func testThePairingListenerStillAcceptsALoopbackConnection() throws {
        let listener = try NWListener(using: ApprovalTLS.pairingListenerParameters(), on: .any)
        let ready = expectation(description: "listener ready")
        let serverSide = expectation(description: "Mac side ready")
        listener.stateUpdateHandler = { if case .ready = $0 { ready.fulfill() } }
        let accepted = self.accepted
        let queue = self.queue
        listener.newConnectionHandler = { connection in
            accepted.mutate { $0.append(connection) }
            connection.stateUpdateHandler = { if case .ready = $0 { serverSide.fulfill() } }
            connection.start(queue: queue)
        }
        self.listener = listener
        listener.start(queue: queue)
        wait(for: [ready], timeout: 5)
        let connection = NWConnection(
            to: .hostPort(host: "127.0.0.1", port: try XCTUnwrap(listener.port)), using: ApprovalTLS.pairingParameters()
        )
        connection.start(queue: queue)
        wait(for: [serverSide], timeout: 5)
        connection.cancel()
    }
}
