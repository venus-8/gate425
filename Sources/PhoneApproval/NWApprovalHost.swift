import Foundation
import Network

/// The real transport: two listeners, because an `NWListener`'s parameters fix its
/// security for every connection it accepts. Bonjour types come from ``ApprovalBonjourServices``
/// (phone defaults; relay passes ``ApprovalBonjourServices/relay``):
///
/// | Listener | Bonjour (phone / relay) | Security | Runs |
/// |---|---|---|---|
/// | session | `_passsumo-approve._tcp` / `_gate425-relay._tcp`, TXT `mid` | TLS-PSK, one key per peer | at least one trust key |
/// | pairing | `_passsumo-pair._tcp` / `_gate425-pair._tcp`, TXT `mid` (+ `pk=mac-client` when accepting Mac clients) | plain TCP | only while a pairing window is open |
///
/// Both take a kernel-chosen port; the peer connects to the Bonjour service endpoint, which
/// resolves host and port at connect time. A connection is reported to the coordinator only after
/// its handshake completed, within `ApprovalFramedConnection.handshakeTimeout`; at most
/// `maximumSessionConnections` session and `maximumPairingConnections` pairing connections are
/// held at once, and any more are refused at accept.
@MainActor
final class NWApprovalHost: ApprovalHostTransport {
    var onOpen: ((ApprovalConnectionID, ApprovalPeerKind) -> Void)?
    var onClose: ((ApprovalConnectionID) -> Void)?
    var onEnvelope: ((ApprovalConnectionID, ApprovalEnvelope) -> Void)?
    var onFailure: ((String) -> Void)?
    var onPairingFailure: ((String) -> Void)?

    /// Three phones, each possibly mid-reconnect with a stale socket still closing, plus slack.
    /// Connections that have not finished their handshake count too, so a peer opening sockets
    /// without the PSK cannot exhaust anything beyond this.
    static let maximumSessionConnections = 8
    /// One attempt at a time is all the window serves (the coordinator refuses a second); one more
    /// so the refusal can be logged rather than the socket silently dropped.
    static let maximumPairingConnections = 2

    private enum Role { case session, pairing }

    private struct Entry {
        let role: Role
        let framed: ApprovalFramedConnection
        var isOpen = false
    }

    private let keyIndex = ApprovalPairedKeyIndex()
    private let services: ApprovalBonjourServices
    /// The PSK selection block runs here, mid-handshake.
    private let tlsQueue = DispatchQueue(label: "app.gate425.approval-tls")
    private var sessionListener: NWListener?
    private var pairingListener: NWListener?
    private var macID: String
    private var macName: String
    private var acceptingMacClients = false
    private var isRunning = false
    private var connections: [ApprovalConnectionID: Entry] = [:]

    /// The Mac's identity is known from construction, not only from `start`. A pairing
    /// window can open while the session listener is not running (a "Pair Mac…" window with no
    /// client paired and nothing offered); its TXT then carried an empty `mid`, and the other side
    /// could not match the window to the Mac it had paired with.
    ///
    /// `services` defaults to the phone Bonjour types; the relay host passes
    /// ``ApprovalBonjourServices/relay``.
    init(macID: String = "", macName: String = "", services: ApprovalBonjourServices = .phone) {
        self.macID = macID
        self.macName = macName
        self.services = services
    }

    func start(macID: String, macName: String, sessionKeys: [ApprovalSessionKey]) {
        guard !isRunning else { return }
        isRunning = true
        self.macID = macID
        self.macName = macName
        keyIndex.replace(with: sessionKeys.map { ($0.identity, $0.key) })
        restartSessionListener()
    }

    func updateSessionKeys(_ keys: [ApprovalSessionKey]) {
        keyIndex.replace(with: keys.map { ($0.identity, $0.key) })
        PhoneUnlockLog.logger.notice("listener: session keys updated count=\(keys.count)")
        guard isRunning else { return }
        // The PSK set is fixed when a listener is created, so a new phone needs a rebuild. A
        // removed one does not (the selection block reads the live index), but the rebuild also
        // takes its key out of the TLS options. Accepted connections survive a listener cancel
        //
        restartSessionListener()
    }

    func stop() {
        PhoneUnlockLog.logger.notice("listener: stopping, closing \(self.connections.count) connection(s)")
        isRunning = false
        sessionListener?.cancel()
        sessionListener = nil
        pairingListener?.cancel()
        pairingListener = nil
        for id in Array(connections.keys) { close(id) }
    }

    func startPairing(acceptingMacClients: Bool = false) {
        self.acceptingMacClients = acceptingMacClients
        openPairingListener()
    }

    /// The pairing window's TXT record: always `mid` = this Mac's ID, so a phone
    /// that already paired with this Mac shows the window on that Mac's own row as Pair Again.
    /// Display and filtering only, never trust: the paired ID comes from the sealed grant.
    /// When `acceptingMacClients` is true, also sets `pk=mac-client`.
    func pairingTXT() -> NWTXTRecord {
        var txt = NWTXTRecord()
        txt[ApprovalPairing.macIDTXTKey] = macID
        if acceptingMacClients {
            txt[ApprovalPairing.pairingKindTXTKey] = PairingPeerKind.macClient.rawValue
        }
        return txt
    }

    private func openPairingListener() {
        guard pairingListener == nil else { return }
        do {
            let listener = try NWListener(using: ApprovalTLS.pairingListenerParameters())
            listener.service = NWListener.Service(
                name: macName, type: services.pairingType,
                txtRecord: pairingTXT()
            )
            if macID.isEmpty {
                PhoneUnlockLog.logger.error("pairing listener: this Mac's ID is unknown; the window is advertised without one")
            } else {
                PhoneUnlockLog.logger.notice("pairing listener: TXT mid=\(String(self.macID.prefix(8)), privacy: .public)")
            }
            listener.newConnectionHandler = { [weak self] connection in
                Task { @MainActor in self?.accept(connection, role: .pairing) }
            }
            listener.stateUpdateHandler = { [weak self, weak listener] state in
                PhoneUnlockLog.logger.notice("pairing listener: state=\(String(describing: state), privacy: .public)")
                if case .ready = state, let port = listener?.port {
                    PhoneUnlockLog.logger.notice("pairing listener: bound port=\(port.rawValue), advertised")
                }
                guard case .failed(let error) = state else { return }
                Task { @MainActor in
                    guard let self, self.pairingListener === listener else { return }
                    self.stopPairing()
                    self.onPairingFailure?("The pairing listener failed: \(error.localizedDescription)")
                }
            }
            pairingListener = listener
            PhoneUnlockLog.logger.notice("pairing listener: starting")
            listener.start(queue: .main)
        } catch {
            PhoneUnlockLog.logger.error("pairing listener: could not start: \(error.localizedDescription, privacy: .public)")
            onPairingFailure?("The pairing listener could not start: \(error.localizedDescription)")
        }
    }

    func stopPairing() {
        if pairingListener != nil { PhoneUnlockLog.logger.notice("pairing listener: stopped") }
        pairingListener?.cancel()
        pairingListener = nil
        for (id, entry) in connections where entry.role == .pairing { close(id) }
    }

    func enableRelayHostFrames(_ connection: ApprovalConnectionID) {
        guard services == .relay, let entry = connections[connection], entry.role == .session, entry.isOpen else { return }
        entry.framed.enableRelayHostFrames()
    }

    func replyLimit(_ connection: ApprovalConnectionID) -> ApprovalFraming.Limit {
        connections[connection]?.framed.outbound ?? .standard
    }

    func send(_ envelope: ApprovalEnvelope, to connection: ApprovalConnectionID) {
        connections[connection]?.framed.send(envelope)
    }

    func send(_ envelope: ApprovalEnvelope, to connection: ApprovalConnectionID, completion: @escaping @MainActor () -> Void) {
        connections[connection]?.framed.send(envelope, completion: completion)
    }

    func sendThenClose(_ envelope: ApprovalEnvelope, to connection: ApprovalConnectionID) {
        guard let entry = connections.removeValue(forKey: connection) else { return }
        entry.framed.onClose = nil
        entry.framed.sendThenClose(envelope)
        if entry.isOpen { onClose?(connection) }
    }

    func close(_ connection: ApprovalConnectionID) {
        guard let entry = connections.removeValue(forKey: connection) else { return }
        PhoneUnlockLog.logger.notice("connection: closed by the Mac id=\(connection.description, privacy: .public)")
        entry.framed.onClose = nil
        entry.framed.close()
        if entry.isOpen { onClose?(connection) }
    }

    // MARK: - Listeners

    private func restartSessionListener() {
        sessionListener?.cancel()
        sessionListener = nil
        guard isRunning else { return }
        // A TLS-PSK listener with no keys could accept nobody, and not creating one keeps the Mac
        // off the network until a phone is paired.
        guard !keyIndex.isEmpty else {
            PhoneUnlockLog.logger.notice("listener: no session listener, no phone holds a trust key")
            return
        }
        do {
            let listener = try NWListener(using: ApprovalTLS.listenerParameters(index: keyIndex, queue: tlsQueue))
            var txt = NWTXTRecord()
            txt[ApprovalPairing.macIDTXTKey] = macID
            listener.service = NWListener.Service(name: macName, type: services.sessionType, txtRecord: txt)
            listener.newConnectionHandler = { [weak self] connection in
                Task { @MainActor in self?.accept(connection, role: .session) }
            }
            listener.stateUpdateHandler = { [weak self, weak listener] state in
                PhoneUnlockLog.logger.notice("listener: state=\(String(describing: state), privacy: .public)")
                if case .ready = state, let port = listener?.port {
                    PhoneUnlockLog.logger.notice("listener: bound port=\(port.rawValue), TLS-PSK")
                }
                guard case .failed(let error) = state else { return }
                Task { @MainActor in
                    guard let self, self.sessionListener === listener else { return }
                    self.stop()
                    self.onFailure?("The listener failed: \(error.localizedDescription)")
                }
            }
            sessionListener = listener
            PhoneUnlockLog.logger.notice("listener: starting, keys=\(self.keyIndex.entries.count)")
            listener.start(queue: .main)
        } catch {
            PhoneUnlockLog.logger.error("listener: could not start: \(error.localizedDescription, privacy: .public)")
            onFailure?("The listener could not start: \(error.localizedDescription)")
        }
    }

    private func accept(_ nwConnection: NWConnection, role: Role) {
        let limit = role == .session ? Self.maximumSessionConnections : Self.maximumPairingConnections
        let held = connections.values.filter { $0.role == role }.count
        guard held < limit else {
            PhoneUnlockLog.logger.error("connection: refused at accept, \(held) \(role == .session ? "session" : "pairing", privacy: .public) connection(s) already held (cap \(limit))")
            nwConnection.cancel()
            return
        }
        let id = ApprovalConnectionID()
        let framed = ApprovalFramedConnection(connection: nwConnection)
        framed.onEnvelope = { [weak self] envelope in
            guard let self, self.connections[id]?.isOpen == true else { return }
            self.onEnvelope?(id, envelope)
        }
        framed.onClose = { [weak self] in
            guard let self, let entry = self.connections.removeValue(forKey: id) else { return }
            if entry.isOpen {
                PhoneUnlockLog.logger.notice("connection: closed by peer or network id=\(id.description, privacy: .public)")
                self.onClose?(id)
            } else {
                // A session peer without a known PSK fails here: the handshake never completed.
                PhoneUnlockLog.logger.notice("connection: ended before its handshake completed id=\(id.description, privacy: .public)")
            }
        }
        framed.onReady = { [weak self, weak framed] in
            guard let self, let framed, self.connections[id] != nil else { return }
            self.connections[id]?.isOpen = true
            let kind: ApprovalPeerKind = role == .session ? .session(identity: framed.peerServerName()) : .pairing
            PhoneUnlockLog.logger.notice("connection: handshake complete id=\(id.description, privacy: .public) listener=\(role == .session ? "session" : "pairing", privacy: .public)")
            self.onOpen?(id, kind)
        }
        connections[id] = Entry(role: role, framed: framed)
        PhoneUnlockLog.logger.notice("connection: accepted id=\(id.description, privacy: .public) listener=\(role == .session ? "session" : "pairing", privacy: .public), awaiting handshake")
        framed.start()
    }
}
