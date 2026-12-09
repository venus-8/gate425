import Foundation
import os

/// One pairing attempt with a gate's "Pair Mac…" window. Runs ``SASPairingInitiator``
/// as `mac-client`.
@MainActor
final class RelayClientPairing {
    private static let logger = Logger(subsystem: "app.gate425", category: "relay-client")

    enum Outcome: Equatable, Sendable {
        case paired(PairedGateServer)
        case failed(SASPairingError)
        case malformed
        case connectionClosed
        /// Deadline before any number was shown.
        case noAnswer
        /// Comparison cap with the number on screen.
        case timedOut
    }

    let relayID: UUID
    private let link: any RelayClientLink
    private var initiator: SASPairingInitiator
    private let now: () -> Date
    private let onCode: (PairingSAS) -> Void
    private let onFinish: (Outcome) -> Void
    private var finished = false

    init(
        link: any RelayClientLink,
        deviceName: String,
        relayID: UUID = UUID(),
        now: @escaping () -> Date = Date.init,
        onCode: @escaping (PairingSAS) -> Void = { _ in },
        onFinish: @escaping (Outcome) -> Void
    ) {
        self.link = link
        self.relayID = relayID
        self.now = now
        self.onCode = onCode
        self.onFinish = onFinish
        initiator = SASPairingInitiator(identity: Self.identity(relayID: relayID, deviceName: deviceName))
    }

    /// Sealed identity of a Mac client: fresh ID, name, no keys, kind `mac-client`.
    static func identity(relayID: UUID, deviceName: String) -> PairingPhoneIdentity {
        var identity = PairingPhoneIdentity(
            approverID: relayID,
            deviceName: deviceName,
            signingPublicKeyX963: Data(),
            agreementPublicKeyX963: Data()
        )
        identity.peerKind = PairingPeerKind.macClient.rawValue
        return identity
    }

    var isFinished: Bool { finished }

    func start() {
        let hello: SASPairingMessage
        do {
            hello = try initiator.start()
        } catch {
            finish(.malformed)
            return
        }
        link.onReady = { [weak self] in
            guard let self, !self.finished else { return }
            self.link.send(hello.envelope)
            Self.logger.notice("client pairing: connected, sent kind=hello")
        }
        link.onEnvelope = { [weak self] envelope in self?.received(envelope) }
        link.onClose = { [weak self] in
            guard let self, !self.finished else { return }
            Self.logger.notice("client pairing: connection closed before the exchange ended")
            self.finish(.connectionClosed, closeLink: false)
        }
        Self.logger.notice("client pairing: connecting to the gate's pairing service")
        link.start()
    }

    func timeOut() {
        guard !finished else { return }
        let numberShown = initiator.code != nil
        Self.logger.notice("client pairing: no answer in time, numberShown=\(numberShown, privacy: .public)")
        finish(numberShown ? .timedOut : .noAnswer)
    }

    func cancel() {
        guard !finished else { return }
        finished = true
        link.onClose = nil
        link.close()
    }

    /// The person's answer to the code on screen.
    func answer(matches: Bool) {
        guard !finished, initiator.code != nil else { return }
        do {
            let step = try initiator.personAnswered(matches: matches)
            Self.logger.notice("client pairing: person answered, matches=\(matches, privacy: .public)")
            apply(step)
        } catch {
            fail(error)
        }
    }

    private func received(_ envelope: ApprovalEnvelope) {
        guard !finished else { return }
        guard let message = SASPairingMessage(envelope: envelope) else {
            Self.logger.error(
                "client pairing: unexpected frame type=\(String(describing: envelope.type), privacy: .public)"
            )
            link.sendThenClose(SASPairingMessage.failure(.malformed).envelope)
            finish(.malformed, closeLink: false)
            return
        }
        Self.logger.notice("client pairing: received kind=\(message.kindName, privacy: .public)")
        do {
            apply(try initiator.advance(message))
        } catch {
            fail(error)
        }
    }

    private func apply(_ step: SASPairingInitiator.Step) {
        switch step {
        case .sendAndCompare(let reveal, let code):
            link.send(reveal.envelope)
            Self.logger.notice("client pairing: sent kind=\(reveal.kindName, privacy: .public)")
            onCode(code)
        case .send(let reply):
            link.send(reply.envelope)
            Self.logger.notice("client pairing: sent kind=\(reply.kindName, privacy: .public)")
        case .waiting:
            break
        case .paired(let grant):
            let server = PairedGateServer(
                gateMacID: grant.macID,
                gateName: grant.macName,
                relayID: relayID,
                trustKey: grant.trustKey,
                pairedAt: now()
            )
            Self.logger.notice("client pairing: granted, kind echoed mac-client")
            finish(.paired(server))
        }
    }

    private func fail(_ error: any Error) {
        guard let error = error as? SASPairingError else {
            Self.logger.error("client pairing: stopped, \(String(describing: error), privacy: .public)")
            finish(.malformed)
            return
        }
        Self.logger.error("client pairing: stopped, \(String(describing: error), privacy: .public)")
        if let refusal = SASPairingInitiator.refusal(for: error) { link.sendThenClose(refusal) }
        finish(.failed(error), closeLink: false)
    }

    private func finish(_ outcome: Outcome, closeLink: Bool = true) {
        guard !finished else { return }
        finished = true
        link.onEnvelope = nil
        link.onClose = nil
        if closeLink { link.close() }
        onFinish(outcome)
    }
}
