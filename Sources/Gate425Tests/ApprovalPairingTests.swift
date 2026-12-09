import CryptoKit
import XCTest
@testable import Gate425

/// The numeric-comparison pairing and its window, run in-process with every message
/// framed and unframed as on the wire: the two roles, the claims the code makes, the message
/// order, the terminal states, the three-try budget charged as the Mac's keys go out, and the
/// audit-H1 check that a peer answering the initiator's connection learns nothing to test a guess
/// The PIN pairing of is gone; what remains of it here is the grind that proves
/// nothing is left to grind.
@MainActor
final class ApprovalPairingTests: XCTestCase {
    // MARK: - Harness

    private let macID = "6F9619FF-8B86-D011-B42D-00C04FC964FF"
    private let macName = "Test Mac"
    private let pairedAt = Date(timeIntervalSince1970: 1_800_000_000)

    private let signing = SoftwareApprovalSigner()
    private let agreement = SoftwareUnlockKey()
    private let approverID = UUID()

    private var phoneIdentity: PairingPhoneIdentity {
        PairingPhoneIdentity(
            approverID: approverID, deviceName: "  Test phone  ",
            signingPublicKeyX963: signing.publicKeyX963, agreementPublicKeyX963: agreement.publicKeyX963
        )
    }

    private func flippingFirstByte(_ data: Data) -> Data {
        var copy = data
        copy[copy.startIndex] ^= 0x01
        return copy
    }

    private enum HarnessFailure: Error { case theExchangeDidNotReachTheGrant, aFrameDoesNotFit }


    // MARK: - H1: the peer that answers the phone's pairing connection

    /// What a peer that answered the phone's pairing connection holds once the phone stops on its
    /// own: every frame each side sent, as decoded off the wire.
    private struct AnsweringPeerHarvest {
        var phoneSent: [ApprovalEnvelope] = []
        var peerSent: [ApprovalEnvelope] = []
    }

    /// One field of a frame, by `kind.field`, with its bytes when the JSON value is base64.
    private struct HarvestedField: Equatable {
        var name: String
        var bytes: Data?
    }

    private func wire(_ envelope: ApprovalEnvelope) throws -> ApprovalEnvelope {
        var decoder = ApprovalFraming.Decoder()
        return try XCTUnwrap(try decoder.append(try ApprovalFraming.encode(envelope)).first)
    }

    /// Drives the pairing exchange the phone runs in production (`ApproverModel.pair`, the Mac
    /// client's and the phone's Wi-Fi sync pairing: ``SASPairingInitiator``) as the peer that
    /// answered its connection, with an X25519 key and values of its own, and collects what the
    /// phone sends before the person does anything more on the phone.
    private func harvestTheProductionPhone() throws -> AnsweringPeerHarvest {
        try harvestTheSASInitiator()
    }

    /// The same harvest against the numeric-comparison initiator: the answering peer
    /// sends keys of its own, and the initiator sends its reveal and stops, waiting for the person's
    /// Match. Its confirm never leaves without that tap.
    private func harvestTheSASInitiator() throws -> AnsweringPeerHarvest {
        var harvest = AnsweringPeerHarvest()
        var phone = SASPairingInitiator(identity: phoneIdentity)
        harvest.phoneSent.append(try wire(try phone.start().envelope))
        let ownKey = Curve25519.KeyAgreement.PrivateKey()
        let keys = try wire(SASPairingMessage.keys(
            publicKey: ownKey.publicKey.rawRepresentation, nonce: Data(repeating: 0xA5, count: 32)
        ).envelope)
        harvest.peerSent.append(keys)
        guard case .sendAndCompare(let reveal, _) = try phone.advance(try XCTUnwrap(SASPairingMessage(envelope: keys))) else {
            throw HarnessFailure.theExchangeDidNotReachTheGrant
        }
        harvest.phoneSent.append(try wire(reveal.envelope))
        return harvest
    }

    /// Every field of every frame, read from the frame's JSON, so a field added under any name
    /// shows up without this test knowing it.
    private func fields(of envelope: ApprovalEnvelope) throws -> [HarvestedField] {
        let object = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: try JSONEncoder().encode(envelope)) as? [String: Any]
        )
        return object.keys.sorted().map { key in
            HarvestedField(name: "\(envelope.type.rawValue).\(key)", bytes: (object[key] as? String).flatMap { Data(base64Encoded: $0) })
        }
    }

    /// The fields of the phone's frames that the answering peer could NOT recompute from public
    /// values. Public: the envelope's `v` and `type`, a protocol version, the phone's fresh public
    /// key and nonce as sent, and a commitment equal to
    /// `SHA-256("passsumo pairing v2 commit" ‖ that key ‖ that nonce)`. Anything else (a MAC, a
    /// sealed box, a commitment to other values) is returned.
    private func fieldsNotRecomputableFromPublicValues(_ sent: [ApprovalEnvelope]) throws -> [HarvestedField] {
        let all = try sent.flatMap { try fields(of: $0) }
        let key = all.first { $0.name.hasSuffix(".pairingPublicKey") }?.bytes
        let nonce = all.first { $0.name.hasSuffix(".pairingNonce") }?.bytes
        return all.filter { field in
            switch field.name.split(separator: ".").last.map(String.init) ?? "" {
            case "v", "type", "pairingVersion", "pairingPublicKey", "pairingNonce":
                return false
            case "pairingCommit":
                guard let key, let nonce else { return true }
                let expected = Data(SHA256.hash(data: Data("passsumo pairing v2 commit".utf8) + key + nonce))
                return field.bytes != expected
            default:
                return true
            }
        }
    }

    /// The attacker's offline search: every 6-digit PIN, keyed under every 32-byte value the peer
    /// itself sent, against every 32-byte field the phone sent that is not recomputable from public
    /// values, in the PIN proof this app shipped (v1:
    /// `HKDF-SHA256(PIN ASCII, salt, "passsumo pairing v1")`, then
    /// `HMAC-SHA256(K, "A" ‖ phone key ‖ peer key)`). Spelled out here rather than called from
    /// `ApprovalPairingCrypto`, so it outlives v1's deletion. Nothing to test against, nothing to
    /// grind: a candidate can only be confirmed against bytes that depend on it.
    private func grindEverySixDigitPIN(_ harvest: AnsweringPeerHarvest, targets: [Data]) throws -> String? {
        let proofs = Set(targets.filter { $0.count == 32 })
        guard !proofs.isEmpty else { return nil }
        let phoneKey = try XCTUnwrap(try harvest.phoneSent.flatMap { try fields(of: $0) }
            .first { $0.name.hasSuffix(".pairingPublicKey") }?.bytes)
        let peerValues = try harvest.peerSent.flatMap { try fields(of: $0) }
        let peerKey = try XCTUnwrap(peerValues.first { $0.name.hasSuffix(".pairingPublicKey") }?.bytes)
        let salts = peerValues.compactMap(\.bytes).filter { $0.count == 32 }
        let transcript = Data("A".utf8) + phoneKey + peerKey
        let info = Data("passsumo pairing v1".utf8)
        for value in 0..<1_000_000 {
            let candidate = String(format: "%06d", value)
            for salt in salts {
                let key = HKDF<SHA256>.deriveKey(
                    inputKeyMaterial: SymmetricKey(data: Data(candidate.utf8)), salt: salt, info: info, outputByteCount: 32
                )
                if proofs.contains(Data(HMAC<SHA256>.authenticationCode(for: transcript, using: key))) { return candidate }
            }
        }
        return nil
    }

    /// Audit H1. A peer that answers the phone's pairing connection instead of
    /// Mac on screen collects what the phone sends before the person does anything more, then
    /// tries all 10^6 PINs offline. It must find nothing to test a PIN against: every field the
    /// phone sent is recomputable from public values, and the grind recovers nothing.
    func testThePeerAnsweringThePhonesPairingConnectionCannotTestPINsOffline() throws {
        let harvest = try harvestTheProductionPhone()
        let unexplained = try fieldsNotRecomputableFromPublicValues(harvest.phoneSent)
        XCTAssertEqual(unexplained.map(\.name), [], "the phone sent fields the answering peer cannot recompute from public values")
        let recovered = try grindEverySixDigitPIN(harvest, targets: unexplained.compactMap(\.bytes))
        XCTAssertNil(recovered, "H1: the answering peer recovered the PIN offline from what the phone sent")
    }

    /// The same claim, asserted on the wire sequence: before the person's Match the initiator sends a version, a commitment that opens to
    /// its key and nonce, and that key and nonce. Nothing else, and nothing a guess can be tested on.
    func testBeforeTheMatchTheInitiatorSendsOnlyPublicValues() throws {
        let harvest = try harvestTheSASInitiator()
        XCTAssertEqual(harvest.phoneSent.map(\.type), [.pairHello, .pairSasReveal])
        let unexplained = try fieldsNotRecomputableFromPublicValues(harvest.phoneSent)
        XCTAssertEqual(unexplained.map(\.name), [])
        XCTAssertNil(try grindEverySixDigitPIN(harvest, targets: unexplained.compactMap(\.bytes)))
    }

    /// The two checks above are not vacuous: a commitment to other values is flagged, a field
    /// keyed by a PIN is flagged, and the grind recovers that PIN from it.
    func testTheRecomputabilityCheckAndTheGrindCatchAFieldThatDependsOnASecret() throws {
        var harvest = try harvestTheSASInitiator()
        var forged = harvest.phoneSent[0]
        forged.pairingCommit = flippingFirstByte(try XCTUnwrap(forged.pairingCommit))
        XCTAssertEqual(
            try fieldsNotRecomputableFromPublicValues([forged, harvest.phoneSent[1]]).map(\.name), ["pairHello.pairingCommit"]
        )
        // A PIN proof as the PIN pairing built it, keyed under a value the peer sent.
        let phoneKey = try XCTUnwrap(harvest.phoneSent[1].pairingPublicKey)
        let peerKey = try XCTUnwrap(harvest.peerSent[0].pairingPublicKey)
        let peerNonce = try XCTUnwrap(harvest.peerSent[0].pairingNonce)
        let pinKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: Data("000007".utf8)), salt: peerNonce,
            info: Data("passsumo pairing v1".utf8), outputByteCount: 32
        )
        var proof = ApprovalEnvelope(type: .pairSasConfirm)
        proof.pairingMAC = Data(HMAC<SHA256>.authenticationCode(for: Data("A".utf8) + phoneKey + peerKey, using: pinKey))
        harvest.phoneSent.append(proof)
        let unexplained = try fieldsNotRecomputableFromPublicValues(harvest.phoneSent)
        XCTAssertEqual(unexplained.map(\.name), ["pairSasConfirm.pairingMAC"])
        XCTAssertEqual(try grindEverySixDigitPIN(harvest, targets: unexplained.compactMap(\.bytes)), "000007")
    }

    // MARK: - The window

    private let opened = Date(timeIntervalSince1970: 1_800_000_000)

    private func windowError<T>(_ body: () throws -> T) -> ApprovalPairingWindowError? {
        do {
            _ = try body()
            return nil
        } catch let error as ApprovalPairingWindowError {
            return error
        } catch {
            return nil
        }
    }

    private func freshWindow() throws -> ApprovalPairingWindow {
        ApprovalPairingWindow(openedAt: opened)
    }

    func testAFreshWindowHasThreeTriesAndA120SecondDeadline() throws {
        let window = try freshWindow()
        XCTAssertEqual(ApprovalPairingWindow.attemptLimit, 3)
        XCTAssertEqual(window.remainingAttempts, 3)
        XCTAssertFalse(window.isClosed)
        XCTAssertTrue(window.isOpen(at: opened))
        XCTAssertEqual(window.deadline, opened.addingTimeInterval(120))
    }

    func testEachChargeSpendsOneTryAndTheThirdClosesTheWindow() throws {
        var window = try freshWindow()
        for expected in [2, 1, 0] {
            try window.chargeAttempt(at: opened)
            XCTAssertEqual(window.remainingAttempts, expected)
        }
        XCTAssertTrue(window.isClosed)
        XCTAssertFalse(window.isOpen(at: opened))
        XCTAssertEqual(windowError { try window.chargeAttempt(at: opened) }, .closed)
        XCTAssertEqual(window.remainingAttempts, 0, "the counter does not underflow")
    }

    func testTheDeadlineClosesTheWindowEvenWithTriesInHand() throws {
        var window = try freshWindow()
        XCTAssertTrue(window.isOpen(at: window.deadline.addingTimeInterval(-0.1)))
        XCTAssertFalse(window.isOpen(at: window.deadline))
        XCTAssertEqual(windowError { try window.chargeAttempt(at: window.deadline) }, .expired)
        XCTAssertTrue(window.isClosed)
        XCTAssertEqual(window.remainingAttempts, 3, "expiry is not exhaustion")
        XCTAssertEqual(windowError { try window.chargeAttempt(at: opened) }, .closed, "a closed window stays closed")
    }

    func testAGrantClosesTheWindowAndItGrantsOnce() throws {
        var window = try freshWindow()
        window.recordSuccess()
        XCTAssertTrue(window.isClosed)
        XCTAssertEqual(window.remainingAttempts, 0)
        XCTAssertEqual(windowError { try window.chargeAttempt(at: opened) }, .closed)
    }

    // MARK: - Numeric comparison: harness

    private func sasError<T>(_ body: () throws -> T) -> SASPairingError? {
        do {
            _ = try body()
            return nil
        } catch let error as SASPairingError {
            return error
        } catch {
            return nil
        }
    }

    /// Every numeric-comparison message goes through `ApprovalFraming` and back, and its body is
    /// measured against the frame limit first (`ApprovalFraming.encode` traps on an oversized body).
    private func carry(_ message: SASPairingMessage) throws -> SASPairingMessage {
        let body = try JSONEncoder().encode(message.envelope)
        XCTAssertLessThanOrEqual(body.count, ApprovalFraming.maximumFrameLength, "\(message.kindName) does not fit a frame")
        guard body.count <= ApprovalFraming.maximumFrameLength else { throw HarnessFailure.aFrameDoesNotFit }
        return try XCTUnwrap(SASPairingMessage(envelope: try wire(message.envelope)))
    }

    /// Deterministic 32-byte values, `SHA-256("<seed>/<label>")`, so a run is the same on every
    /// machine. X25519 takes any 32 bytes as a private key (it clamps them).
    private func seeded(_ seed: Int, _ label: String) -> Data {
        Data(SHA256.hash(data: Data("\(seed)/\(label)".utf8)))
    }

    private func seededKey(_ seed: Int, _ label: String) throws -> Curve25519.KeyAgreement.PrivateKey {
        try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: seeded(seed, label))
    }

    private let sasTrustKey = Data(repeating: 0x7E, count: 32)

    private func makeInitiator(seed: Int = 1, identity: PairingPhoneIdentity? = nil) throws -> SASPairingInitiator {
        try SASPairingInitiator.pinned(identity: identity ?? phoneIdentity, privateKey: try seededKey(seed, "A"), nonce: seeded(seed, "nA"))
    }

    private func makeListener(seed: Int = 1, name: String? = nil) throws -> SASPairingListener {
        try SASPairingListener.pinned(
            macID: macID, macName: name ?? macName,
            privateKey: try seededKey(seed, "B"), nonce: seeded(seed, "nB"), trustKey: sasTrustKey, pairedAt: pairedAt
        )
    }

    /// Hello, keys and reveal under one window; returns the code each side shows.
    private func reachTheComparison(
        _ initiator: inout SASPairingInitiator, _ listener: inout SASPairingListener
    ) throws -> (initiator: PairingSAS, listener: PairingSAS) {
        var window = try freshWindow()
        guard case .send(let keys) = try listener.advance(try carry(try initiator.start()), charging: &window, at: opened),
              case .sendAndCompare(let reveal, let initiatorCode) = try initiator.advance(try carry(keys)),
              case .compare(let listenerCode) = try listener.advance(try carry(reveal), charging: &window, at: opened)
        else { throw HarnessFailure.theExchangeDidNotReachTheGrant }
        return (initiatorCode, listenerCode)
    }

    private func assertPhonePaired(
        _ granted: PairingGrantPayload, _ record: PairedApprover, file: StaticString = #filePath, line: UInt = #line
    ) {
        XCTAssertEqual(granted.trustKey, sasTrustKey, file: file, line: line)
        XCTAssertEqual(record.trustKey, sasTrustKey, file: file, line: line)
        XCTAssertEqual(granted.macID, macID, file: file, line: line)
        XCTAssertEqual(granted.macName, macName, file: file, line: line)
        XCTAssertEqual(record.approverID, approverID, file: file, line: line)
        XCTAssertEqual(record.deviceName, "Test phone", "trimmed display text", file: file, line: line)
        XCTAssertEqual(record.publicKeyX963, signing.publicKeyX963, file: file, line: line)
        XCTAssertEqual(record.agreementPublicKeyX963, agreement.publicKeyX963, file: file, line: line)
        XCTAssertEqual(record.pairedAt, pairedAt, file: file, line: line)
        XCTAssertFalse(record.needsRepairing, file: file, line: line)
        XCTAssertEqual(granted.peerKind, PairingPeerKind.approver.rawValue, "the grant echoes the kind", file: file, line: line)
    }

    /// A grant sealed by hand under the attempt's real keys, as some other listener would send it:
    /// the initiator is left awaiting the grant.
    private func handMadeSASGrant(
        _ payload: PairingGrantPayload, identity: PairingPhoneIdentity
    ) throws -> (SASPairingInitiator, SASPairingMessage) {
        try handMadeSASGrant(sealing: try JSONEncoder().encode(payload), identity: identity)
    }

    /// The same with any bytes in the box: a box that opens under the real key and holds them.
    private func handMadeSASGrant(
        sealing content: Data, identity: PairingPhoneIdentity
    ) throws -> (SASPairingInitiator, SASPairingMessage) {
        var initiator = try makeInitiator(seed: 6, identity: identity)
        let listenerKey = try seededKey(6, "B")
        let listenerNonce = seeded(6, "nB")
        _ = try initiator.start()
        _ = try initiator.advance(.keys(publicKey: listenerKey.publicKey.rawRepresentation, nonce: listenerNonce))
        _ = try initiator.personAnswered(matches: true)
        let initiatorKey = try seededKey(6, "A").publicKey.rawRepresentation
        let agreed = try SASPairingCrypto.agreement(
            privateKey: listenerKey, peerPublicKey: initiatorKey,
            initiatorKey: initiatorKey, listenerKey: listenerKey.publicKey.rawRepresentation,
            initiatorNonce: seeded(6, "nA"), listenerNonce: listenerNonce
        )
        let sealed = try ChaChaPoly.seal(content, using: agreed.keys.grant).combined
        return (initiator, .grant(proof: SASPairingCrypto.listenerProof(keys: agreed.keys, transcript: agreed.transcript), sealedGrant: sealed))
    }

    /// A confirm sealed by hand under the attempt's real keys around any bytes, for a listener that
    /// reached the comparison with `makeInitiator(seed:)`'s values.
    private func handMadeSASConfirm(sealing content: Data, seed: Int) throws -> SASPairingMessage {
        let initiatorKey = try seededKey(seed, "A")
        let listenerKey = try seededKey(seed, "B").publicKey.rawRepresentation
        let agreed = try SASPairingCrypto.agreement(
            privateKey: initiatorKey, peerPublicKey: listenerKey,
            initiatorKey: initiatorKey.publicKey.rawRepresentation, listenerKey: listenerKey,
            initiatorNonce: seeded(seed, "nA"), listenerNonce: seeded(seed, "nB")
        )
        let sealed = try ChaChaPoly.seal(content, using: agreed.keys.identity).combined
        return .confirm(proof: SASPairingCrypto.initiatorProof(keys: agreed.keys, transcript: agreed.transcript), sealedIdentity: sealed)
    }

    // MARK: - Numeric comparison: the happy path, both roles

    func testBothScreensShowTheSameCodeAndTheMacsMatchFirstEndsPaired() throws {
        var phone = try makeInitiator()
        var mac = try makeListener()
        let codes = try reachTheComparison(&phone, &mac)
        XCTAssertEqual(codes.initiator, codes.listener)
        XCTAssertEqual(phone.code, codes.initiator)
        XCTAssertEqual(mac.code, codes.listener)
        let macAnswer = try mac.personAnswered(matches: true)
        XCTAssertEqual(macAnswer, .waiting, "the Mac's Match alone grants nothing")
        guard case .send(let confirm) = try phone.personAnswered(matches: true) else { return XCTFail("no confirm") }
        guard case .paired(let grant, let record) = try mac.advanceInAFreshWindow(try carry(confirm)) else { return XCTFail("no grant") }
        guard case .paired(let granted) = try phone.advance(try carry(grant)) else { return XCTFail("grant did not open") }
        assertPhonePaired(granted, record)
    }

    func testAConfirmThatArrivesFirstWaitsForTheMacsMatchAndBothSidesEndTerminal() throws {
        var phone = try makeInitiator(seed: 2)
        var mac = try makeListener(seed: 2)
        let codes = try reachTheComparison(&phone, &mac)
        XCTAssertEqual(codes.initiator, codes.listener)
        guard case .send(let confirm) = try phone.personAnswered(matches: true) else { return XCTFail("no confirm") }
        let macStep = try mac.advanceInAFreshWindow(try carry(confirm))
        XCTAssertEqual(macStep, .waiting, "a verified confirm alone grants nothing")
        guard case .paired(let grant, let record) = try mac.personAnswered(matches: true) else { return XCTFail("no grant") }
        guard case .paired(let granted) = try phone.advance(try carry(grant)) else { return XCTFail("grant did not open") }
        assertPhonePaired(granted, record)
        XCTAssertEqual(sasError { try mac.advanceInAFreshWindow(confirm) }, .exchangeAlreadyFinished)
        XCTAssertEqual(sasError { try mac.personAnswered(matches: true) }, .exchangeAlreadyFinished)
        XCTAssertEqual(sasError { try phone.advance(grant) }, .exchangeAlreadyFinished)
        XCTAssertEqual(sasError { try phone.personAnswered(matches: true) }, .exchangeAlreadyFinished)
    }

    func testEveryComparisonAttemptMintsItsOwnKeysAndNonces() throws {
        var first = SASPairingInitiator(identity: phoneIdentity)
        var second = SASPairingInitiator(identity: phoneIdentity)
        XCTAssertNotEqual(try first.start(), try second.start(), "a fresh key and nonce make a fresh commitment")
        let hello = SASPairingMessage.hello(version: 2, commitment: Data(count: 32))
        var macOne = try SASPairingListener(macID: macID, macName: macName)
        var macTwo = try SASPairingListener(macID: macID, macName: macName)
        guard case .send(.keys(let keyOne, let nonceOne)) = try macOne.advanceInAFreshWindow(hello),
              case .send(.keys(let keyTwo, let nonceTwo)) = try macTwo.advanceInAFreshWindow(hello)
        else { return XCTFail("no keys") }
        XCTAssertNotEqual(keyOne, keyTwo)
        XCTAssertNotEqual(nonceOne, nonceTwo)
    }

    /// A role's key and nonce come into being when its attempt needs
    /// them (the initiator's `start`, the listener's answer to a hello), so a role copied or kept
    /// before then holds nothing to read: a listener's values cannot be known before the
    /// commitment that must not depend on them, and each copy mints its own.
    func testARoleCopiedBeforeItsAttemptStartsHoldsNoKeyOrNonceAndEachCopyMintsItsOwn() throws {
        let phone = SASPairingInitiator(identity: phoneIdentity)
        XCTAssertNil(phone.publicKey, "no key before start")
        var phoneCopy = phone
        var phoneOriginal = phone
        XCTAssertNotEqual(try phoneCopy.start(), try phoneOriginal.start(), "a copy commits to values of its own")
        let mac = try SASPairingListener(macID: macID, macName: macName)
        XCTAssertNil(mac.publicKey, "no key before a commitment arrived")
        var macCopy = mac
        var macOriginal = mac
        let hello = SASPairingMessage.hello(version: 2, commitment: Data(count: 32))
        guard case .send(.keys(let copyKey, let copyNonce)) = try macCopy.advanceInAFreshWindow(hello),
              case .send(.keys(let originalKey, let originalNonce)) = try macOriginal.advanceInAFreshWindow(hello)
        else { return XCTFail("no keys") }
        XCTAssertNotEqual(copyKey, originalKey)
        XCTAssertNotEqual(copyNonce, originalNonce)
        XCTAssertEqual(macCopy.publicKey, copyKey)
        // Kept past its hello, a role answers nothing a second time.
        XCTAssertEqual(sasError { try macCopy.advanceInAFreshWindow(hello) }, .unexpectedMessage)
        XCTAssertEqual(sasError { try phoneCopy.start() }, .exchangeAlreadyFinished)
    }

    /// Owner, 2026-11-17: eight digits, shown as two groups of four.
    func testTheCodeIsEightDigitsInTwoGroupsOfFourWithLeadingZerosKept() {
        XCTAssertEqual(PairingSAS.digitCount, 8)
        XCTAssertEqual(PairingSAS(value: 421_735)?.digits, "00421735")
        XCTAssertEqual(PairingSAS(value: 421_735)?.grouped, "0042 1735")
        XCTAssertEqual(PairingSAS(value: 0)?.grouped, "0000 0000")
        XCTAssertEqual(PairingSAS(value: 99_999_999)?.grouped, "9999 9999")
        XCTAssertNotNil(PairingSAS(value: 1_000_000))
        XCTAssertNil(PairingSAS(value: 100_000_000))
    }

    /// The pairing protocol, recomputed from the literal labels and layouts with CryptoKit
    /// primitives only, against what the two sides put on the wire.
    func testTheWireMatchesTheByteContractRecomputedFromTheLiteralLabels() throws {
        let a = try seededKey(11, "A")
        let b = try seededKey(11, "B")
        let nA = seeded(11, "nA")
        let nB = seeded(11, "nB")
        let keyA = a.publicKey.rawRepresentation
        let keyB = b.publicKey.rawRepresentation
        var phone = try SASPairingInitiator.pinned(identity: phoneIdentity, privateKey: a, nonce: nA)
        var mac = try SASPairingListener.pinned(macID: macID, macName: macName, privateKey: b, nonce: nB, trustKey: sasTrustKey, pairedAt: pairedAt)

        // hello: version 2 and C = SHA-256("passsumo pairing v2 commit" ‖ A ‖ nA).
        let hello = try carry(try phone.start())
        XCTAssertEqual(hello, .hello(version: 2, commitment: Data(SHA256.hash(data: Data("passsumo pairing v2 commit".utf8) + keyA + nA))))
        XCTAssertEqual(try fields(of: hello.envelope).map(\.name), ["pairHello.pairingCommit", "pairHello.pairingVersion", "pairHello.type", "pairHello.v"])
        guard case .send(let keys) = try mac.advanceInAFreshWindow(hello) else { return XCTFail("no keys") }
        XCTAssertEqual(keys, .keys(publicKey: keyB, nonce: nB))
        guard case .sendAndCompare(let reveal, let phoneCode) = try phone.advance(try carry(keys)) else { return XCTFail("no reveal") }
        XCTAssertEqual(reveal, .reveal(publicKey: keyA, nonce: nA))
        guard case .compare(let macCode) = try mac.advanceInAFreshWindow(try carry(reveal)) else { return XCTFail("no code") }

        // T = "passsumo pairing v2" ‖ A ‖ B ‖ nA ‖ nB, 147 bytes.
        let t = Data("passsumo pairing v2".utf8) + keyA + keyB + nA + nB
        XCTAssertEqual(t.count, 147)
        XCTAssertEqual(SASPairingCrypto.transcriptByteCount, 147)
        // SAS = UInt64(big-endian first 8 bytes of SHA-256("passsumo pairing v2 sas" ‖ T)) mod 10^8.
        let digest = Array(SHA256.hash(data: Data("passsumo pairing v2 sas".utf8) + t))
        let wide = digest[0 ..< 8].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        XCTAssertEqual(phoneCode.value, UInt32(wide % 100_000_000))
        XCTAssertEqual(phoneCode.digits, String(format: "%08llu", wide % 100_000_000))
        XCTAssertEqual(macCode, phoneCode)

        // Z = X25519(a, B); each key = HKDF-SHA256(ikm Z, salt SHA-256(T), info), 32 bytes.
        let z = try a.sharedSecretFromKeyAgreement(with: b.publicKey).withUnsafeBytes { Data($0) }
        func key(_ info: String) -> SymmetricKey {
            HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: z), salt: Data(SHA256.hash(data: t)), info: Data(info.utf8), outputByteCount: 32
            )
        }
        _ = try mac.personAnswered(matches: true)
        guard case .send(.confirm(let proofA, let sealedIdentity)) = try phone.personAnswered(matches: true) else {
            return XCTFail("no confirm")
        }
        XCTAssertEqual(proofA, Data(HMAC<SHA256>.authenticationCode(for: Data("A".utf8) + t, using: key("passsumo pairing v2 confirm A"))))
        let identity = try JSONDecoder().decode(
            PairingPhoneIdentity.self,
            from: try ChaChaPoly.open(try ChaChaPoly.SealedBox(combined: sealedIdentity), using: key("passsumo pairing v2 identity"))
        )
        XCTAssertEqual(identity.approverID, approverID)
        XCTAssertEqual(identity.deviceName, "Test phone", "trimmed before sealing")
        XCTAssertEqual(identity.signingPublicKeyX963, signing.publicKeyX963)
        guard case .paired(.grant(let proofB, let sealedGrant), _) = try mac.advanceInAFreshWindow(try carry(.confirm(proof: proofA, sealedIdentity: sealedIdentity))) else {
            return XCTFail("no grant")
        }
        XCTAssertEqual(proofB, Data(HMAC<SHA256>.authenticationCode(for: Data("B".utf8) + t, using: key("passsumo pairing v2 confirm B"))))
        let grant = try JSONDecoder().decode(
            PairingGrantPayload.self,
            from: try ChaChaPoly.open(try ChaChaPoly.SealedBox(combined: sealedGrant), using: key("passsumo pairing v2 grant"))
        )
        XCTAssertEqual(grant.trustKey, sasTrustKey)
        XCTAssertEqual(grant.macID, macID)
        XCTAssertEqual(grant.macName, macName)
    }

    // MARK: - Numeric comparison: the claims

    /// A relay E runs one attempt with each side under fixed keys and nonces of its own, and the
    /// two screens show different codes (200 seeded attempts). Non-adaptive, so it holds whatever
    /// the defences: the adaptive relay below is the test that fails when one is removed.
    func testARelayThatRunsOneAttemptWithEachSideLeavesTheTwoScreensShowingDifferentCodes() throws {
        for seed in 0 ..< 200 {
            var phone = try makeInitiator(seed: seed)
            var mac = try makeListener(seed: seed)
            let towardMac = try seededKey(seed, "E->B")
            let towardMacNonce = seeded(seed, "nE->B")
            let towardPhone = try seededKey(seed, "E->A")
            let towardPhoneNonce = seeded(seed, "nE->A")

            guard case .hello = try carry(try phone.start()) else { return XCTFail("no hello") }
            let ownHello = SASPairingMessage.hello(
                version: 2, commitment: SASPairingCrypto.commitment(publicKey: towardMac.publicKey.rawRepresentation, nonce: towardMacNonce)
            )
            guard case .send = try mac.advanceInAFreshWindow(try carry(ownHello)) else { return XCTFail("no keys from the Mac") }
            let ownKeys = SASPairingMessage.keys(publicKey: towardPhone.publicKey.rawRepresentation, nonce: towardPhoneNonce)
            guard case .sendAndCompare(_, let phoneCode) = try phone.advance(try carry(ownKeys)) else {
                return XCTFail("no reveal from the phone")
            }
            let ownReveal = SASPairingMessage.reveal(publicKey: towardMac.publicKey.rawRepresentation, nonce: towardMacNonce)
            guard case .compare(let macCode) = try mac.advanceInAFreshWindow(try carry(ownReveal)) else { return XCTFail("no code on the Mac") }
            XCTAssertNotEqual(phoneCode, macCode, "seed \(seed): the relay made both screens show \(phoneCode.grouped)")
        }
    }

    /// The relay's offline search, as it runs whenever the protocol lets it pick a value after
    /// seeing the other side's: the first nonce (a counter in its first 8 bytes) that makes
    /// `SHA-256("passsumo pairing v2 sas" ‖ prefix ‖ nonce ‖ suffix)` show `target`'s first group
    /// of four digits. Held to one group (about 10^4 hashes) to keep the suite fast; matching all
    /// eight digits is the same search about 10^4 times longer.
    private func grindNonceForTheFirstGroup(prefix: Data, suffix: Data, of target: PairingSAS) -> Data? {
        var start = SHA256()
        start.update(data: SASPairingCrypto.codeLabel + prefix)
        let wanted = UInt64(target.value) / 10_000
        var candidate = [UInt8](repeating: 0, count: SASPairingCrypto.nonceByteCount)
        for counter in UInt64(0) ..< 1 << 22 {
            for index in 0 ..< 8 { candidate[index] = UInt8(truncatingIfNeeded: counter >> (56 - 8 * UInt64(index))) }
            var hasher = start
            candidate.withUnsafeBytes { hasher.update(bufferPointer: $0) }
            hasher.update(data: suffix)
            let wide = hasher.finalize().prefix(8).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
            if wide % 100_000_000 / 10_000 == wanted { return Data(candidate) }
        }
        return nil
    }

    private func firstGroup(_ code: PairingSAS) -> String { String(code.grouped.prefix(4)) }

    /// An adaptive relay. E holds one attempt with each side,
    /// once a side's values are in, searches for values of its own that make that side show the
    /// other side's code. Toward the Mac its search lands on a reveal other than the one it
    /// committed to, and the Mac's commitment check refuses it. Toward the phone its search needs
    /// the phone's key and nonce before its own keys go out, and the phone's hello carries only
    /// the commitment. Each half fails if its defence is removed: the check at the reveal, or a
    /// hello that carries the initiator's values.
    func testAnAdaptiveRelayFindsNoValuesThatMakeOneScreenShowTheOthersCode() throws {
        // Toward the Mac. First the phone's code X, from E's attempt with the phone.
        var phone = try makeInitiator(seed: 30)
        _ = try phone.start()
        let keysTowardPhone = SASPairingMessage.keys(publicKey: try seededKey(30, "E->A").publicKey.rawRepresentation, nonce: seeded(30, "nE->A"))
        guard case .sendAndCompare(_, let phoneCode) = try phone.advance(try carry(keysTowardPhone)) else { return XCTFail("no code on the phone") }
        let relayKey = try seededKey(30, "E->B").publicKey.rawRepresentation
        var mac = try makeListener(seed: 30)
        var window = try freshWindow()
        let committed = SASPairingMessage.hello(version: 2, commitment: SASPairingCrypto.commitment(publicKey: relayKey, nonce: seeded(30, "nE->B")))
        guard case .send(.keys(let macKey, let macNonce)) = try mac.advance(try carry(committed), charging: &window, at: opened) else {
            return XCTFail("no keys from the Mac")
        }
        let adaptiveNonce = try XCTUnwrap(grindNonceForTheFirstGroup(prefix: SASPairingCrypto.transcriptLabel + relayKey + macKey, suffix: macNonce, of: phoneCode))
        let adaptiveCode = SASPairingCrypto.code(transcript: SASPairingCrypto.transcript(
            initiatorKey: relayKey, listenerKey: macKey, initiatorNonce: adaptiveNonce, listenerNonce: macNonce
        ))
        XCTAssertEqual(firstGroup(adaptiveCode), firstGroup(phoneCode), "the search is real: this reveal steers the Mac's code")
        let refused = sasError { try mac.advance(try carry(.reveal(publicKey: relayKey, nonce: adaptiveNonce)), charging: &window, at: opened) }
        XCTAssertEqual(refused, .commitmentMismatch, "the Mac took a reveal chosen after its keys")
        XCTAssertNil(mac.code)

        // Toward the phone. First the Mac's code Y, from E's attempt with another Mac.
        var otherMac = try makeListener(seed: 31)
        var otherWindow = try freshWindow()
        let otherKey = try seededKey(31, "E->B").publicKey.rawRepresentation
        let otherNonce = seeded(31, "nE->B")
        _ = try otherMac.advance(.hello(version: 2, commitment: SASPairingCrypto.commitment(publicKey: otherKey, nonce: otherNonce)), charging: &otherWindow, at: opened)
        guard case .compare(let macCode) = try otherMac.advance(.reveal(publicKey: otherKey, nonce: otherNonce), charging: &otherWindow, at: opened) else {
            return XCTFail("no code on the Mac")
        }
        var victim = try makeInitiator(seed: 31)
        let hello = try wire(try victim.start().envelope)
        // E's keys must go out now; it searches with whatever of the phone's values it can read.
        let ownKey = try seededKey(31, "E->A").publicKey.rawRepresentation
        var ownNonce = seeded(31, "nE->A")
        if let phoneKey = hello.pairingPublicKey, let phoneNonce = hello.pairingNonce {
            ownNonce = try XCTUnwrap(grindNonceForTheFirstGroup(
                prefix: SASPairingCrypto.transcriptLabel + phoneKey + ownKey + phoneNonce, suffix: Data(), of: macCode
            ))
        }
        guard case .sendAndCompare(_, let victimCode) = try victim.advance(try carry(.keys(publicKey: ownKey, nonce: ownNonce))) else {
            return XCTFail("no code on the phone")
        }
        XCTAssertNotEqual(firstGroup(victimCode), firstGroup(macCode), "the relay chose its keys after reading the phone's values")
    }

    /// The listener refuses a reveal that does not open the commitment, so a relay cannot pick its
    /// key or nonce after seeing the listener's: no code is shown, and the attempt is over.
    func testTheListenerRefusesARevealThatDoesNotOpenTheCommitment() throws {
        let key = try seededKey(1, "A").publicKey.rawRepresentation
        let nonce = seeded(1, "nA")
        let otherKey = try seededKey(9, "A").publicKey.rawRepresentation
        for reveal in [
            SASPairingMessage.reveal(publicKey: otherKey, nonce: nonce),
            SASPairingMessage.reveal(publicKey: key, nonce: flippingFirstByte(nonce)),
        ] {
            var mac = try makeListener()
            _ = try mac.advanceInAFreshWindow(.hello(version: 2, commitment: SASPairingCrypto.commitment(publicKey: key, nonce: nonce)))
            let error = sasError { try mac.advanceInAFreshWindow(try carry(reveal)) }
            XCTAssertEqual(error, .commitmentMismatch)
            XCTAssertEqual(error?.failureReason, .badCommitment)
            XCTAssertNil(mac.code, "no code for a reveal that broke its commitment")
            XCTAssertEqual(sasError { try mac.personAnswered(matches: true) }, .exchangeAlreadyFinished)
        }
    }

    /// A relay that rewrites the listener's key or nonce on the way to the initiator leaves the two
    /// sides on different transcripts: the codes differ, and even if both people tapped Match the
    /// initiator's proof fails at the listener.
    func testATamperedListenerKeyOrNonceBreaksTheProof() throws {
        for rewritesTheKey in [true, false] {
            var phone = try makeInitiator(seed: 3)
            var mac = try makeListener(seed: 3)
            guard case .send(.keys(let key, let nonce)) = try mac.advanceInAFreshWindow(try carry(try phone.start())) else {
                return XCTFail("no keys")
            }
            let relayKey = try seededKey(4, "E").publicKey.rawRepresentation
            let rewritten = rewritesTheKey
                ? SASPairingMessage.keys(publicKey: relayKey, nonce: nonce)
                : SASPairingMessage.keys(publicKey: key, nonce: flippingFirstByte(nonce))
            guard case .sendAndCompare(let reveal, let phoneCode) = try phone.advance(try carry(rewritten)),
                  case .compare(let macCode) = try mac.advanceInAFreshWindow(try carry(reveal))
            else { return XCTFail("did not reach the comparison") }
            XCTAssertNotEqual(phoneCode, macCode)
            _ = try mac.personAnswered(matches: true)
            guard case .send(let confirm) = try phone.personAnswered(matches: true) else { return XCTFail("no confirm") }
            let error = sasError { try mac.advanceInAFreshWindow(try carry(confirm)) }
            XCTAssertEqual(error, .proofMismatch, rewritesTheKey ? "key" : "nonce")
            XCTAssertEqual(error?.failureReason, .badProof)
        }
    }

    func testATamperedConfirmProofOrIdentityBoxEndsTheAttempt() throws {
        for tampersTheProof in [true, false] {
            var phone = try makeInitiator(seed: 5)
            var mac = try makeListener(seed: 5)
            _ = try reachTheComparison(&phone, &mac)
            _ = try mac.personAnswered(matches: true)
            guard case .send(.confirm(let proof, let sealed)) = try phone.personAnswered(matches: true) else {
                return XCTFail("no confirm")
            }
            let tampered = tampersTheProof
                ? SASPairingMessage.confirm(proof: flippingFirstByte(proof), sealedIdentity: sealed)
                : SASPairingMessage.confirm(proof: proof, sealedIdentity: flippingFirstByte(sealed))
            let error = sasError { try mac.advanceInAFreshWindow(try carry(tampered)) }
            XCTAssertEqual(error, tampersTheProof ? .proofMismatch : .identityNotOpened)
            XCTAssertEqual(error?.failureReason, .badProof)
            XCTAssertEqual(sasError { try mac.advanceInAFreshWindow(.confirm(proof: proof, sealedIdentity: sealed)) }, .exchangeAlreadyFinished)
        }
    }

    func testATamperedGrantProofOrGrantBoxHandsTheInitiatorNoTrustKey() throws {
        for tampersTheProof in [true, false] {
            var phone = try makeInitiator(seed: 5)
            var mac = try makeListener(seed: 5)
            _ = try reachTheComparison(&phone, &mac)
            _ = try mac.personAnswered(matches: true)
            guard case .send(let confirm) = try phone.personAnswered(matches: true),
                  case .paired(.grant(let proof, let sealed), _) = try mac.advanceInAFreshWindow(try carry(confirm))
            else { return XCTFail("no grant") }
            let tampered = tampersTheProof
                ? SASPairingMessage.grant(proof: flippingFirstByte(proof), sealedGrant: sealed)
                : SASPairingMessage.grant(proof: proof, sealedGrant: flippingFirstByte(sealed))
            let error = sasError { try phone.advance(try carry(tampered)) }
            XCTAssertEqual(error, tampersTheProof ? .proofMismatch : .grantNotOpened)
            XCTAssertEqual(error?.failureReason, .badProof)
            XCTAssertEqual(sasError { try phone.advance(.grant(proof: proof, sealedGrant: sealed)) }, .exchangeAlreadyFinished)
        }
    }

    func testAGrantWithAShortTrustKeyOrNoMacIDIsRefused() throws {
        let short = try handMadeSASGrant(PairingGrantPayload(trustKey: Data(count: 16), macID: "m", macName: "M"), identity: phoneIdentity)
        var shortInitiator = short.0
        XCTAssertEqual(sasError { try shortInitiator.advance(try carry(short.1)) }, .malformedTrustKey(byteCount: 16))
        let anonymous = try handMadeSASGrant(PairingGrantPayload(trustKey: sasTrustKey, macID: "", macName: "M"), identity: phoneIdentity)
        var anonymousInitiator = anonymous.0
        XCTAssertEqual(sasError { try anonymousInitiator.advance(try carry(anonymous.1)) }, .malformedGrant)
    }

    /// A box that opens under a proof that verified but holds no
    /// usable JSON came from the real peer, not from a tamper, so it is `malformed`, not `badProof`.
    func testABoxThatOpensButHoldsNoUsableJSONIsMalformedNotABadProof() throws {
        for content in [Data("not json".utf8), Data("{}".utf8)] {
            var phone = try makeInitiator(seed: 15)
            var mac = try makeListener(seed: 15)
            _ = try reachTheComparison(&phone, &mac)
            let identityError = sasError { try mac.advanceInAFreshWindow(try carry(try handMadeSASConfirm(sealing: content, seed: 15))) }
            XCTAssertEqual(identityError, .malformedIdentity)
            XCTAssertEqual(identityError?.failureReason, .malformed)
            let made = try handMadeSASGrant(sealing: content, identity: phoneIdentity)
            var initiator = made.0
            let grantError = sasError { try initiator.advance(try carry(made.1)) }
            XCTAssertEqual(grantError, .malformedGrant)
            XCTAssertEqual(grantError?.failureReason, .malformed)
        }
    }

    func testAComparisonIdentityWithKeysThatAreNotP256PointsIsRefused() throws {
        var identity = phoneIdentity
        identity.signingPublicKeyX963 = Data(count: 65)
        var phone = try makeInitiator(identity: identity)
        var mac = try makeListener()
        _ = try reachTheComparison(&phone, &mac)
        guard case .send(let confirm) = try phone.personAnswered(matches: true) else { return XCTFail("no confirm") }
        let error = sasError { try mac.advanceInAFreshWindow(try carry(confirm)) }
        XCTAssertEqual(error, .malformedIdentity)
        XCTAssertEqual(error?.failureReason, .malformed)
    }

    /// Every frame fits `ApprovalFraming` (16 KiB) whatever either device is named: the names are
    /// capped before sealing. `carry` measures each body before encoding it.
    func testEveryFrameFitsTheFrameLimitWhateverTheDevicesAreNamed() throws {
        let hostile = String(repeating: "\u{01}/\u{1F600}\"\\", count: 20_000)
        XCTAssertGreaterThan(hostile.utf8.count, ApprovalFraming.maximumFrameLength, "uncapped, the name alone would not fit")
        var identity = phoneIdentity
        identity.deviceName = hostile
        var phone = try makeInitiator(seed: 7, identity: identity)
        var mac = try makeListener(seed: 7, name: hostile)
        _ = try reachTheComparison(&phone, &mac)
        _ = try mac.personAnswered(matches: true)
        guard case .send(let confirm) = try phone.personAnswered(matches: true),
              case .paired(let grant, let record) = try mac.advanceInAFreshWindow(try carry(confirm)),
              case .paired(let granted) = try phone.advance(try carry(grant))
        else { return XCTFail("did not pair") }
        XCTAssertLessThanOrEqual(record.deviceName.utf8.count, ApprovalRequest.maximumStringBytes)
        XCTAssertLessThanOrEqual(granted.macName.utf8.count, ApprovalRequest.maximumStringBytes)
        for reason in SASPairingFailureReason.allCases {
            XCTAssertEqual(try carry(.failure(reason)), .failure(reason))
        }
    }

    // MARK: - Numeric comparison: Doesn't Match, order, versions, keys

    func testThePhonesDoesNotMatchEndsTheAttemptOnBothSides() throws {
        var phone = try makeInitiator(seed: 8)
        var mac = try makeListener(seed: 8)
        _ = try reachTheComparison(&phone, &mac)
        let error = sasError { try phone.personAnswered(matches: false) }
        XCTAssertEqual(error, .codeMismatch)
        let reason = try XCTUnwrap(error?.failureReason)
        XCTAssertEqual(reason, .mismatch)
        let told = sasError { try mac.advanceInAFreshWindow(try carry(.failure(reason))) }
        XCTAssertEqual(told, .peerRefused(.mismatch))
        XCTAssertNil(told?.failureReason, "a refusal is not answered with another")
        XCTAssertEqual(sasError { try mac.personAnswered(matches: true) }, .exchangeAlreadyFinished, "a late Match grants nothing")
        XCTAssertEqual(sasError { try phone.personAnswered(matches: true) }, .exchangeAlreadyFinished)
    }

    func testTheMacsDoesNotMatchEndsTheAttemptEvenAfterAVerifiedConfirm() throws {
        var phone = try makeInitiator(seed: 9)
        var mac = try makeListener(seed: 9)
        _ = try reachTheComparison(&phone, &mac)
        guard case .send(let confirm) = try phone.personAnswered(matches: true) else { return XCTFail("no confirm") }
        let macStep = try mac.advanceInAFreshWindow(try carry(confirm))
        XCTAssertEqual(macStep, .waiting)
        let error = sasError { try mac.personAnswered(matches: false) }
        XCTAssertEqual(error, .codeMismatch)
        XCTAssertEqual(error?.failureReason, .mismatch)
        XCTAssertEqual(sasError { try phone.advance(try carry(.failure(.mismatch))) }, .peerRefused(.mismatch))
    }

    func testTheComparisonRolesRefuseMessagesOutOfOrder() throws {
        let valid = SASPairingMessage.hello(version: 2, commitment: Data(count: 32))
        // The listener sends nothing of its own before a commitment, and nothing twice.
        var early = try makeListener()
        let beforeHello = sasError { try early.advanceInAFreshWindow(.reveal(publicKey: Data(repeating: 9, count: 32), nonce: Data(count: 32))) }
        XCTAssertEqual(beforeHello, .unexpectedMessage)
        XCTAssertEqual(beforeHello?.failureReason, .outOfOrder)
        var twice = try makeListener()
        _ = try twice.advanceInAFreshWindow(valid)
        XCTAssertEqual(sasError { try twice.advanceInAFreshWindow(valid) }, .unexpectedMessage)
        var unasked = try makeListener()
        let answerFirst = sasError { try unasked.personAnswered(matches: true) }
        XCTAssertEqual(answerFirst, .notAwaitingAnswer)
        XCTAssertEqual(answerFirst?.failureReason, .outOfOrder)
        // One confirm per attempt (a repeated Match: the next test).
        var phoneTwo = try makeInitiator(seed: 10)
        var macTwo = try makeListener(seed: 10)
        _ = try reachTheComparison(&phoneTwo, &macTwo)
        guard case .send(let confirm) = try phoneTwo.personAnswered(matches: true) else { return XCTFail("no confirm") }
        _ = try macTwo.advanceInAFreshWindow(try carry(confirm))
        XCTAssertEqual(sasError { try macTwo.advanceInAFreshWindow(try carry(confirm)) }, .unexpectedMessage)

        // The initiator: nothing before `start`, `start` once, no answer before a code.
        var unstarted = try makeInitiator()
        XCTAssertEqual(sasError { try unstarted.advance(.keys(publicKey: Data(repeating: 9, count: 32), nonce: Data(count: 32))) }, .exchangeNotStarted)
        var started = try makeInitiator()
        _ = try started.start()
        XCTAssertEqual(sasError { try started.start() }, .exchangeAlreadyFinished)
        var noCode = try makeInitiator()
        _ = try noCode.start()
        XCTAssertEqual(sasError { try noCode.personAnswered(matches: true) }, .notAwaitingAnswer)
        // While the person compares, only a failure may arrive: a grant there is refused, so the
        // confirm never leaves without the tap.
        var comparing = try makeInitiator(seed: 10)
        var listener = try makeListener(seed: 10)
        _ = try reachTheComparison(&comparing, &listener)
        let grantTooEarly = sasError { try comparing.advance(.grant(proof: Data(count: 32), sealedGrant: Data(count: 60))) }
        XCTAssertEqual(grantTooEarly, .unexpectedMessage)
        XCTAssertEqual(sasError { try comparing.personAnswered(matches: true) }, .exchangeAlreadyFinished)
    }

    /// A repeated Match (a double tap, a repeated event) changes
    /// nothing on either side and the attempt still pairs; a Doesn't Match after a Match still
    /// ends it.
    func testARepeatedMatchChangesNothingAndTheAttemptStillPairs() throws {
        var phone = try makeInitiator(seed: 14)
        var mac = try makeListener(seed: 14)
        _ = try reachTheComparison(&phone, &mac)
        XCTAssertEqual(try mac.personAnswered(matches: true), .waiting)
        XCTAssertEqual(try mac.personAnswered(matches: true), .waiting, "a second Match on the Mac")
        guard case .send(let confirm) = try phone.personAnswered(matches: true) else { return XCTFail("no confirm") }
        XCTAssertEqual(try phone.personAnswered(matches: true), .waiting, "a second Match on the phone")
        guard case .paired(let grant, let record) = try mac.advanceInAFreshWindow(try carry(confirm)),
              case .paired(let granted) = try phone.advance(try carry(grant))
        else { return XCTFail("a repeated Match broke the attempt") }
        assertPhonePaired(granted, record)

        var phoneTwo = try makeInitiator(seed: 16)
        var macTwo = try makeListener(seed: 16)
        _ = try reachTheComparison(&phoneTwo, &macTwo)
        _ = try macTwo.personAnswered(matches: true)
        XCTAssertEqual(sasError { try macTwo.personAnswered(matches: false) }, .codeMismatch, "Doesn't Match after Match on the Mac")
        _ = try phoneTwo.personAnswered(matches: true)
        XCTAssertEqual(sasError { try phoneTwo.personAnswered(matches: false) }, .codeMismatch, "Doesn't Match after Match on the phone")
    }

    /// A phone on the PIN pairing cannot read `pairSasFailure`. The
    /// listener answers its hello with the PIN pairing's own `pairFailure` carrying the Mac's
    /// text, which such a phone decodes and shows as it is. No keys went out: no try spent.
    func testAPhoneOnThePINPairingIsToldToUpdateInItsOwnFrame() throws {
        var olderHello = ApprovalEnvelope(type: .pairHello)
        olderHello.pairingPublicKey = Data(repeating: 9, count: 32)
        var mac = try makeListener()
        var window = try freshWindow()
        let error = try XCTUnwrap(sasError {
            try mac.advance(try XCTUnwrap(SASPairingMessage(envelope: try wire(olderHello))), charging: &window, at: opened)
        })
        let text = "Update PassSumo on this iPhone."
        let reply = try wire(try XCTUnwrap(SASPairingListener.refusal(for: error, olderPeerText: text)))
        XCTAssertEqual(reply.type, .pairFailure)
        XCTAssertEqual(reply.failure, "malformed", "the reason a phone on the PIN pairing decodes")
        XCTAssertEqual(reply.macMessage, text)
        XCTAssertEqual(window.remainingAttempts, 3)
        // Any other end goes out as `pairSasFailure`.
        let other = try wire(try XCTUnwrap(SASPairingListener.refusal(for: .commitmentMismatch, olderPeerText: text)))
        XCTAssertEqual(other.type, .pairSasFailure)
        XCTAssertEqual(other.failure, "badCommitment")
        XCTAssertNil(other.macMessage)
    }

    /// A refusal is never answered, whether its reason is one this
    /// build does not know (a newer peer's), missing, or the PIN pairing's `pairFailure`. Each
    /// decodes as a refusal, not as a malformed frame.
    func testARefusalIsNeverAnsweredWhateverItsReasonOrPairingVersion() throws {
        var newerReason = ApprovalEnvelope(type: .pairSasFailure)
        newerReason.failure = "someFutureReason"
        let noReason = ApprovalEnvelope(type: .pairSasFailure)
        var olderRefusal = ApprovalEnvelope(type: .pairFailure)
        olderRefusal.failure = "malformed"
        for envelope in [newerReason, noReason, olderRefusal] {
            let label = "\(envelope.type.rawValue) \(envelope.failure ?? "without a reason")"
            let message = try XCTUnwrap(SASPairingMessage(envelope: try wire(envelope)), "\(label) is a refusal, not a malformed frame")
            var mac = try makeListener()
            let macError = try XCTUnwrap(sasError { try mac.advanceInAFreshWindow(message) }, label)
            XCTAssertNil(SASPairingListener.refusal(for: macError, olderPeerText: "x"), "the listener answered \(label)")
            var phone = try makeInitiator()
            _ = try phone.start()
            let phoneError = try XCTUnwrap(sasError { try phone.advance(message) }, label)
            XCTAssertNil(SASPairingInitiator.refusal(for: phoneError), "the initiator answered \(label)")
        }
    }

    /// A device on the PIN pairing gets a version reason, so phase 2 can say "update PassSumo on
    /// the other device" instead of a generic failure; so does a newer version.
    func testAnOlderOrNewerPeerEndsTheAttemptWithAVersionReason() throws {
        // A PIN-pairing phone's hello: a key and no `pairingVersion`.
        var olderHello = ApprovalEnvelope(type: .pairHello)
        olderHello.pairingPublicKey = Data(repeating: 9, count: 32)
        let older = try XCTUnwrap(SASPairingMessage(envelope: try wire(olderHello)))
        XCTAssertEqual(older, .olderPairing(.pairHello))
        var mac = try makeListener()
        let macError = sasError { try mac.advanceInAFreshWindow(older) }
        XCTAssertEqual(macError, .peerUsesOlderPairing)
        XCTAssertEqual(macError?.failureReason, .versionMismatch)
        // A PIN-pairing Mac answers the keyless hello with its own failure frame: a refusal from a
        // device on the older pairing, not answered.
        var oldFailure = ApprovalEnvelope(type: .pairFailure)
        oldFailure.failure = "malformed"
        var phone = try makeInitiator()
        _ = try phone.start()
        let phoneError = sasError { try phone.advance(try XCTUnwrap(SASPairingMessage(envelope: try wire(oldFailure)))) }
        XCTAssertEqual(phoneError, .olderPeerRefused)
        XCTAssertNil(phoneError?.failureReason)
        for kind in [ApprovalEnvelope.Kind.pairOffer, .pairConfirm, .pairGrant] {
            XCTAssertEqual(SASPairingMessage(envelope: ApprovalEnvelope(type: kind)), .olderPairing(kind))
        }
        // A newer version.
        var newer = try makeListener()
        let newerError = sasError { try newer.advanceInAFreshWindow(.hello(version: 3, commitment: Data(count: 32))) }
        XCTAssertEqual(newerError, .unsupportedVersion(3))
        XCTAssertEqual(newerError?.failureReason, .versionMismatch)
    }

    func testTheWireMappingRefusesIncompleteFramesAndOtherKinds() throws {
        var keysWithoutNonce = ApprovalEnvelope(type: .pairSasKeys)
        keysWithoutNonce.pairingPublicKey = Data(repeating: 9, count: 32)
        XCTAssertNil(SASPairingMessage(envelope: keysWithoutNonce))
        XCTAssertNil(SASPairingMessage(envelope: ApprovalEnvelope(type: .attach)))
        // A refusal with a reason this build does not know is a refusal, not a malformed frame.
        var unknownReason = ApprovalEnvelope(type: .pairSasFailure)
        unknownReason.failure = "pinMismatch"
        XCTAssertEqual(SASPairingMessage(envelope: unknownReason), .failure(nil))
        // A versioned hello without a commitment reaches the listener as zero bytes.
        var bare = ApprovalEnvelope(type: .pairHello)
        bare.pairingVersion = 2
        let hello = try XCTUnwrap(SASPairingMessage(envelope: bare))
        var mac = try makeListener()
        XCTAssertEqual(sasError { try mac.advanceInAFreshWindow(hello) }, .malformedCommitment(byteCount: 0))
    }

    func testLowOrderAndWrongSizedValuesEndTheAttemptOnEitherSide() throws {
        let lowOrderPoints = [Data(count: 32), Data([1]) + Data(count: 31)]
        for point in lowOrderPoints {
            // The initiator, before it reveals anything.
            var phone = try makeInitiator()
            _ = try phone.start()
            let phoneError = sasError { try phone.advance(.keys(publicKey: point, nonce: seeded(1, "nB"))) }
            XCTAssertEqual(phoneError, .keyAgreementFailed)
            XCTAssertEqual(phoneError?.failureReason, .malformed)
            // The listener, for a low-order key the initiator committed to.
            var mac = try makeListener()
            let nonce = seeded(1, "nA")
            _ = try mac.advanceInAFreshWindow(.hello(version: 2, commitment: SASPairingCrypto.commitment(publicKey: point, nonce: nonce)))
            XCTAssertEqual(sasError { try mac.advanceInAFreshWindow(.reveal(publicKey: point, nonce: nonce)) }, .keyAgreementFailed)
        }
        let validKey = try seededKey(1, "B").publicKey.rawRepresentation
        var shortKey = try makeInitiator()
        _ = try shortKey.start()
        XCTAssertEqual(sasError { try shortKey.advance(.keys(publicKey: Data(count: 31), nonce: seeded(1, "nB"))) }, .malformedPublicKey(byteCount: 31))
        var shortNonce = try makeInitiator()
        _ = try shortNonce.start()
        XCTAssertEqual(sasError { try shortNonce.advance(.keys(publicKey: validKey, nonce: Data(count: 16))) }, .malformedNonce(byteCount: 16))
        var shortCommit = try makeListener()
        XCTAssertEqual(sasError { try shortCommit.advanceInAFreshWindow(.hello(version: 2, commitment: Data(count: 16))) }, .malformedCommitment(byteCount: 16))
        for (reveal, expected) in [
            (SASPairingMessage.reveal(publicKey: Data(count: 31), nonce: Data(count: 32)), SASPairingError.malformedPublicKey(byteCount: 31)),
            (SASPairingMessage.reveal(publicKey: validKey, nonce: Data(count: 16)), SASPairingError.malformedNonce(byteCount: 16)),
        ] {
            var mac = try makeListener()
            _ = try mac.advanceInAFreshWindow(.hello(version: 2, commitment: Data(count: 32)))
            XCTAssertEqual(sasError { try mac.advanceInAFreshWindow(reveal) }, expected)
        }
        let anyKey = try seededKey(1, "A")
        XCTAssertEqual(sasError { try SASPairingInitiator.pinned(identity: phoneIdentity, privateKey: anyKey, nonce: Data(count: 16)) }, .malformedNonce(byteCount: 16))
        XCTAssertEqual(sasError { try SASPairingListener.pinned(macID: macID, macName: macName, privateKey: anyKey, nonce: Data(count: 16)) }, .malformedNonce(byteCount: 16))
        XCTAssertEqual(sasError { try SASPairingListener(macID: macID, macName: macName, trustKey: Data(count: 16)) }, .malformedTrustKey(byteCount: 16))
    }

    func testEveryErrorMapsToTheReasonTheOtherSideIsTold() throws {
        let expected: [(SASPairingError, SASPairingFailureReason?)] = [
            (.unexpectedMessage, .outOfOrder), (.exchangeNotStarted, .outOfOrder), (.notAwaitingAnswer, .outOfOrder),
            (.exchangeAlreadyFinished, nil), (.peerRefused(.badProof), nil), (.peerRefused(nil), nil), (.olderPeerRefused, nil),
            (.peerUsesOlderPairing, .versionMismatch), (.unsupportedVersion(3), .versionMismatch),
            (.malformedPublicKey(byteCount: 1), .malformed), (.malformedNonce(byteCount: 1), .malformed),
            (.malformedCommitment(byteCount: 1), .malformed), (.malformedTrustKey(byteCount: 1), .malformed),
            (.malformedIdentity, .malformed), (.malformedGrant, .malformed), (.keyAgreementFailed, .malformed),
            (.commitmentMismatch, .badCommitment),
            (.proofMismatch, .badProof), (.identityNotOpened, .badProof), (.grantNotOpened, .badProof),
            (.identityNotSealed, .senderFault), (.grantNotSealed, .senderFault),
            (.codeMismatch, .mismatch), (.windowClosed(.closed), .windowClosed), (.windowClosed(.expired), .windowClosed),
        ]
        for (error, reason) in expected {
            XCTAssertEqual(error.failureReason, reason, "\(error)")
        }
        // The wire names of the pairing protocol.
        XCTAssertEqual(
            SASPairingFailureReason.allCases.map(\.rawValue),
            ["mismatch", "badCommitment", "badProof", "outOfOrder", "malformed", "versionMismatch", "atCapacity", "senderFault", "windowClosed"]
        )
    }

    // MARK: - Numeric comparison: charging the window

    private enum SASFault {
        case honest, phoneSaysNoMatch, macSaysNoMatch, revealBreaksTheCommitment, confirmProofTampered, olderPhone
    }

    /// One whole attempt against `window`, as phase 2's Mac coordinator is to run it: the Mac's
    /// listener charges the window itself as its keys go out, and nothing else charges or refunds
    /// it; a grant closes it. A failure on the phone reaches the Mac as its `failure` frame.
    /// Returns the phone's trust key or the Mac's error.
    private func sasAttempt(window: inout ApprovalPairingWindow, fault: SASFault) throws -> Result<Data, SASPairingError> {
        var phone = SASPairingInitiator(identity: phoneIdentity)
        var mac = try SASPairingListener(macID: macID, macName: macName)
        do {
            if fault == .olderPhone {
                var hello = ApprovalEnvelope(type: .pairHello)
                hello.pairingPublicKey = Data(repeating: 9, count: 32)
                _ = try mac.advance(try XCTUnwrap(SASPairingMessage(envelope: try wire(hello))), charging: &window, at: opened)
            }
            guard case .send(let keys) = try mac.advance(try carry(try phone.start()), charging: &window, at: opened),
                  case .sendAndCompare(var reveal, _) = try phone.advance(try carry(keys))
            else { throw HarnessFailure.theExchangeDidNotReachTheGrant }
            if fault == .revealBreaksTheCommitment, case .reveal(let key, let nonce) = reveal {
                reveal = .reveal(publicKey: key, nonce: flippingFirstByte(nonce))
            }
            guard case .compare = try mac.advance(try carry(reveal), charging: &window, at: opened) else {
                throw HarnessFailure.theExchangeDidNotReachTheGrant
            }
            _ = try mac.personAnswered(matches: fault != .macSaysNoMatch)
            let answer: SASPairingInitiator.Step
            do {
                answer = try phone.personAnswered(matches: fault != .phoneSaysNoMatch)
            } catch let error as SASPairingError {
                // The phone tells the Mac why it stopped; the Mac's listener ends on that.
                _ = try mac.advance(try carry(.failure(try XCTUnwrap(error.failureReason))), charging: &window, at: opened)
                throw error
            }
            guard case .send(var confirm) = answer else { throw HarnessFailure.theExchangeDidNotReachTheGrant }
            if fault == .confirmProofTampered, case .confirm(let proof, let sealed) = confirm {
                confirm = .confirm(proof: flippingFirstByte(proof), sealedIdentity: sealed)
            }
            guard case .paired(let grant, _) = try mac.advance(try carry(confirm), charging: &window, at: opened),
                  case .paired(let granted) = try phone.advance(try carry(grant))
            else { throw HarnessFailure.theExchangeDidNotReachTheGrant }
            window.recordSuccess()
            return .success(granted.trustKey)
        } catch let error as SASPairingError {
            return .failure(error)
        }
    }

    func testEveryComparisonThatReachedTheKeysCostsOneTryAndAMatchGrantsOnce() throws {
        var window = try freshWindow()
        let refused = try sasAttempt(window: &window, fault: .phoneSaysNoMatch)
        XCTAssertEqual(refused, .failure(.peerRefused(.mismatch)))
        XCTAssertEqual(window.remainingAttempts, 2)
        let broken = try sasAttempt(window: &window, fault: .revealBreaksTheCommitment)
        XCTAssertEqual(broken, .failure(.commitmentMismatch))
        XCTAssertEqual(window.remainingAttempts, 1)
        // The keys of this attempt spend the last try; the attempt they admitted still pairs.
        guard case .success(let trustKey) = try sasAttempt(window: &window, fault: .honest) else { return XCTFail("did not pair") }
        XCTAssertEqual(trustKey.count, 32)
        XCTAssertTrue(window.isClosed, "a window grants once")
        XCTAssertEqual(try sasAttempt(window: &window, fault: .honest), .failure(.windowClosed(.closed)))
    }

    func testThreeFailedComparisonsCloseTheWindowAndAnOlderPhoneCostsNothing() throws {
        var window = try freshWindow()
        let older = try sasAttempt(window: &window, fault: .olderPhone)
        XCTAssertEqual(older, .failure(.peerUsesOlderPairing))
        XCTAssertEqual(window.remainingAttempts, 3, "refused before the keys: no code drawn, no try spent")
        let mismatch = try sasAttempt(window: &window, fault: .macSaysNoMatch)
        XCTAssertEqual(mismatch, .failure(.codeMismatch))
        let forged = try sasAttempt(window: &window, fault: .confirmProofTampered)
        XCTAssertEqual(forged, .failure(.proofMismatch))
        let refused = try sasAttempt(window: &window, fault: .phoneSaysNoMatch)
        XCTAssertEqual(refused, .failure(.peerRefused(.mismatch)))
        XCTAssertEqual(window.remainingAttempts, 0)
        XCTAssertTrue(window.isClosed)
        XCTAssertEqual(try sasAttempt(window: &window, fault: .honest), .failure(.windowClosed(.closed)))
    }

    /// An attempt is charged the moment the listener's
    /// keys go out and never refunded, so a peer that drops the connection right after seeing
    /// them has spent a try.
    func testAnAttemptAbandonedAfterTheKeysCostsOneTry() throws {
        var window = try freshWindow()
        var phone = try makeInitiator(seed: 17)
        var mac = try makeListener(seed: 17)
        guard case .send(.keys) = try mac.advance(try carry(try phone.start()), charging: &window, at: opened) else {
            return XCTFail("no keys")
        }
        // The connection drops here: no reveal, no failure frame, nothing more from either side.
        XCTAssertEqual(window.remainingAttempts, 2)
    }

    /// The attack behind finding 1: E plays the phone toward the Mac with one fixed commitment,
    /// computes the Mac's code from each fresh set of keys, and drops every attempt whose code is
    /// not the one the phone shows in E's other session. Were drops free it would draw a code per
    /// connection for the whole window; charged at the keys it draws three, then gets no keys.
    func testARelayThatDropsEveryAttemptWhoseCodeMissesDrawsThreeCodesPerWindow() throws {
        var window = try freshWindow()
        let relayKey = try seededKey(18, "E").publicKey.rawRepresentation
        let relayNonce = seeded(18, "nE")
        let hello = SASPairingMessage.hello(version: 2, commitment: SASPairingCrypto.commitment(publicKey: relayKey, nonce: relayNonce))
        let phoneCode = try XCTUnwrap(PairingSAS(value: 421_735))
        var draws = 0
        var refusal: SASPairingError?
        for seed in 100 ..< 1_100 {
            var mac = try makeListener(seed: seed)
            do {
                guard case .send(.keys(let key, let nonce)) = try mac.advance(try carry(hello), charging: &window, at: opened) else {
                    return XCTFail("no keys")
                }
                draws += 1
                let macCode = SASPairingCrypto.code(transcript: SASPairingCrypto.transcript(
                    initiatorKey: relayKey, listenerKey: key, initiatorNonce: relayNonce, listenerNonce: nonce
                ))
                XCTAssertNotEqual(macCode, phoneCode, "seed \(seed): E would reveal here and both screens would match")
                // E drops the connection.
            } catch let error as SASPairingError {
                refusal = error
                break
            }
        }
        XCTAssertEqual(draws, 3)
        XCTAssertEqual(refusal, .windowClosed(.closed))
        XCTAssertEqual(refusal?.failureReason, .windowClosed)
        // At the deadline a window with every try in hand sends no keys either.
        var late = try freshWindow()
        let deadline = late.deadline
        var mac = try makeListener()
        XCTAssertEqual(sasError { try mac.advance(hello, charging: &late, at: deadline) }, .windowClosed(.expired))
        XCTAssertEqual(late.remainingAttempts, 3)
    }

    // MARK: - Numeric comparison: Wi-Fi sync peer kinds

    /// Same sealed identity as the companion app's Mac-client pairing (empty keys + mac-client kind).
    private func clientIdentity() -> PairingPhoneIdentity {
        var identity = PairingPhoneIdentity(
            approverID: UUID(), deviceName: "Client Mac", signingPublicKeyX963: Data(), agreementPublicKeyX963: Data()
        )
        identity.peerKind = PairingPeerKind.macClient.rawValue
        return identity
    }

    func testAClientMacPairsByComparisonAndIsRecordedAsAClientWithTheEcho() throws {
        let identity = clientIdentity()
        var client = try makeInitiator(seed: 12, identity: identity)
        var mac = try makeListener(seed: 12)
        mac.acceptedPeerKind = .macClient
        let codes = try reachTheComparison(&client, &mac)
        XCTAssertEqual(codes.initiator, codes.listener)
        guard case .send(let confirm) = try client.personAnswered(matches: true) else { return XCTFail("no confirm") }
        let macStep = try mac.advanceInAFreshWindow(try carry(confirm))
        XCTAssertEqual(macStep, .waiting)
        guard case .pairedClient(let grant, let record) = try mac.personAnswered(matches: true) else { return XCTFail("no client record") }
        guard case .paired(let granted) = try client.advance(try carry(grant)) else { return XCTFail("grant did not open") }
        XCTAssertEqual(granted.peerKind, PairingPeerKind.macClient.rawValue)
        XCTAssertEqual(granted.trustKey, record.trustKey)
        XCTAssertEqual(record.clientID, identity.approverID)
        XCTAssertEqual(record.deviceName, "Client Mac")
    }

    func testEachComparisonWindowAdmitsOnlyItsOwnPeerKind() throws {
        var unknown = phoneIdentity
        unknown.peerKind = "admin"
        let cases: [(PairingPhoneIdentity, PairingPeerKind)] = [
            (phoneIdentity, .macClient), (clientIdentity(), .approver), (unknown, .approver), (unknown, .macClient),
        ]
        for (identity, window) in cases {
            var initiator = try makeInitiator(seed: 13, identity: identity)
            var mac = try makeListener(seed: 13)
            mac.acceptedPeerKind = window
            _ = try reachTheComparison(&initiator, &mac)
            guard case .send(let confirm) = try initiator.personAnswered(matches: true) else { return XCTFail("no confirm") }
            let error = sasError { try mac.advanceInAFreshWindow(try carry(confirm)) }
            XCTAssertEqual(error, .malformedIdentity, "\(identity.peerKind ?? "approver") in a \(window.rawValue) window")
            XCTAssertEqual(error?.failureReason, .malformed)
        }
    }

    func testTheInitiatorChecksTheKindEchoInTheGrant() throws {
        let client = clientIdentity()
        let cases: [(PairingPhoneIdentity, String?, Bool)] = [
            (client, nil, false), (client, "approver", false), (client, "mac-client", true),
            (phoneIdentity, nil, true), (phoneIdentity, "approver", true), (phoneIdentity, "mac-client", false),
        ]
        for (identity, echo, accepted) in cases {
            var payload = PairingGrantPayload(trustKey: sasTrustKey, macID: "other-mac", macName: "Other Mac")
            payload.peerKind = echo
            let made = try handMadeSASGrant(payload, identity: identity)
            var initiator = made.0
            let error = sasError { try initiator.advance(try carry(made.1)) }
            XCTAssertEqual(error, accepted ? nil : .malformedGrant, "\(identity.peerKind ?? "approver") given \(echo ?? "no echo")")
        }
    }

    // MARK: The attach proof 

    func testTheAttachProofBindsTheTrustKeyChallengeApproverAndMac() {
        let key = Data(repeating: 7, count: 32)
        let challenge = Data(repeating: 9, count: 32)
        let id = UUID()
        let proof = ApprovalSessionProof.attachProof(trustKey: key, challenge: challenge, approverID: id, macID: "mac")
        XCTAssertTrue(ApprovalSessionProof.isValid(proof, trustKey: key, challenge: challenge, approverID: id, macID: "mac"))
        XCTAssertFalse(ApprovalSessionProof.isValid(proof, trustKey: Data(repeating: 8, count: 32), challenge: challenge, approverID: id, macID: "mac"))
        XCTAssertFalse(ApprovalSessionProof.isValid(proof, trustKey: key, challenge: Data(repeating: 1, count: 32), approverID: id, macID: "mac"))
        XCTAssertFalse(ApprovalSessionProof.isValid(proof, trustKey: key, challenge: challenge, approverID: UUID(), macID: "mac"))
        XCTAssertFalse(ApprovalSessionProof.isValid(proof, trustKey: key, challenge: challenge, approverID: id, macID: "other"))
    }
}

private extension SASPairingListener {
    /// For the tests about anything but the window: each call under a fresh window of its own
    /// (only a hello charges it). The tests about charging pass their window to `advance`.
    mutating func advanceInAFreshWindow(_ message: SASPairingMessage) throws -> Step {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        var window = ApprovalPairingWindow.open(at: now)
        return try advance(message, charging: &window, at: now)
    }
}
