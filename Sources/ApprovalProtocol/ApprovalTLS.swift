import CryptoKit
import Foundation
import Network
import Security

/// The paired trust keys, readable synchronously from the TLS-PSK selection block, which is a C
/// block called on a dispatch queue mid-handshake and cannot `await`. A cache: the paired-approver
/// store owns the records and the Mac refreshes this after every change.
final class ApprovalPairedKeyIndex: @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [String: Data] = [:]

    init() {}

    /// `identity` is the approver ID's `uuidString`, the PSK identity and TLS server name.
    func replace(with entries: [(identity: String, key: Data)]) {
        let mapped = Dictionary(entries.map { ($0.identity, $0.key) }, uniquingKeysWith: { _, newest in newest })
        lock.withLock { keys = mapped }
    }

    func key(for identity: String) -> Data? { lock.withLock { keys[identity] } }

    var isEmpty: Bool { lock.withLock { keys.isEmpty } }

    /// Every PSK to hand a listener's TLS options, sorted so the set is reproducible.
    var entries: [(identity: String, key: Data)] {
        lock.withLock { keys.keys.sorted().map { ($0, keys[$0]!) } }
    }
}

/// The TLS-PSK parameters of the Mac <-> iPhone session, in one place so the two
/// ends cannot drift apart on a ciphersuite or a protocol floor. Each point was verified on real hardware:
///
/// - `sec_protocol_options_add_pre_shared_key` alone negotiates nothing; the PSK ciphersuite
///   `TLS_PSK_WITH_AES_128_GCM_SHA256` (0x00A8) has to be appended, from `CipherSuite.h`.
/// - TLS 1.3 PSK (`psk_dhe_ke`) is not exposed by Network.framework, so this is TLS 1.2 PSK with
///   **no forward secrecy**: whoever later obtains a trust key can read a recorded session. What
///   a session carries is database names, request text and public unlock inputs; authorisation
/// still comes only from the Secure Enclave signature.
/// - On a listener, the PSK selection block is called with the identity the client offered, and
///   returning nil refuses the handshake: a live authorisation hook, so a removed phone stops
///   connecting at once, before the listener is rebuilt.
/// - The SDK cannot report which PSK identity a handshake used, so the phone also sends its
///   approver ID as the TLS server name (covered by the handshake transcript). That is not a
///   second authentication; the Mac's `attach` challenge (``ApprovalSessionProof``) is what binds
///   the connection to one phone's trust key, because our phones
///   do not have identical rights.
enum ApprovalTLS {
    static let ciphersuite = tls_ciphersuite_t(rawValue: numericCast(TLS_PSK_WITH_AES_128_GCM_SHA256))!

    /// The Mac's session listener: one PSK per paired phone that holds a trust key. Accepts peers
    /// attached to the local link only (``localLinkOnly(_:)``).
    static func listenerParameters(index: ApprovalPairedKeyIndex, queue: DispatchQueue) -> NWParameters {
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        for entry in index.entries {
            sec_protocol_options_add_pre_shared_key(options, dispatchData(entry.key), dispatchData(Data(entry.identity.utf8)))
        }
        sec_protocol_options_append_tls_ciphersuite(options, ciphersuite)
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv12)
        sec_protocol_options_set_pre_shared_key_selection_block(options, { _, hint, complete in
            guard let hint,
                  let identity = String(data: data(from: hint), encoding: .utf8),
                  index.key(for: identity) != nil
            else {
                complete(nil)
                return
            }
            complete(hint)
        }, queue)
        return localLinkOnly(parameters(tls: tls))
    }

    /// The phone's session parameters: its own trust key under its approver ID.
    static func phoneParameters(approverID: UUID, trustKey: Data) -> NWParameters {
        let identity = approverID.uuidString
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        sec_protocol_options_add_pre_shared_key(options, dispatchData(trustKey), dispatchData(Data(identity.utf8)))
        sec_protocol_options_append_tls_ciphersuite(options, ciphersuite)
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv12)
        sec_protocol_options_set_tls_server_name(options, identity)
        return parameters(tls: tls)
    }

    /// The pairing channel: plain TCP. There is no key yet; the exchange carries its own proof
    /// (``SASPairingListener``: both people compare a number), and only runs while a pairing window is open on the Mac.
    static func pairingParameters() -> NWParameters {
        parameters(tls: nil)
    }

    /// The Mac's pairing listener: ``pairingParameters()`` for an inbound side, which accepts peers
    /// attached to the local link only (``localLinkOnly(_:)``). Outgoing pairing connections (the
    /// phone, a Mac client) keep ``pairingParameters()`` unchanged.
    static func pairingListenerParameters() -> NWParameters {
        localLinkOnly(pairingParameters())
    }

    /// A listener on the wildcard also answers on the host's global IPv6 address, so a
    /// peer on the Internet could reach the port through the router. `acceptLocalOnly` is
    /// `nw_parameters_set_local_only`: "limit inbound connections to peers attached to the local
    /// link only" (Network.framework `parameters.h`, default false). Both LAN features (the phone
    /// link, Wi-Fi sync) connect from the same link, so they are unaffected. Listener side only.
    private static func localLinkOnly(_ parameters: NWParameters) -> NWParameters {
        parameters.acceptLocalOnly = true
        return parameters
    }

    /// The TLS server name the peer sent, or `nil`. `copy_server_name` returns a buffer the
    /// caller must `free`.
    static func serverName(from metadata: sec_protocol_metadata_t) -> String? {
        guard let raw = sec_protocol_metadata_copy_server_name(metadata) else { return nil }
        defer { free(UnsafeMutableRawPointer(mutating: raw)) }
        return String(cString: raw)
    }

    /// TCP keepalive idle 10 s, interval 5 s, 3 probes, both ends, so a
    /// half-dead socket (VPN or Wi-Fi gone) fails by itself.
    private static func parameters(tls: NWProtocolTLS.Options?) -> NWParameters {
        let tcp = NWProtocolTCP.Options()
        tcp.enableKeepalive = true
        tcp.keepaliveIdle = 10
        tcp.keepaliveInterval = 5
        tcp.keepaliveCount = 3
        return NWParameters(tls: tls, tcp: tcp)
    }

    private static func dispatchData(_ data: Data) -> __DispatchData {
        data.withUnsafeBytes { DispatchData(bytes: $0) } as __DispatchData
    }

    private static func data(from dispatchData: __DispatchData) -> Data {
        (dispatchData as DispatchData).reduce(into: Data()) { $0.append($1) }
    }
}

/// The `attach` proof: which paired phone this session is, bound to its
/// trust key. The Mac sends a fresh 32-byte challenge in `hello`; the phone answers with
/// `HMAC-SHA256(trustKey, field("passsumo-attach-v1") || field(challenge) || field(approverID 16 B)
/// || field(macID))`. The TLS-PSK handshake already proved the peer holds one paired phone's key;
/// this proves WHICH one, so a phone cannot claim another phone's identity. Needed because paired phones do not all have identical rights.
enum ApprovalSessionProof {
    static let domain = "passsumo-attach-v1"
    static let challengeLength = 32

    static func attachProof(trustKey: Data, challenge: Data, approverID: UUID, macID: String) -> Data {
        Data(HMAC<SHA256>.authenticationCode(
            for: message(challenge: challenge, approverID: approverID, macID: macID), using: SymmetricKey(data: trustKey)
        ))
    }

    /// Constant time.
    static func isValid(_ proof: Data, trustKey: Data, challenge: Data, approverID: UUID, macID: String) -> Bool {
        HMAC<SHA256>.isValidAuthenticationCode(
            proof, authenticating: message(challenge: challenge, approverID: approverID, macID: macID),
            using: SymmetricKey(data: trustKey)
        )
    }

    /// The phone's check of a session `hello`: it must name the paired Mac and carry a challenge of
    /// the right length. Returns that challenge, or `nil` (the phone then drops the connection).
    /// One place for every phone session that attaches (the approver, and Wi-Fi sync).
    static func helloChallenge(_ hello: ApprovalEnvelope, pairedMacID: String) -> Data? {
        guard hello.type == .hello, hello.macID == pairedMacID,
              let challenge = hello.attachChallenge, challenge.count == challengeLength
        else { return nil }
        return challenge
    }

    /// The phone's answer to a `hello`, built in one place for the phone and for tests.
    static func attachEnvelope(
        approverID: UUID, trustKey: Data, challenge: Data, macID: String, deviceName: String?
    ) -> ApprovalEnvelope {
        var attach = ApprovalEnvelope(type: .attach)
        attach.approverID = approverID
        attach.deviceName = deviceName.map { ApprovalCanonical.truncated($0, maximumBytes: ApprovalRequest.maximumStringBytes) }
        attach.attachProof = attachProof(trustKey: trustKey, challenge: challenge, approverID: approverID, macID: macID)
        return attach
    }

    private static func message(challenge: Data, approverID: UUID, macID: String) -> Data {
        var writer = ApprovalCanonical.Writer()
        writer.field(domain)
        writer.field(challenge)
        writer.field(ApprovalRequest.uuidBytes(approverID))
        writer.field(macID)
        return writer.bytes
    }
}
