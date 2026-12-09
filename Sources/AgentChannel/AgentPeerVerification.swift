import Darwin
import Foundation
import Security

/// What the channel knows about the process on the other end of a connection.
struct AgentPeer: Sendable, Equatable {
    /// Informational: from `LOCAL_PEERPID`, which is racy (the pid can be reused). Identity
    /// decisions are made on the audit token, never on this.
    let pid: pid_t?
    /// The AI client the app attributes this connection to; a grant belongs to one client. Set
    /// by the app's `ClientIdentifyingPeerVerifier` from the audit token's pid; defaults to the
    /// fail-safe per-process identity, which shares a grant with nobody else.
    let client: AgentClientIdentity

    init(pid: pid_t?, client: AgentClientIdentity? = nil) {
        self.pid = pid
        self.client = client ?? .unattributed(pid: pid, startTime: nil)
    }
}

/// Decides whether the process on the other end of a connected socket is who it must be.
///
/// A seam so the unit suite can run the real socket transport without real signatures; the
/// app and `gate425` only ever use `CodeSigningPeerVerifier`.
protocol AgentPeerVerifier: Sendable {
    /// Returns the verified peer, or throws `AgentChannelError.unverifiedPeer`. Must fail closed:
    /// any failure to PERFORM the check is a failed check.
    func verify(socket fd: Int32) throws -> AgentPeer
}

/// Verifies the peer's code signature against a requirement, using the audit token the kernel
/// attached to the connection (`LOCAL_PEERTOKEN`) — not its pid, which a malicious process can
/// race by exiting and letting a signed process reuse the number.
///
/// `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAudit)` resolves the token to the running
/// code; `SecCodeCheckValidityWithErrors` then checks that code is validly signed (dynamically,
/// i.e. the kernel still considers the process's signature valid) and satisfies `requirement`.
struct CodeSigningPeerVerifier: AgentPeerVerifier {
    let requirement: String

    func verify(socket fd: Int32) throws -> AgentPeer {
        let token: audit_token_t
        do {
            token = try UnixSocket.peerAuditToken(fd)
        } catch let error as AgentChannelError {
            throw AgentChannelError.unverifiedPeer("could not read the peer's audit token (\(error.message))")
        }
        let tokenData = withUnsafeBytes(of: token) { Data($0) }

        var code: SecCode?
        let attributes = [kSecGuestAttributeAudit: tokenData] as CFDictionary
        let copyStatus = SecCodeCopyGuestWithAttributes(nil, attributes, SecCSFlags(), &code)
        guard copyStatus == errSecSuccess, let code else {
            throw AgentChannelError.unverifiedPeer("could not resolve the peer's code (OSStatus \(copyStatus))")
        }

        var requirementRef: SecRequirement?
        let requirementStatus = SecRequirementCreateWithString(
            requirement as CFString, SecCSFlags(), &requirementRef
        )
        guard requirementStatus == errSecSuccess, let requirementRef else {
            // Our own constant failed to compile — a build defect, still fail closed.
            throw AgentChannelError.unverifiedPeer("invalid code requirement (OSStatus \(requirementStatus))")
        }

        var cfError: Unmanaged<CFError>?
        let checkStatus = SecCodeCheckValidityWithErrors(code, SecCSFlags(), requirementRef, &cfError)
        guard checkStatus == errSecSuccess else {
            let detail = cfError.map { CFErrorCopyDescription($0.takeRetainedValue()) as String }
            throw AgentChannelError.unverifiedPeer(
                "signature check failed (OSStatus \(checkStatus))" + (detail.map { ": \($0)" } ?? "")
            )
        }
        return AgentPeer(pid: UnixSocket.peerPID(fd))
    }
}

/// The two peer reads the verifier calls. Connect, listen and the byte stream are a separate
/// layer; they extend this type. Identity decisions use `peerAuditToken`, never `peerPID`.
enum UnixSocket {
    /// The peer's process id — informational only (it is racy; identity comes from the audit
    /// token, see `CodeSigningPeerVerifier`).
    static func peerPID(_ fd: Int32) -> pid_t? {
        var pid: pid_t = 0
        var length = socklen_t(MemoryLayout<pid_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &length) == 0 else { return nil }
        return pid
    }

    /// The peer's audit token (`LOCAL_PEERTOKEN`).
    static func peerAuditToken(_ fd: Int32) throws -> audit_token_t {
        var token = audit_token_t()
        var length = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) == 0 else {
            throw AgentChannelError.system(call: "getsockopt(LOCAL_PEERTOKEN)", errno: errno)
        }
        guard length == socklen_t(MemoryLayout<audit_token_t>.size) else {
            throw AgentChannelError.unverifiedPeer("audit token has an unexpected size (\(length))")
        }
        return token
    }
}
