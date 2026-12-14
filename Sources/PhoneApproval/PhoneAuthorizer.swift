import Foundation

/// What the phone authorizer reads from the vault before it asks. `Vault` conforms.
protocol VaultKeyStateSource: Sendable {
    func keyState() async -> VaultKeyState
}

extension Vault: VaultKeyStateSource {}

/// The paired iPhone as an `Authorizer` (deployment 1), on the companion app's protocol.
///
/// - Phone-sealed key not in memory → one unlock request (`releaseSecret`): one Face ID on the
///   phone approves the grant and releases K, as the companion app's agent unlock does → `.phone(K)`.
/// - Key in memory → a grant request (`requestGrant`) → `.approvalOnly`: no key material moves.
/// - Biometric key not in memory → `.unavailable`: the phone cannot open it, and an approval that
///   won the race would cancel the Touch ID sheet and then fail the grant.
/// - No reachable or capable phone → `.unavailable`.
///
/// Cancellation (the broker's deadline, a faster Touch ID leg) withdraws the phone request through
/// the host. The text shown on the phone is app-derived first (`AuthorizationRequest.summary`);
/// the agent's sanitised reason follows, marked unverified, so the protocol's 512-byte cap cuts the
/// agent's text, never the facts. The phone's own display is the companion app's and is not changed here.
struct PhoneAuthorizer: Authorizer {
    let phone: any PhoneApproving
    let keys: any VaultKeyStateSource
    var secretID: String = PhoneSealedSecret.id

    func authorize(_ request: AuthorizationRequest) async -> AuthorizationOutcome {
        // Infisical needs Touch ID on this Mac. Returning before key state and before any phone
        // request means the phone leg of FirstOfAuthorizer does not start.
        guard !request.requiresLocalBiometry else { return .unavailable }
        guard !Task.isCancelled else { return .denied }
        let context = Self.context(for: request)
        switch await keys.keyState() {
        case .phoneSealedLocked:
            return await release(context)
        case .loaded:
            return await approve(context)
        case .biometricLocked, .notConfigured:
            return .unavailable
        }
    }

    private func release(_ context: PhoneApprovalRequestContext) async -> AuthorizationOutcome {
        let phone = self.phone
        let id = secretID
        guard await phone.canReleaseSecret(id: id) else { return .unavailable }
        let released: SecureBytes
        do {
            released = try await phone.releaseSecret(id: id, context: context)
        } catch let error as PhoneApprovalHost.ReleaseError {
            return Self.outcome(for: error)
        } catch {
            return .denied
        }
        // Lost the race or the deadline: `released` is dropped here and zeroes itself.
        guard !Task.isCancelled else { return .denied }
        // A phone paired after the import gets its record now, while K is in hand.
        await phone.topUpSecret(released, id: id)
        return .verified(.phone(SecretBytes(copying: released)))
    }

    private func approve(_ context: PhoneApprovalRequestContext) async -> AuthorizationOutcome {
        let phone = self.phone
        guard await phone.hasReachablePhone else { return .unavailable }
        switch await phone.requestGrant(context) {
        case .approved:
            return Task.isCancelled ? .denied : .verified(.approvalOnly)
        case .denied: return .denied
        case .unavailable: return .unavailable
        case .timeout: return .timeout
        }
    }

    static func outcome(for error: PhoneApprovalHost.ReleaseError) -> AuthorizationOutcome {
        switch error {
        case .unavailable: .unavailable
        case .notDelivered, .expired: .timeout
        case .denied, .failed, .keyInvalidated, .staleEnrollmentRemoved: .denied
        }
    }

    /// The request as the phone shows it: title `GitHub <owner> (gate425)`, requester the AI
    /// product, reason the app-derived summary then the agent's claim, TTL in minutes.
    static func context(for request: AuthorizationRequest) -> PhoneApprovalRequestContext {
        var reason = request.importantSource
            ? String(localized: "Important source") + " · " + request.summary
            : request.summary
        if let claim = request.unverifiedReason, !claim.isEmpty {
            reason += " | agent says (unverified): " + claim
        }
        return PhoneApprovalRequestContext(
            title: "GitHub \(request.owner) (gate425)",
            requester: "\(request.clientName) (\(request.clientProduct))",
            reason: reason,
            ttlMinutes: request.ttlHours * 60
        )
    }
}
