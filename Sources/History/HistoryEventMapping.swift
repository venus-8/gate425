import Foundation

/// Maps a persisted history row onto the in-memory recent-request shape so History reuses
/// ``RecentRequestRowView`` / ``RequestDetailView``.
enum HistoryEventMapping {
    /// One ``RecentGateRequest`` from a store row. `id` is for UI selection only (not persisted).
    /// Tier is always `nil`: the store does not record login vs elevation.
    static func recentGateRequest(from event: HistoryEvent, id: UUID = UUID()) -> RecentGateRequest {
        let servedHow = servedHow(from: event)
        let error = event.errorCode.flatMap(AgentErrorCode.init(rawValue:))
        return RecentGateRequest(
            id: id,
            time: event.at,
            host: event.host,
            clientProduct: event.clientProduct,
            op: op(forProvider: event.provider, walletOperation: event.walletOperation),
            target: target(from: event),
            outcome: RelayCallOutcome.from(errorCode: error),
            owner: event.owner,
            repositories: event.repositories,
            permissions: event.permissions,
            reason: event.reason,
            clientExecutablePath: event.processChain,
            relayName: event.relayName,
            errorCode: event.errorCode,
            servedHow: servedHow,
            tier: nil,
            grantID: event.grantID
        )
    }

    /// Served-how from outcome for refusals; authorizedNow / cached for served rows.
    static func servedHow(from event: HistoryEvent) -> RecentRequestServedHow {
        switch HistoryOutcome(rawValue: event.outcome) {
        case .denied: return .denied
        case .timedOut: return .timedOut
        case .failed: return .failed
        case .served, .none:
            return RecentRequestServedHow.from(
                errorCode: nil,
                authorizedNow: event.authorizedNow,
                cached: event.cached
            )
        }
    }

    static func op(forProvider provider: String, walletOperation: WalletAuditOperation? = nil) -> String {
        switch provider {
        case AuditProvider.infisical.rawValue: return AgentOp.infisicalToken
        case AuditProvider.kubernetes.rawValue: return AgentOp.kubernetesToken
        case AuditProvider.r2.rawValue: return AgentOp.awsCredential
        case AuditProvider.wallet.rawValue: return walletOperation?.rawValue ?? provider
        case AuditProvider.kv.rawValue: return AgentOp.kvEnv
        default: return AgentOp.githubToken
        }
    }

    /// Bare repos joined, `*` when GitHub owner-wide, or the Infisical / Kubernetes / wallet owner label.
    static func target(from event: HistoryEvent) -> String {
        switch event.provider {
        case AuditProvider.infisical.rawValue, AuditProvider.kubernetes.rawValue,
             AuditProvider.r2.rawValue, AuditProvider.wallet.rawValue, AuditProvider.kv.rawValue:
            return event.owner
        default:
            if event.repositories.isEmpty { return "*" }
            if event.repositories == ["*"] { return "*" }
            return event.repositories.joined(separator: ", ")
        }
    }
}
