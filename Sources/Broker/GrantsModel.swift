import Foundation
import Observation
import OSLog

/// What the grants UI binds to: the live grants with their expiry, the authorizations being
/// waited on, and the End / End all / Allow / Deny actions. Mirrors the broker's snapshots; holds
/// no token.
@Observable
@MainActor
final class GrantsModel {
    private(set) var grants: [GrantSummary] = []
    private(set) var pendingAuthorizations: [PendingAuthorizationSummary] = []
    /// Finished token ops this app run, newest first. From ``BrokerSnapshot.recentRequests``.
    private(set) var recentRequests: [RecentGateRequest] = []
    /// Request ids for which the owner clicked Allow; drives the verifying UI. Pruned in `apply`
    /// when the broker drops that request.
    private(set) var verifyingRequestIDs: Set<UUID> = []

    /// Fired when a pending request id appears that was not in the previous snapshot.
    /// The app delegate sets this to `MainWindowPresenter.show`.
    @ObservationIgnored var onAttentionNeeded: (() -> Void)?

    @ObservationIgnored private let broker: Broker
    @ObservationIgnored private let approvalGate: ApprovalStartGate
    @ObservationIgnored private var revision: UInt64 = 0
    @ObservationIgnored private var isStarted = false
    @ObservationIgnored private var knownPendingIDs: Set<UUID> = []

    private static let logger = Logger(subsystem: "app.gate425", category: "approval")

    init(broker: Broker, approvalGate: ApprovalStartGate) {
        self.broker = broker
        self.approvalGate = approvalGate
    }

    /// Subscribes to the broker. Idempotent.
    func start() async {
        guard !isStarted else { return }
        isStarted = true
        await broker.setObserver { [weak self] snapshot in
            Task { @MainActor in self?.apply(snapshot) }
        }
    }

    func end(_ grantID: GrantSummary.ID) {
        let broker = self.broker
        Task { await broker.endGrant(id: grantID) }
    }

    func endAll() {
        let broker = self.broker
        Task { await broker.endAll() }
    }

    /// Owner Allow: starts the biometric check for this request. Does not verify a grant by itself.
    func allow(requestID: UUID) {
        verifyingRequestIDs.insert(requestID)
        approvalGate.allow(requestID)
    }

    /// Owner Deny for a pending authorization. Forwards to the broker; unknown ids are a no-op.
    func deny(requestID: UUID) {
        let broker = self.broker
        Task { await broker.denyAuthorization(id: requestID) }
    }

    /// Snapshots can arrive out of order (one main-actor task each); an older one is ignored.
    func apply(_ snapshot: BrokerSnapshot) {
        guard snapshot.revision >= revision else { return }
        revision = snapshot.revision
        if grants != snapshot.grants { grants = snapshot.grants }
        if recentRequests != snapshot.recentRequests {
            recentRequests = snapshot.recentRequests
        }

        let newPending = snapshot.pendingAuthorizations
        let newIDs = Set(newPending.map(\.id))
        let appeared = newIDs.subtracting(knownPendingIDs)
        let removed = knownPendingIDs.subtracting(newIDs)
        knownPendingIDs = newIDs

        if pendingAuthorizations != newPending {
            pendingAuthorizations = newPending
        }

        if !removed.isEmpty {
            for id in removed {
                approvalGate.drop(id)
            }
            verifyingRequestIDs = verifyingRequestIDs.intersection(newIDs)
        }

        if !appeared.isEmpty {
            Self.logger.notice("approval attention (\(newPending.count) pending)")
            onAttentionNeeded?()
        }
    }
}
