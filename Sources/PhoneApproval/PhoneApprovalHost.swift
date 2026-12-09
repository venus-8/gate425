import Foundation
import Observation

/// What gate425 needs from the phone side: a grant approval, and the enroll / release / top-up of
/// one sealed secret. `PhoneApprovalHost` is the live conformer; the authorizer and the key import
/// are tested against a fake.
@MainActor
protocol PhoneApproving: AnyObject, Sendable {
    /// A paired phone is attached right now, so a grant request can reach it.
    var hasReachablePhone: Bool { get }
    /// At least one paired phone has a key-agreement key, so a secret can be enrolled for it
    /// (the phone need not be online).
    var canHoldSecret: Bool { get }
    /// A connected paired phone holds a usable record for `id`, so a release can be asked now.
    func canReleaseSecret(id: String) -> Bool
    func requestGrant(_ context: PhoneApprovalRequestContext) async -> PhoneVerdict
    func enrollSecret(_ bytes: SecureBytes, id: String) throws
    func releaseSecret(id: String, context: PhoneApprovalRequestContext) async throws -> SecureBytes
    /// After a release: enrolls `bytes` for capable paired phones that have no record for their
    /// current key yet (a phone paired after the import). No-op when every phone is covered.
    func topUpSecret(_ bytes: SecureBytes, id: String)
    /// Deletes every record for `id` (the key was re-imported under another at-rest mode).
    func removeSecret(id: String)
}

/// Public Mac-side surface for gate425 phone approval (parts B and C).
///
/// Wraps ``PhoneApprovalCoordinator`` and the unlock enrollment store. Wire protocol and Bonjour
/// names stay the companion app's so its iPhone app approves unchanged; identity on this Mac is
/// gate425's (`macID`, `macName`, keychain services).
///
/// Observable for the Mac UI: ``bindingCode`` is the code the owner compares with the phone while a
/// grant or release request is out.
@MainActor
@Observable
final class PhoneApprovalHost: PhoneApproving {
    enum EnrollError: Error, Equatable {
        case noCapablePhone
        case limitReached(maximum: Int)
        case failed
    }

    enum ReleaseError: Error, Equatable {
        case unavailable
        case denied
        case failed(String)
        case notDelivered
        case expired
        case keyInvalidated
        case staleEnrollmentRemoved
    }

    @ObservationIgnored private let coordinator: PhoneApprovalCoordinator

    /// Binding codes of the requests now out, one entry per call. Grant: the code itself (the same
    /// request goes to every phone). Release: `"<phone name>: <code>"` per phone, as the companion app's
    /// unlock screen shows it.
    private var openCodes: [(call: UUID, text: String)] = []

    /// The binding code(s) to show on the Mac while a phone request is out, `nil` otherwise. Several
    /// open requests (or one release sent to several phones) are joined one per line. The owner
    /// approves on the phone only when its code matches: the guard against approving a request
    /// some other process on this Mac started.
    var bindingCode: String? {
        openCodes.isEmpty ? nil : openCodes.map(\.text).joined(separator: "\n")
    }

    /// Test / injected construction.
    init(coordinator: PhoneApprovalCoordinator) {
        self.coordinator = coordinator
    }

    /// Shipping wiring: Bonjour listeners, keychain stores, stable per-install `macID`,
    /// `macName` = `"gate425 on <host>"`.
    static func live(defaults: UserDefaults = .standard) -> PhoneApprovalHost {
        PhoneApprovalHost(coordinator: .live(defaults: defaults))
    }

    var macID: String { coordinator.macID }
    var pairedPhones: [PairedApprover] { coordinator.approvers }
    var pairing: PhoneApprovalCoordinator.PairingState { coordinator.pairing }
    var pairingNotice: String? { coordinator.pairingNotice }
    var isEnabled: Bool { coordinator.isEnabled }
    var hasReachablePhone: Bool { coordinator.hasReachablePhone }
    var canHoldSecret: Bool { !coordinator.unlockCapableApprovers.isEmpty }

    /// Starts advertising the session service when enabled and at least one phone holds a trust key.
    func start() {
        coordinator.setEnabled(true)
        coordinator.start()
    }

    /// Stops both listeners and closes connections; pairings and enrollments stay.
    func stop() {
        coordinator.setEnabled(false)
    }

    /// Opens the SAS pairing window. `onCode` receives the 8-digit code (`dddd dddd`) when it
    /// appears; call ``confirmPairing(matches:)`` or ``cancelPairing()``.
    func openPairingWindow(onCode: @escaping @MainActor (String) -> Void) {
        coordinator.onPairingCode = onCode
        coordinator.openPairingWindow()
    }

    func confirmPairing(matches: Bool) {
        coordinator.answerPairingCode(matches: matches)
    }

    func cancelPairing() {
        coordinator.cancelPairingWindow()
    }

    func removePairedPhone(_ approverID: UUID) {
        coordinator.remove(approverID)
    }

    /// Sends a grant request to the attached phones and waits for the signed answer. Cancelling the
    /// calling task withdraws this request (a `cancel` frame dismisses it on the phone) and returns
    /// `.denied`.
    func requestGrant(_ context: PhoneApprovalRequestContext) async -> PhoneVerdict {
        guard !Task.isCancelled else { return .denied }
        let call = UUID()
        defer { clearCodes(call) }
        let tracker = PhoneRequestTracker()
        let coordinator = self.coordinator
        var forwarded = context
        let original = context.onConfirmationCode
        forwarded.onConfirmationCode = { [weak self] code in
            if let code { self?.setCode(code, call: call) }
            original?(code)
        }
        return await withTaskCancellationHandler {
            await coordinator.requestApproval(context: forwarded) { id in
                tracker.add(id) { coordinator.withdraw($0) }
            }
        } onCancel: {
            Task { @MainActor in tracker.cancel { coordinator.withdraw($0) } }
        }
    }

    /// Seals `bytes` for every capable paired phone under `id` (wire `databaseID` /
    /// keychain account `<id>|<approverID>`).
    func enrollSecret(_ bytes: SecureBytes, id: String) throws {
        switch coordinator.enrollUnlock(secret: bytes, databaseID: id) {
        case .enrolled:
            return
        case .noCapablePhone:
            throw EnrollError.noCapablePhone
        case .limitReached(let maximum):
            throw EnrollError.limitReached(maximum: maximum)
        case .failed:
            throw EnrollError.failed
        }
    }

    func canReleaseSecret(id: String) -> Bool {
        let enrollments = coordinator.currentUnlockEnrollments(databaseID: id)
        if case .ready = coordinator.unlockAvailability(enrollments: enrollments) { return true }
        return false
    }

    func topUpSecret(_ bytes: SecureBytes, id: String) {
        coordinator.enrollUnlockIfNeeded(secret: bytes, databaseID: id)
    }

    func removeSecret(id: String) {
        coordinator.disableUnlock(databaseID: id)
    }

    /// Asks the phone to release the secret enrolled under `id`. One Face ID on the phone is both
    /// the approval of `context` and the release. The binding code is published in
    /// ``bindingCode`` while the request is out. Cancelling the calling task withdraws the request.
    func releaseSecret(id: String, context: PhoneApprovalRequestContext) async throws -> SecureBytes {
        guard !Task.isCancelled else { throw ReleaseError.denied }
        let call = UUID()
        defer { clearCodes(call) }
        let tracker = PhoneRequestTracker()
        let coordinator = self.coordinator
        let enrollments = coordinator.currentUnlockEnrollments(databaseID: id)
        let reply = await withTaskCancellationHandler {
            await coordinator.unlockWithPhoneReply(
                databaseID: id,
                databaseName: context.title,
                enrollments: enrollments,
                requester: context.requester,
                reason: context.reason,
                onRequest: { requestID in tracker.add(requestID) { coordinator.withdraw($0) } },
                onCode: { [weak self] name, code in self?.appendCode("\(name): \(code)", call: call) }
            )
        } onCancel: {
            Task { @MainActor in tracker.cancel { coordinator.withdraw($0) } }
        }
        switch reply.result {
        case .unlocked(let bytes):
            return bytes
        case .denied:
            throw ReleaseError.denied
        case .unavailable:
            throw ReleaseError.unavailable
        case .notDelivered:
            throw ReleaseError.notDelivered
        case .expired:
            throw ReleaseError.expired
        case .keyInvalidated:
            throw ReleaseError.keyInvalidated
        case .staleEnrollmentRemoved:
            throw ReleaseError.staleEnrollmentRemoved
        case .failed(let reason):
            throw ReleaseError.failed(reason)
        }
    }

    // MARK: - Binding codes

    private func setCode(_ text: String, call: UUID) {
        openCodes.removeAll { $0.call == call }
        openCodes.append((call, text))
    }

    private func appendCode(_ text: String, call: UUID) {
        openCodes.append((call, text))
    }

    private func clearCodes(_ call: UUID) {
        openCodes.removeAll { $0.call == call }
    }
}

/// The request ids one host call sent, so cancelling that call withdraws exactly its own requests.
/// A cancellation that arrives before an id is known is remembered, and the id is withdrawn the
/// moment it is reported (the coordinator reports it after registering its waiter).
@MainActor
final class PhoneRequestTracker {
    private var ids: [UUID] = []
    private(set) var isCancelled = false

    func add(_ id: UUID, withdraw: (UUID) -> Void) {
        if isCancelled {
            withdraw(id)
        } else {
            ids.append(id)
        }
    }

    func cancel(withdraw: (UUID) -> Void) {
        isCancelled = true
        let pending = ids
        ids.removeAll()
        pending.forEach(withdraw)
    }
}
