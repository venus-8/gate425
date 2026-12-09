import CryptoKit
import Foundation
import Observation

/// How a grant request to the phone ended. Only `.verified` approves anything.
enum PhoneGrantResult: Equatable {
    /// A valid signed approval.
    case verified
    /// A deny, a forged or invalid answer, the Mac's own withdrawal, or the backstop timeout.
    case refused
    /// The phone never confirmed (`shown`) that the request was on screen within the delivery
    /// window (5 s).
    case notDelivered
    /// The request was on screen but nobody answered within the Face ID window (60 s).
    case expired
}

/// One phone's answer to one request, kept so the Mac can tell THAT phone what it made
/// of the answer when it rejected it or could not use it (``PhoneApprovalCoordinator/reportOutcome(_:text:)``).
/// Only the coordinator makes one, and only for a verdict that arrived on the connection attached
/// as that phone.
struct PhoneAnswer: Equatable, Sendable {
    let requestID: UUID
    let approverID: UUID
}

/// A grant request's end with the answer behind it. `answer` is `nil` when no phone
/// answered (withdrawn, not delivered, expired); `rejection` names the stage of the Mac's check
/// that refused a phone's answer ("bad signature", ...), `nil` for an approval or a deny.
struct PhoneGrantReply: Equatable {
    var result: PhoneGrantResult
    var answer: PhoneAnswer? = nil
    var rejection: String? = nil
}

/// The Mac's side of the iPhone approver: the per-Mac switch, who is paired, the
/// pairing window, the authenticated sessions, the pending-request table, and the routing of
/// requests and verdicts over an ``ApprovalHostTransport``.
///
/// authenticated remote link: pairing only
/// inside a window the person opens on this Mac ("Pair iPhone…"), by comparing an 8-digit number
/// both screens show (``SASPairingListener``); afterwards every connection is TLS-PSK under that phone's trust
/// key, and `attach` proves which phone it is (``ApprovalSessionProof``). Requests, verdicts,
/// `shown` and unlock exchanges travel only on such a session.
///
/// The listener runs while the per-Mac switch (``isEnabled``) is on; otherwise nothing is advertised. A failed listener only makes the phone path
/// unavailable.
///
/// Pass `servesPhones: false` in tests to leave the Connect switch off and load no phones.
@MainActor
@Observable
final class PhoneApprovalCoordinator {
    /// The open pairing window as Settings shows it.
    struct PairingWindowState: Equatable {
        let deadline: Date
        let remainingAttempts: Int
        /// The 8 digits to compare, as `dddd dddd`; `nil` while no device has reached the Mac yet.
        /// Shown by design and never written to a log.
        let code: String?
        /// The end of the comparison cap while a code is on screen.
        let comparisonDeadline: Date?
        /// This person tapped Match; the Mac waits for the other device. Says nothing about
        /// whether that device has answered.
        let answered: Bool
        /// Which Mac will open whose databases, once the other Mac is known.
        /// Nil for an iPhone window, and until a Mac peer has a name. Shown before Match.
        let direction: String?
    }

    enum PairingState: Equatable {
        case idle
        /// The person chose "Pair iPhone…": the pairing service is on the air.
        case open(PairingWindowState)
    }

    private(set) var approvers: [PairedApprover] { didSet { reachabilityMayHaveChanged() } }
    private(set) var pairing: PairingState = .idle
    /// How the last pairing window or attempt ended ("paired", "numbers differ", "expired"), for Settings.
    private(set) var pairingNotice: String?
    /// Whether the window `pairingNotice` is about was a "Pair Mac…" window, so the section that
    /// opened it is the one that shows it.
    /// The one per-Mac switch "Connect to iPhone": on, the Mac advertises its session service and
    /// may open a pairing window. Persisted in `UserDefaults` (a preference of this Mac, not a
    /// secret), so it is independent of which phones are paired. Change it only through
    /// ``setEnabled(_:)``.
    private(set) var isEnabled: Bool
    static let enabledKey = "approval.phoneUnlockEnabled"
    /// `false`: no phone is loaded, enabled, paired or attached; the listener serves Wi-Fi sync only.
    /// The app passes `true` at launch. ``setServesPhones(_:)`` is for tests and the
    /// Wi-Fi-only construction, not a Settings switch. Observed, so Settings follows it.
    private(set) var servesPhones: Bool
    /// The previous per-Mac switch ("Open databases with this iPhone"); read once for migration.
    static let legacyOpensDatabasesKey = "approval.opensDatabasesWithPhone"
    /// Why the phone path is unavailable or why the last step was refused, for Settings.
    private(set) var statusMessage: String?

    /// A session connection must present a valid `attach` within this long after its TLS
    /// handshake, or it is closed (connection hygiene).
    static let attachSeconds: TimeInterval = 10
    /// A session connection that sends nothing for this long is closed. The phone pings every
    /// 15 s while in the foreground (`ApproverModel.pingInterval`) and closes the link itself in
    /// the background, so three missed pings means a dead or silent peer.
    static let idleSeconds: TimeInterval = 45
    /// How long one step of the pairing exchange may take before the attempt is dropped, Runs only until the code is on screen: while
    /// a person compares, the comparison cap (``ApprovalPairing/comparisonSeconds``) runs instead.
    static let pairingStepSeconds: TimeInterval = ApprovalPairing.listenerStepSeconds

    @ObservationIgnored let transport: any ApprovalHostTransport
    @ObservationIgnored private let store: any PairedApproverStoring
    /// Unlock enrollments; a removed phone's are deleted with it.
    @ObservationIgnored let unlockStore: any PhoneUnlockEnrollmentStoring
    @ObservationIgnored let macID: String
    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private let macName: String
    @ObservationIgnored let now: @MainActor () -> Date
    /// Last-use and "lapsed" times beside the unlock records; shared with Touch ID.
    @ObservationIgnored let unlockUsage: any UnlockSecretUsageStoring
    @ObservationIgnored let requestWindow: UInt64
    @ObservationIgnored let table = ApprovalPendingTable()

    /// Session connection -> the approver it proved it is (`attach`).
    /// Observed, so Settings can show which paired phone is connected right now.
    private var attached: [ApprovalConnectionID: UUID] = [:] { didSet { reachabilityMayHaveChanged() } }
    /// Session connections whose TLS-PSK handshake completed.
    private var openConnections: Set<ApprovalConnectionID> = [] { didSet { reachabilityMayHaveChanged() } }
    /// The approver each session connection named as its TLS server name, before `attach`.
    @ObservationIgnored private var sessionIdentities: [ApprovalConnectionID: UUID] = [:]
    /// The single-use `hello` challenge each session connection must answer.
    @ObservationIgnored private var attachChallenges: [ApprovalConnectionID: Data] = [:]
    @ObservationIgnored private var attachDeadlines: [ApprovalConnectionID: any PhoneApprovalScheduledAction] = [:]
    @ObservationIgnored private var idleTimers: [ApprovalConnectionID: any PhoneApprovalScheduledAction] = [:]
    /// Connections that came in on the pairing listener.
    @ObservationIgnored private var pairingConnections: Set<ApprovalConnectionID> = []

    /// The window's deadline and attempt budget (``ApprovalPairingWindow``).
    @ObservationIgnored private var pairingWindow: ApprovalPairingWindow?
    /// Bumped whenever the window is replaced or closed, so an attempt that ends after that cannot
    /// write a stale window back.
    @ObservationIgnored private var pairingGeneration = 0
    @ObservationIgnored private var pairingExpiry: (any PhoneApprovalScheduledAction)?
    private struct PairingAttempt {
        let connection: ApprovalConnectionID
        var listener: SASPairingListener
        let generation: Int
        /// This person tapped Match.
        var answered = false
        /// When the code appeared plus the cap; `nil` before.
        var comparisonDeadline: Date?
        /// When the code appeared, on the continuous clock (the Match guard); `nil` before.
        var codeShownAt: ContinuousClock.Instant?
    }
    /// The one attempt in flight; a second pairing connection is refused, never queued.
    @ObservationIgnored private var pairingAttempt: PairingAttempt?
    @ObservationIgnored private var pairingStepTimer: (any PhoneApprovalScheduledAction)?
    /// The comparison cap, armed when the code appears.
    @ObservationIgnored private var pairingComparisonTimer: (any PhoneApprovalScheduledAction)?

    @ObservationIgnored private var transportRunning = false
    @ObservationIgnored private var waiters: [UUID: CheckedContinuation<PhoneGrantReply, Never>] = [:]
    /// Requests a phone answered, newest last, so the Mac can send that phone its
    /// outcome once. Bounded: an outcome is sent right after the answer, never much later.
    @ObservationIgnored private var answered: [PhoneAnswer] = []
    static let answeredMemory = 16
    @ObservationIgnored private var timeouts: [UUID: Task<Void, Never>] = [:]
    /// Delivery receipts. A request waits `deliveryWindow` for the phone's `shown`;
    /// without it the request is withdrawn as `notDelivered`. With it, the Face ID window
    /// (`answerWindow`) starts and its end withdraws the request as `expired`. Both run on the
    /// injected `clock`, so tests advance time instead of sleeping.
    @ObservationIgnored private var deliveryTimers: [UUID: any PhoneApprovalScheduledAction] = [:]
    @ObservationIgnored private var answerTimers: [UUID: any PhoneApprovalScheduledAction] = [:]
    @ObservationIgnored let clock: any PhoneApprovalClock
    /// Connection hygiene and the pairing window run on their own injectable clock,
    /// so a test of request timers does not see a session's idle timer, and the reverse.
    @ObservationIgnored private let linkClock: any PhoneApprovalClock
    /// Optional: fired once each time a new SAS code appears on the open pairing window.
    @ObservationIgnored var onPairingCode: (@MainActor (String) -> Void)?
    @ObservationIgnored private var lastPublishedPairingCode: String?
    @ObservationIgnored let deliveryWindow: TimeInterval
    @ObservationIgnored let answerWindow: TimeInterval
    /// Requests the phone has reported on screen.
    @ObservationIgnored private var shownRequests: Set<UUID> = []
    /// Unix seconds sent back on `shown`: the Face ID window's end, clamped to
    /// the signed `expiresAt`. One value per request, so a later `shown` gets the same deadline.
    @ObservationIgnored private var answerDeadlines: [UUID: UInt64] = [:]


    /// How long the Mac waits for the phone to confirm it put a request on screen.
    static let deliverySeconds: TimeInterval = 5
    /// How long the person has for Face ID once the request is on screen.
    static let answerSeconds: TimeInterval = 60
    /// Unlock requests in flight, kept apart from agent-grant waiters so cancelling an agent
    /// prompt never withdraws an unlock, nor the reverse.
    @ObservationIgnored private var unlockWaiters: [UUID: CheckedContinuation<UnlockVerdict, Never>] = [:]


    /// Why a request was withdrawn. The raw value is the log and display string.
    enum WithdrawReason: String {
        case cancelled
        case timeout
        case notDelivered
        case expired
    }

    /// How the phone answered an unlock request, before any decryption.
    enum UnlockVerdict: Equatable {
        /// A signature by the enrolled phone over the request AND this response verified.
        case approved(response: Data)
        /// The phone said no; `failure` is its unsigned reason, display only.
        case denied(failure: String?)
        /// Forged, wrong phone, unknown, or the request expired or was withdrawn. `reason` is a
        /// short display and log string ("bad signature", "timeout", ...), never key material.
        case rejected(reason: String)
        /// The enrolled phone is not connected.
        case unavailable
        /// The phone never confirmed it showed the request in time.
        case notDelivered
        /// Shown, but not answered within the Face ID window.
        case expired
    }

    init(
        transport: any ApprovalHostTransport,
        store: any PairedApproverStoring,
        unlockStore: any PhoneUnlockEnrollmentStoring = InMemoryPhoneUnlockEnrollmentStore(),
        unlockUsage: any UnlockSecretUsageStoring = InMemoryUnlockSecretUsageStore(),
        macID: String,
        macName: String,
        requestWindow: UInt64 = ApprovalRequest.maximumWindow,
        defaults: UserDefaults = UserDefaults(suiteName: "app.gate425.phone-approval.\(UUID().uuidString)") ?? .standard,
        servesPhones: Bool = true,
        now: @escaping @MainActor () -> Date = { Date() },
        clock: any PhoneApprovalClock = SystemPhoneApprovalClock(),
        linkClock: any PhoneApprovalClock = SystemPhoneApprovalClock(),
        deliveryWindow: TimeInterval = PhoneApprovalCoordinator.deliverySeconds,
        answerWindow: TimeInterval = PhoneApprovalCoordinator.answerSeconds
    ) {
        self.clock = clock
        self.linkClock = linkClock
        self.deliveryWindow = deliveryWindow
        self.answerWindow = answerWindow
        self.defaults = defaults
        self.servesPhones = servesPhones
        // When no phone is served, whatever an earlier Debug build stored is ignored:
        // the switch value and the keychain list are left exactly as they are (never read, never
        // overwritten), so a later phone build finds them unchanged.
        let loaded = servesPhones ? store.load() : []
        let enabled: Bool
        if !servesPhones {
            enabled = false
        } else if defaults.object(forKey: Self.enabledKey) != nil {
            enabled = defaults.bool(forKey: Self.enabledKey)
        } else {
            // First run of the new switch: an existing pairing (or the old switch) keeps working
            // without any action from the person.
            enabled = defaults.bool(forKey: Self.legacyOpensDatabasesKey) || !loaded.isEmpty
            defaults.set(enabled, forKey: Self.enabledKey)
        }
        self.isEnabled = enabled
        self.transport = transport
        self.store = store
        self.unlockStore = unlockStore
        self.unlockUsage = unlockUsage
        self.macID = macID
        self.macName = macName
        self.requestWindow = requestWindow
        self.now = now
        self.approvers = loaded
        let legacy = loaded.filter(\.needsRepairing).count
        let withoutUnlockKey = loaded.filter { $0.agreementPublicKeyX963 == nil }.count
        PhoneUnlockLog.logger.notice("pairing: loaded phones=\(loaded.count) needRepairing=\(legacy) withoutUnlockKey=\(withoutUnlockKey) serves=\(servesPhones)")
        if legacy > 0 {
            // Pairings made with the old protocol have no trust key and cannot be
            // upgraded silently. They are kept and shown as "Needs re-pairing"; never deleted here.
            PhoneUnlockLog.logger.notice("pairing: \(legacy) paired phone(s) predate the authenticated link and need re-pairing")
        }
        transport.onOpen = { [weak self] id, kind in self?.connectionOpened(id, kind: kind) }
        transport.onClose = { [weak self] id in self?.connectionClosed(id) }
        transport.onEnvelope = { [weak self] id, envelope in self?.received(envelope, from: id) }
        transport.onFailure = { [weak self] message in
            self?.transportRunning = false
            // The iPhone sentence only while phones are served.
            self?.statusMessage = (self?.servesPhones ?? false)
                ? message + String(localized: " Approving from an iPhone is unavailable.")
                : message
        }
        transport.onPairingFailure = { [weak self] message in
            guard let self else { return }
            PhoneUnlockLog.logger.error("pairing: window abandoned, the pairing listener would not come up")
            self.closePairingWindow()
            self.pairingNotice = message
        }
    }

    /// The shipping wiring: Bonjour listeners, keychain list, a stable per-install Mac identifier.
    static func live(
        defaults: UserDefaults, unlockUsage: any UnlockSecretUsageStoring = InMemoryUnlockSecretUsageStore(),
        servesPhones: Bool = true
    ) -> PhoneApprovalCoordinator {
        let key = "approval.macID"
        let macID = defaults.string(forKey: key) ?? {
            let fresh = UUID().uuidString
            defaults.set(fresh, forKey: key)
            return fresh
        }()
        let host = Host.current().localizedName ?? "Mac"
        let macName = "gate425 on \(host)"
        return PhoneApprovalCoordinator(
            transport: NWApprovalHost(macID: macID, macName: macName),
            store: KeychainPairedApproverStore(),
            unlockStore: KeychainPhoneUnlockEnrollmentStore(),
            unlockUsage: unlockUsage,
            macID: macID,
            macName: macName,
            defaults: defaults,
            servesPhones: servesPhones
        )
    }

    /// The per-Mac switch. Off stops both listeners and closes an open pairing window; paired
    /// phones and database enrollments are kept, so switching on again works without pairing.
    func setEnabled(_ enabled: Bool) {
        guard servesPhones else { return }
        isEnabled = enabled
        defaults.set(enabled, forKey: Self.enabledKey)
        if !enabled, pairingWindow != nil {
            PhoneUnlockLog.logger.notice("pairing: window closed, the switch was turned off")
            closePairingWindow()
        }
        reconcileTransport()
        if transportRunning { transport.updateSessionKeys(sessionKeys) }
        PhoneUnlockLog.logger.notice("switch: enabled=\(enabled)")
    }

    /// Begin serving if the switch is on. Call once at launch.
    func start() { reconcileTransport() }

    /// Wi-Fi-only construction and tests. Off matches `servesPhones: false` at init: requests and
    /// pairing end, no phone key stays offered, phone connections close, and the listener stops
    /// unless Wi-Fi sync wants it. The keychain list, the enrolments and the per-Mac switch value
    /// are never deleted or rewritten, so turning it on again finds them as they were.
    func setServesPhones(_ serves: Bool) {
        guard serves != servesPhones else { return }
        if serves {
            servesPhones = true
            approvers = store.load()
            let repairing = approvers.filter(\.needsRepairing).count
            let noKey = approvers.filter { $0.agreementPublicKeyX963 == nil }.count
            PhoneUnlockLog.logger.notice("pairing: loaded phones=\(self.approvers.count) needRepairing=\(repairing) withoutUnlockKey=\(noKey) serves=true")
            // Same rule as the init: a stored switch value wins, otherwise an existing pairing
            // keeps working without any action from the person.
            if defaults.object(forKey: Self.enabledKey) != nil {
                isEnabled = defaults.bool(forKey: Self.enabledKey)
            } else {
                isEnabled = defaults.bool(forKey: Self.legacyOpensDatabasesKey) || !approvers.isEmpty
                defaults.set(isEnabled, forKey: Self.enabledKey)
            }
        } else {
            withdrawAll()
            cancelUnlocks()
            if pairingWindow != nil {
                PhoneUnlockLog.logger.notice("pairing: window closed, iPhone features were turned off")
                closePairingWindow()
            }
            let phoneIDs = Set(approvers.map(\.approverID))
            for connection in Array(attached.keys) { transport.close(connection) }
            for (connection, id) in sessionIdentities where phoneIDs.contains(id) { transport.close(connection) }
            servesPhones = false
            isEnabled = false
            approvers = []
        }
        reconcileTransport()
        if transportRunning { transport.updateSessionKeys(sessionKeys) }
        PhoneUnlockLog.logger.notice("phones: serves=\(serves)")
    }

    // MARK: - Availability

    /// At least one paired phone is connected and attached right now.
    var hasReachablePhone: Bool {
        attached.contains { connection, approverID in
            openConnections.contains(connection) && approvers.contains { $0.approverID == approverID }
        }
    }

    /// Called when `hasReachablePhone` changes; the agent broker restarts its phone leg.
    @ObservationIgnored var onReachabilityChanged: (@MainActor () -> Void)?
    @ObservationIgnored private var lastReachable = false

    private func reachabilityMayHaveChanged() {
        let now = hasReachablePhone
        guard now != lastReachable else { return }
        lastReachable = now
        PhoneUnlockLog.logger.notice("reachability: hasReachablePhone=\(now)")
        onReachabilityChanged?()
    }

    /// This paired phone has an open, authenticated connection.
    func isConnected(_ approverID: UUID) -> Bool {
        attached.contains { connection, id in id == approverID && openConnections.contains(connection) }
    }

    /// The paired phone an open session connection attached as (a verified `attach`); `nil` for a
    /// connection that has not attached, a sync-role one or a Mac client's.
    func attachedApprover(on connection: ApprovalConnectionID) -> UUID? {
        guard openConnections.contains(connection) else { return nil }
        return attached[connection]
    }

    /// The open connection attached as `approverID` (the newest replaces any older, so at most one).
    func connection(attachedAs approverID: UUID) -> ApprovalConnectionID? {
        attached.first { connection, id in id == approverID && openConnections.contains(connection) }?.key
    }

    /// The PSKs of the session listener: every paired phone that holds a trust key (and, with
    /// Wi-Fi sync, every paired Mac client).
    private var sessionKeys: [ApprovalSessionKey] {
        (isEnabled ? approvers : []).compactMap { approver in
            approver.trustKey.map { ApprovalSessionKey(identity: approver.approverID.uuidString, key: $0) }
        }
    }

    /// The trust key of the session peer `id` names, from exactly one list. Wi-Fi sync
    /// adds Mac clients; an ID found in both lists is refused, never guessed.
    private func sessionTrustKey(for id: UUID) -> Data? {
        guard isEnabled else { return nil }
        return approvers.first(where: { $0.approverID == id && !$0.needsRepairing })?.trustKey
    }

    // MARK: - Pairing window

    /// Shown in Settings when a pairing is refused because the Mac holds the maximum.
    static var pairingLimitMessage: String {
        String(localized: "\(String(ApprovalPairing.maximumPairedApprovers)) iPhones are already paired. Remove one in Settings > iPhone to pair another.")
    }

    /// The text an older device shows as the Mac's message when this Mac refuses its PIN pairing
    /// The person updates that device.
    private var olderPeerText: String {
        String(localized: "Update PassSumo on this iPhone.")
    }

    /// Whether "Pair iPhone…" can open a window now.
    var canOpenPairingWindow: Bool {
        isEnabled && approvers.count < ApprovalPairing.maximumPairedApprovers
    }

    /// The person chose "Pair iPhone…": a 120 s window with three tries, and the pairing service
    /// on the air until the window closes. The only way a pairing starts; outside a window there
    /// is no pairing listener at all.
    func openPairingWindow() {
        guard servesPhones, isEnabled else {
            PhoneUnlockLog.logger.notice("pairing: window not opened, the switch is off")
            return
        }
        guard approvers.count < ApprovalPairing.maximumPairedApprovers else {
            statusMessage = Self.pairingLimitMessage
            PhoneUnlockLog.logger.notice("pairing: window not opened, limit reached paired=\(self.approvers.count) maximum=\(ApprovalPairing.maximumPairedApprovers)")
            return
        }
        beginPairingWindow(acceptingMacClients: false)
    }

    /// Opens a fresh window of one kind: a phone window, or (Wi-Fi sync)
    /// a Mac-client window.
    private func beginPairingWindow(acceptingMacClients: Bool) {
        if pairingWindow != nil {
            PhoneUnlockLog.logger.notice("pairing: window replaced by a new one")
            closePairingWindow()
        }
        let window = ApprovalPairingWindow.open(at: linkClock.now)
        pairingWindow = window
        pairingGeneration += 1
        let generation = pairingGeneration
        pairingNotice = nil
        transport.startPairing()
        pairingExpiry = linkClock.schedule(at: window.deadline) { [weak self] in
            self?.pairingWindowExpired(generation: generation)
        }
        publishPairingWindow()
        PhoneUnlockLog.logger.notice("pairing: window opened, \(Int(ApprovalPairingWindow.duration)) s, \(window.remainingAttempts) attempt(s)")
    }

    /// The person cancelled the window on the Mac.
    func cancelPairingWindow() {
        guard pairingWindow != nil else { return }
        PhoneUnlockLog.logger.notice("pairing: window cancelled on the Mac")
        closePairingWindow()
        pairingNotice = nil
    }

    /// Takes the pairing service off the air and drops an attempt in flight (the window's tries
    /// were charged when the Mac's keys went out; nothing is refunded or charged here).
    private func closePairingWindow() {
        pairingGeneration += 1
        pairingWindow = nil
        pairingExpiry?.cancel()
        pairingExpiry = nil
        if let attempt = takePairingAttempt() {
            PhoneUnlockLog.logger.notice("pairing: attempt in flight dropped with its window")
            transport.close(attempt.connection)
        }
        transport.stopPairing()
        pairing = .idle
        lastPublishedPairingCode = nil
    }

    private func pairingWindowExpired(generation: Int) {
        guard generation == pairingGeneration, let window = pairingWindow else { return }
        // A person who is comparing is never cut off by the window's clock: the attempt ends by
        // its own cap, and `settle` closes the window then.
        guard pairingAttempt == nil else {
            PhoneUnlockLog.logger.notice("pairing: window deadline passed with an attempt in flight; it closes when the attempt ends")
            return
        }
        PhoneUnlockLog.logger.notice("pairing: window expired")
        let text = Self.windowClosedText(window, macWindow: false)
        closePairingWindow()
        pairingNotice = text
    }

    /// Why a window that is no longer usable closed: its tries are gone or its time is up.
    private static func windowClosedText(_ window: ApprovalPairingWindow, macWindow: Bool) -> String? {
        let spent = window.remainingAttempts == 0
        return spent
            ? String(localized: "All three pairing tries were used. Choose Pair iPhone… to start again.")
            : String(localized: "The pairing window expired. Choose Pair iPhone… to start again.")
    }

    /// Shown while a window is open. Also while the attempt that spent the last try is still
    /// running: the code must stay on screen until the person answered.
    private func publishPairingWindow() {
        guard let window = pairingWindow, !window.isClosed || pairingAttempt != nil else {
            pairing = .idle
            return
        }
        let shownCode = pairingAttempt?.listener.code?.grouped
        // A new number replaces the failure from the attempt that just ended.
        if shownCode != nil { pairingNotice = nil }
        pairing = .open(PairingWindowState(
            deadline: window.deadline, remainingAttempts: window.remainingAttempts,
            code: shownCode,
            comparisonDeadline: pairingAttempt?.comparisonDeadline,
            answered: pairingAttempt?.answered ?? false,
            direction: nil
        ))
        if let shownCode, shownCode != lastPublishedPairingCode {
            lastPublishedPairingCode = shownCode
            onPairingCode?(shownCode)
        }
    }

    /// A connection on the pairing listener finished its TCP handshake. The critical section: no `await` between reading the
    /// window and claiming the slot (this is all on the main actor), a second connection is refused
    /// rather than queued. Nothing is charged here: the window is charged by the listener when
    /// the Mac's keys go out.
    private func pairingConnectionOpened(_ id: ApprovalConnectionID) {
        pairingConnections.insert(id)
        guard isEnabled, let window = pairingWindow else {
            PhoneUnlockLog.logger.notice("pairing: connection refused, no pairing window is open")
            transport.close(id)
            return
        }
        guard pairingAttempt == nil else {
            PhoneUnlockLog.logger.notice("pairing: connection refused, another attempt is in flight, no attempt charged")
            transport.close(id)
            return
        }
        // No attempt is running, so this is the one place the window is asked whether it is open.
        guard window.isOpen(at: linkClock.now) else {
            PhoneUnlockLog.logger.notice("pairing: connection refused, the window is expired or out of attempts")
            transport.close(id)
            let text = Self.windowClosedText(window, macWindow: false)
            closePairingWindow()
            pairingNotice = text
            return
        }
        var listener: SASPairingListener
        do {
            listener = try SASPairingListener(macID: macID, macName: macName, pairedAt: now())
        } catch {
            PhoneUnlockLog.logger.error("pairing: attempt abandoned, the exchange could not start, no attempt charged")
            transport.close(id)
            return
        }
        // The window's one kind, fixed for this attempt.
        listener.acceptedPeerKind = .approver
        pairingAttempt = PairingAttempt(connection: id, listener: listener, generation: pairingGeneration)
        armPairingStep(id)
        publishPairingWindow()
        PhoneUnlockLog.logger.notice("pairing: attempt started, \(window.remainingAttempts) attempt(s) left in the window")
    }

    private func armPairingStep(_ id: ApprovalConnectionID) {
        pairingStepTimer?.cancel()
        pairingStepTimer = linkClock.schedule(at: linkClock.now.addingTimeInterval(Self.pairingStepSeconds)) { [weak self] in
            guard let self, self.pairingAttempt?.connection == id else { return }
            PhoneUnlockLog.logger.notice("pairing: attempt dropped, no message within \(Self.pairingStepSeconds, privacy: .public) s")
            if let attempt = self.takePairingAttempt() {
                self.transport.close(id)
                self.settle(attempt, outcome: .dropped(charged: attempt.listener.publicKey != nil))
            }
        }
    }

    /// The code is on screen: the 10 s step timer stops, the comparison cap starts. The try is
    /// already spent, so a person who lets it run out has used it.
    private func armPairingComparison(_ id: ApprovalConnectionID) {
        pairingStepTimer?.cancel()
        pairingStepTimer = nil
        pairingComparisonTimer?.cancel()
        let deadline = linkClock.now.addingTimeInterval(ApprovalPairing.comparisonSeconds)
        pairingAttempt?.comparisonDeadline = deadline
        pairingAttempt?.codeShownAt = linkClock.monotonicNow
        pairingComparisonTimer = linkClock.schedule(at: deadline) { [weak self] in
            guard let self, self.pairingAttempt?.connection == id else { return }
            PhoneUnlockLog.logger.notice("pairing: attempt ended, the numbers were not compared within \(ApprovalPairing.comparisonSeconds, privacy: .public) s, the try stays spent")
            if let attempt = self.takePairingAttempt() {
                self.transport.close(id)
                self.settle(attempt, outcome: .timedOut)
            }
        }
    }

    /// Ends the attempt in flight and returns it, BEFORE anything is sent or closed on its
    /// connection: a close is reported back synchronously, and a still-current attempt would then
    /// read as dropped.
    private func takePairingAttempt() -> PairingAttempt? {
        pairingStepTimer?.cancel()
        pairingStepTimer = nil
        pairingComparisonTimer?.cancel()
        pairingComparisonTimer = nil
        let attempt = pairingAttempt
        pairingAttempt = nil
        return attempt
    }

    private func receivedPairing(_ envelope: ApprovalEnvelope, from id: ApprovalConnectionID) {
        guard var attempt = pairingAttempt, attempt.connection == id, var window = pairingWindow else {
            PhoneUnlockLog.logger.notice("pairing: message ignored, not the attempt in flight")
            transport.close(id)
            return
        }
        guard let message = SASPairingMessage(envelope: envelope) else {
            // Undecodable: answered `malformed`, which is never answered back.
            refusePairing(reason: .malformed)
            return
        }
        PhoneUnlockLog.logger.notice("pairing: message received kind=\(message.kindName, privacy: .public)")
        do {
            // The listener charges `window` itself as its keys go out; the same window every time.
            let step = try attempt.listener.advance(message, charging: &window, at: linkClock.now)
            pairingWindow = window
            pairingAttempt = attempt
            perform(step, on: id)
        } catch let error as SASPairingError {
            pairingWindow = window
            pairingAttempt = attempt
            endPairing(with: error)
        } catch {
            pairingWindow = window
            pairingAttempt = attempt
            refusePairing(reason: .malformed)
        }
    }

    /// The person's answer to the code on the Mac's screen. A Match inside
    /// ``ApprovalPairing/matchGuardSeconds`` of the code appearing is dropped without a word: a
    /// click aimed at the window as the code replaced it is not a comparison. Doesn't Match always
    /// counts.
    func answerPairingCode(matches: Bool) {
        guard var attempt = pairingAttempt, attempt.listener.code != nil else { return }
        if matches {
            let guardEnd = attempt.codeShownAt.map { $0 + .seconds(ApprovalPairing.matchGuardSeconds) }
            if guardEnd.map({ linkClock.monotonicNow < $0 }) ?? true {
                PhoneUnlockLog.logger.notice("pairing: Match ignored, within \(ApprovalPairing.matchGuardSeconds, privacy: .public) s of the code appearing")
                return
            }
        }
        do {
            let step = try attempt.listener.personAnswered(matches: matches)
            if matches { attempt.answered = true }
            pairingAttempt = attempt
            PhoneUnlockLog.logger.notice("pairing: the person answered, matches=\(matches, privacy: .public)")
            perform(step, on: attempt.connection)
        } catch let error as SASPairingError {
            pairingAttempt = attempt
            endPairing(with: error)
        } catch {
            pairingAttempt = attempt
            refusePairing(reason: .malformed)
        }
    }

    private func perform(_ step: SASPairingListener.Step, on id: ApprovalConnectionID) {
        switch step {
        case .send(let reply):
            armPairingStep(id)
            transport.send(reply.envelope, to: id)
            PhoneUnlockLog.logger.notice("pairing: message sent kind=\(reply.kindName, privacy: .public)")
            publishPairingWindow()
        case .compare:
            armPairingComparison(id)
            publishPairingWindow()
        case .waiting:
            publishPairingWindow()
        case .paired(let grant, let record):
            admit(record, grant: grant)
        case .pairedClient:
            refusePairing(reason: .malformed)
        }
    }

    /// The store is asked BEFORE the grant goes out: a
    /// phone that unsealed a trust key this Mac then refused to keep would silently never connect.
    private func admit(_ record: PairedApprover, grant: SASPairingMessage) {
        guard servesPhones else {
            refusePairing(reason: .malformed)
            return
        }
        guard approvers.count < ApprovalPairing.maximumPairedApprovers else {
            PhoneUnlockLog.logger.notice("pairing: refused, limit reached paired=\(self.approvers.count)")
            statusMessage = Self.pairingLimitMessage
            refusePairing(reason: .atCapacity)
            return
        }
        guard !approvers.contains(where: { $0.approverID == record.approverID }) else {
            PhoneUnlockLog.logger.error("pairing: refused, the phone's approverID is already paired")
            refusePairing(reason: .malformed)
            return
        }
        let updated = approvers + [record]
        guard store.save(updated) else {
            PhoneUnlockLog.logger.error("pairing: refused, the keychain would not keep the record")
            statusMessage = String(localized: "The pairing could not be saved to the keychain.")
            refusePairing(reason: .senderFault)
            return
        }
        approvers = updated
        guard let attempt = takePairingAttempt() else { return }
        transport.sendThenClose(grant.envelope, to: attempt.connection)
        PhoneUnlockLog.logger.notice("pairing: granted approverID=\(record.approverID.uuidString, privacy: .public) paired=\(updated.count)")
        if transportRunning { transport.updateSessionKeys(sessionKeys) }
        settle(attempt, outcome: .granted(deviceName: record.deviceName))
    }

    private enum PairingOutcome {
        case granted(deviceName: String)
        /// The listener ended the attempt on this error (a person's Doesn't Match, a refusal from
        /// the other device, a failed check).
        case ended(SASPairingError)
        /// This Mac refused the attempt for a reason of its own (capacity, keychain, ID in use).
        case refused(SASPairingFailureReason)
        /// The local person did not answer within the comparison cap.
        case timedOut
        /// The socket went away or stalled mid-exchange; `charged` is whether the Mac's keys had
        /// gone out (the try is spent then, never refunded).
        case dropped(charged: Bool)
    }

    /// Ends the attempt on a listener error: the role's refusal goes out when it has one (a device
    /// on the PIN pairing is answered in its own frame), then the connection closes.
    private func endPairing(with error: SASPairingError) {
        guard let attempt = takePairingAttempt() else { return }
        let spent = attempt.listener.publicKey != nil
        PhoneUnlockLog.logger.notice("pairing: attempt ended (\(String(describing: error), privacy: .public)), \(spent ? "one try spent" : "no try spent")")
        if let refusal = SASPairingListener.refusal(for: error, olderPeerText: olderPeerText) {
            transport.sendThenClose(refusal, to: attempt.connection)
        } else {
            transport.close(attempt.connection)
        }
        settle(attempt, outcome: .ended(error))
    }

    private func refusePairing(reason: SASPairingFailureReason) {
        guard let attempt = takePairingAttempt() else { return }
        PhoneUnlockLog.logger.notice("pairing: refused, reason=\(reason.rawValue, privacy: .public)")
        transport.sendThenClose(SASPairingMessage.failure(reason).envelope, to: attempt.connection)
        settle(attempt, outcome: .refused(reason))
    }

    /// What Settings says about an attempt that ended without a pairing. Names what happened, never
    /// a guessed cause.
    private static func endText(_ outcome: PairingOutcome) -> String? {
        switch outcome {
        case .granted:
            nil
        case .ended(.codeMismatch):
            String(localized: "Pairing ended: you said the numbers do not match.")
        case .ended(.peerRefused(.mismatch)):
            String(localized: "Pairing ended: the other device says the numbers do not match.")
        case .ended(.peerUsesOlderPairing), .ended(.unsupportedVersion), .ended(.olderPeerRefused), .ended(.peerRefused(.versionMismatch)):
            String(localized: "Pairing ended: the other device runs a different version of PassSumo. Update PassSumo on both.")
        case .ended, .refused:
            String(localized: "The pairing attempt failed.")
        case .timedOut:
            String(localized: "Pairing ended: the numbers were not compared in time. The try is used.")
        case .dropped(let charged):
            charged
                ? String(localized: "The other device disconnected during pairing. The try is used.")
                : String(localized: "The other device disconnected during pairing. No try was used.")
        }
    }

    /// Closes the window when the attempt granted or the window has no use left, and says how the
    /// attempt ended. Nothing is charged here: the listener charged the window as its keys went
    /// out. An attempt of a window that is no longer current touches nothing of the current one.
    private func settle(_ attempt: PairingAttempt, outcome: PairingOutcome) {
        guard attempt.generation == pairingGeneration, var window = pairingWindow else {
            PhoneUnlockLog.logger.notice("pairing: attempt ended for a superseded window; the current window is untouched")
            return
        }
        if case .granted(let deviceName) = outcome {
            window.recordSuccess()
            pairingWindow = window
            closePairingWindow()
            pairingNotice = String(localized: "“\(deviceName)” is paired.")
            return
        }
        let reason = Self.endText(outcome)
        if window.isClosed || window.isExpired(at: linkClock.now) {
            PhoneUnlockLog.logger.notice("pairing: window closed after the attempt, no use left")
            let closing = Self.windowClosedText(window, macWindow: false)
            closePairingWindow()
            pairingNotice = [reason, closing].compactMap { $0 }.joined(separator: " ")
        } else {
            publishPairingWindow()
            let left = String(window.remainingAttempts)
            pairingNotice = [reason, String(localized: "Tries left: \(left).")].compactMap { $0 }.joined(separator: " ")
        }
    }

    /// Forgets a phone: its record, its unlock enrollments, its live connection and its PSK.
    func remove(_ approverID: UUID) {
        let updated = approvers.filter { $0.approverID != approverID }
        guard store.save(updated) else {
            statusMessage = String(localized: "The change could not be saved to the keychain.")
            return
        }
        approvers = updated
        PhoneUnlockLog.logger.notice("pairing: removed approverID=\(approverID.uuidString, privacy: .public) paired=\(updated.count)")
        // Its unlock enrollments go with it: they could only ever be opened by that phone.
        unlockStore.deleteAll(approverID: approverID)
        for (connection, id) in attached where id == approverID {
            attached[connection] = nil
            transport.close(connection)
        }
        for (connection, id) in sessionIdentities where id == approverID {
            transport.close(connection)
        }
        // The selection block reads the live key set, so the phone is refused from now on; the
        // rebuild also takes its key out of the listener's TLS options.
        if transportRunning { transport.updateSessionKeys(sessionKeys) }
        reconcileTransport()
    }

    // MARK: - Requests


    /// Builds, registers and sends a request to every attached phone, and waits for the verdict.
    /// `.verified` only for a valid signed approval; everything else is `.refused`.
    ///
    /// `onRequest` gets the request id once the waiter is registered and the request is out, so
    /// the caller can ``withdraw(_:reason:)`` exactly this request when its task is cancelled.
    func requestApproval(
        context: PhoneApprovalRequestContext,
        onRequest: (@MainActor (UUID) -> Void)? = nil
    ) async -> PhoneVerdict {
        guard hasReachablePhone else { return .unavailable }
        switch await requestApprovalOutcome(context: context, onRequest: onRequest) {
        case .verified: return .approved
        case .refused: return .denied
        case .notDelivered, .expired: return .timeout
        }
    }

    /// As ``requestApproval(context:)``, but says WHY an unapproved request ended.
    func requestApprovalOutcome(
        context: PhoneApprovalRequestContext,
        onRequest: (@MainActor (UUID) -> Void)? = nil
    ) async -> PhoneGrantResult {
        await requestApprovalReply(context: context, onRequest: onRequest).result
    }

    /// As ``requestApprovalOutcome(context:)``, plus the phone's answer behind it, so
    /// the caller can send that phone the Mac's outcome when it cannot use an approval.
    func requestApprovalReply(
        context: PhoneApprovalRequestContext,
        onRequest: (@MainActor (UUID) -> Void)? = nil
    ) async -> PhoneGrantReply {
        guard hasReachablePhone else { return PhoneGrantReply(result: .refused) }
        let request = ApprovalRequest.make(
            macID: macID,
            databaseName: context.title,
            requester: context.requester,
            reason: context.reason,
            ttlMinutes: UInt32(clamping: max(0, context.ttlMinutes)),
            now: now(),
            window: requestWindow
        )
        let canonical = table.register(request)
        let requestID = request.requestID
        var envelope = ApprovalEnvelope(type: .request)
        envelope.requestID = requestID
        envelope.canonical = canonical
        let code = ApprovalCrypto.bindingCode(canonical: canonical)
        return await withCheckedContinuation { continuation in
            // Registered before anything is sent, so a verdict can never beat its waiter.
            waiters[requestID] = continuation
            timeouts[requestID] = Task { [weak self] in
                try? await Task.sleep(for: .seconds(Double(self?.requestWindow ?? 0)))
                guard !Task.isCancelled else { return }
                self?.withdraw(requestID, reason: .timeout)
            }
            startDeliveryTimer(requestID)
            for (connection, _) in attached where openConnections.contains(connection) {
                transport.send(envelope, to: connection)
            }
            PhoneUnlockLog.logger.notice("request sent: requestID=\(requestID.uuidString, privacy: .public) kind=grant")
            context.onConfirmationCode?(code)
            // Last: a withdraw from here (the caller was already cancelled) follows the request.
            onRequest?(requestID)
        }
    }


    /// The Mac gave up on `requestID` (local check won, prompt closed, timeout): forget it, tell
    /// the phones to dismiss it, and release the waiter with `.refused`.
    func withdraw(_ requestID: UUID, reason: WithdrawReason = .cancelled) {
        table.withdraw(requestID)
        timeouts.removeValue(forKey: requestID)?.cancel()
        stopReceiptTimers(requestID)
        let waiter = waiters.removeValue(forKey: requestID)
        let unlockWaiter = unlockWaiters.removeValue(forKey: requestID)
        guard waiter != nil || unlockWaiter != nil else { return }
        PhoneUnlockLog.logger.notice("withdraw: requestID=\(requestID.uuidString, privacy: .public) reason=\(reason.rawValue, privacy: .public)")
        var envelope = ApprovalEnvelope(type: .cancel)
        envelope.requestID = requestID
        if reason == .expired { envelope.failure = ApprovalAnswerDeadline.expiredFailure }
        for (connection, _) in attached where openConnections.contains(connection) {
            transport.send(envelope, to: connection)
        }
        switch reason {
        case .notDelivered:
            waiter?.resume(returning: PhoneGrantReply(result: .notDelivered))
            unlockWaiter?.resume(returning: .notDelivered)
        case .expired:
            waiter?.resume(returning: PhoneGrantReply(result: .expired))
            unlockWaiter?.resume(returning: .expired)
        case .cancelled, .timeout:
            waiter?.resume(returning: PhoneGrantReply(result: .refused))
            unlockWaiter?.resume(returning: .rejected(reason: reason.rawValue))
        }
    }

    // MARK: - Delivery receipts

    private func stopReceiptTimers(_ requestID: UUID) {
        deliveryTimers.removeValue(forKey: requestID)?.cancel()
        answerTimers.removeValue(forKey: requestID)?.cancel()
        shownRequests.remove(requestID)
        answerDeadlines.removeValue(forKey: requestID)
    }

    private func startDeliveryTimer(_ requestID: UUID) {
        deliveryTimers[requestID] = clock.schedule(at: clock.now.addingTimeInterval(deliveryWindow)) { [weak self] in
            guard let self else { return }
            self.deliveryTimers[requestID] = nil
            PhoneUnlockLog.logger.error("delivery: no `shown` within \(self.deliveryWindow, privacy: .public) s, requestID=\(requestID.uuidString, privacy: .public)")
            self.withdraw(requestID, reason: .notDelivered)
        }
    }

    /// The phone says `requestID` is on its screen: the delivery wait ends and the Face ID window
    /// starts, and this connection is sent that window's end (`answerDeadline`).
    /// Display-only; a `shown` for a request that is not out (late, forged) is ignored, and it
    /// never approves anything. A repeat for a request already on screen resends the same deadline.
    private func receivedShown(_ envelope: ApprovalEnvelope, from connection: ApprovalConnectionID) {
        // Only from an attached (proved) phone connection, for a request that is out.
        guard let requestID = envelope.requestID, attached[connection] != nil,
              waiters[requestID] != nil || unlockWaiters[requestID] != nil
        else {
            PhoneUnlockLog.logger.notice("shown: ignored, no matching request out, requestID=\(envelope.requestID?.uuidString ?? "none", privacy: .public)")
            return
        }
        let deadline: UInt64
        if let existing = answerDeadlines[requestID] {
            deadline = existing
        } else {
            shownRequests.insert(requestID)
            deliveryTimers.removeValue(forKey: requestID)?.cancel()
            let deadlineDate = clock.now.addingTimeInterval(answerWindow)
            let unix = UInt64(max(0, deadlineDate.timeIntervalSince1970.rounded(.down)))
            deadline = ApprovalAnswerDeadline.countdown(expiresAt: table.expiresAt(of: requestID) ?? unix, answerDeadline: unix)
            answerDeadlines[requestID] = deadline
            PhoneUnlockLog.logger.notice("shown: requestID=\(requestID.uuidString, privacy: .public), Face ID window \(self.answerWindow, privacy: .public) s")
            answerTimers[requestID] = clock.schedule(at: deadlineDate) { [weak self] in
                guard let self else { return }
                self.answerTimers[requestID] = nil
                PhoneUnlockLog.logger.error("expired: no answer within the Face ID window, requestID=\(requestID.uuidString, privacy: .public)")
                self.withdraw(requestID, reason: .expired)
            }
        }
        var ack = ApprovalEnvelope(type: .shown)
        ack.requestID = requestID
        ack.answerDeadline = deadline
        transport.send(ack, to: connection)
    }

    /// Sends one unlock request to the phone it names and waits for its verdict. Returns the
    /// canonical bytes the Mac registered, which the response is bound to.
    func sendUnlock(
        _ request: UnlockRequest,
        onRequest: (@MainActor (UUID) -> Void)? = nil,
        onCode: @escaping (String) -> Void
    ) async -> (UnlockVerdict, Data) {
        let connections = attached.filter { $0.value == request.approverID && openConnections.contains($0.key) }.map(\.key)
        let canonical = table.register(request)
        PhoneUnlockLog.logger.notice("unlock request: requestID=\(request.requestID.uuidString, privacy: .public) approverID=\(request.approverID.uuidString, privacy: .public) connections=\(connections.count)")
        guard !connections.isEmpty else {
            table.withdraw(request.requestID)
            return (.unavailable, canonical)
        }
        var envelope = ApprovalEnvelope(type: .request)
        envelope.requestID = request.requestID
        envelope.canonical = canonical
        let requestID = request.requestID
        let verdict = await withCheckedContinuation { (continuation: CheckedContinuation<UnlockVerdict, Never>) in
            unlockWaiters[requestID] = continuation
            timeouts[requestID] = Task { [weak self] in
                try? await Task.sleep(for: .seconds(Double(self?.requestWindow ?? 0)))
                guard !Task.isCancelled else { return }
                self?.withdraw(requestID, reason: .timeout)
            }
            startDeliveryTimer(requestID)
            for connection in connections { transport.send(envelope, to: connection) }
            onCode(ApprovalCrypto.bindingCode(canonical: canonical))
            onRequest?(requestID)
        }
        return (verdict, canonical)
    }

    /// Withdraws every unlock request still out (the person cancelled on the Mac, or typed the
    /// master password instead).
    func cancelUnlocks() {
        for requestID in Array(unlockWaiters.keys) { withdraw(requestID) }
    }

    /// Withdraws every request still out (the prompt closed, or the other leg of the race won).
    func withdrawAll() {
        for requestID in Array(waiters.keys) { withdraw(requestID) }
    }

    // MARK: - Transport events

    private func connectionOpened(_ id: ApprovalConnectionID, kind: ApprovalPeerKind) {
        switch kind {
        case .pairing:
            PhoneUnlockLog.logger.notice("transport: pairing connection opened id=\(id.description, privacy: .public)")
            pairingConnectionOpened(id)
        case .session(let identity):
            sessionConnectionOpened(id, identity: identity)
        }
    }

    /// A session connection finished its TLS-PSK handshake, so the peer holds one paired phone's
    /// trust key. It gets `hello` with a fresh challenge and must `attach` within
    /// ``attachSeconds``.
    private func sessionConnectionOpened(_ id: ApprovalConnectionID, identity: String?) {
        guard let identity, let approverID = UUID(uuidString: identity),
              sessionTrustKey(for: approverID) != nil
        else {
            // The PSK selection block already refuses an unknown identity; this is the second
            // half: no server name, or one no longer paired.
            PhoneUnlockLog.logger.error("session: refused, the TLS identity names no paired phone id=\(id.description, privacy: .public)")
            transport.close(id)
            return
        }
        openConnections.insert(id)
        sessionIdentities[id] = approverID
        let challenge = ApprovalPairingCrypto.randomTrustKey()  // 32 fresh CSPRNG bytes
        attachChallenges[id] = challenge
        var hello = ApprovalEnvelope(type: .hello)
        hello.macID = macID
        hello.macName = macName
        hello.attachChallenge = challenge
                transport.send(hello, to: id)
        attachDeadlines[id] = linkClock.schedule(at: linkClock.now.addingTimeInterval(Self.attachSeconds)) { [weak self] in
            guard let self, self.attachDeadlines.removeValue(forKey: id) != nil else { return }
            PhoneUnlockLog.logger.error("session: closed, no valid attach within \(Self.attachSeconds, privacy: .public) s id=\(id.description, privacy: .public)")
            self.transport.close(id)
        }
        armIdle(id)
        PhoneUnlockLog.logger.notice("session: TLS-PSK up, hello sent, approverID=\(approverID.uuidString, privacy: .public) id=\(id.description, privacy: .public)")
    }

    private func armIdle(_ id: ApprovalConnectionID) {
        idleTimers.removeValue(forKey: id)?.cancel()
        idleTimers[id] = linkClock.schedule(at: linkClock.now.addingTimeInterval(Self.idleSeconds)) { [weak self] in
            guard let self, self.idleTimers.removeValue(forKey: id) != nil else { return }
            PhoneUnlockLog.logger.notice("session: closed, nothing received for \(Self.idleSeconds, privacy: .public) s id=\(id.description, privacy: .public)")
            self.transport.close(id)
        }
    }

    private func connectionClosed(_ id: ApprovalConnectionID) {
        if pairingConnections.remove(id) != nil {
            PhoneUnlockLog.logger.notice("transport: pairing connection closed id=\(id.description, privacy: .public)")
            if pairingAttempt?.connection == id, let attempt = takePairingAttempt() {
                let charged = attempt.listener.publicKey != nil
                PhoneUnlockLog.logger.notice("pairing: attempt dropped, the connection went away mid-exchange, charged=\(charged, privacy: .public)")
                settle(attempt, outcome: .dropped(charged: charged))
            }
            return
        }
        openConnections.remove(id)
        attached[id] = nil
        sessionIdentities[id] = nil
        attachChallenges[id] = nil
        attachDeadlines.removeValue(forKey: id)?.cancel()
        idleTimers.removeValue(forKey: id)?.cancel()
        PhoneUnlockLog.logger.notice("transport: connection closed id=\(id.description, privacy: .public)")
    }

    private func received(_ envelope: ApprovalEnvelope, from connection: ApprovalConnectionID) {
        if pairingConnections.contains(connection) {
            receivedPairing(envelope, from: connection)
            return
        }
        // Only a session connection whose TLS-PSK handshake completed gets this far.
        guard openConnections.contains(connection) else {
            PhoneUnlockLog.logger.notice("received: ignored, not an open session connection")
            return
        }
        armIdle(connection)
        // Heartbeat: answered before the per-envelope log line, which would otherwise
        // fire every 15 s. An unexpected `pong` is ignored below.
        if envelope.type == .ping {
            transport.send(ApprovalEnvelope(type: .pong), to: connection)
            return
        }
        PhoneUnlockLog.logger.notice("received: type=\(String(describing: envelope.type), privacy: .public) requestID=\(envelope.requestID?.uuidString ?? "none", privacy: .public) connection=\(connection.description, privacy: .public)")
        switch envelope.type {
        case .attach:
            receivedAttach(envelope, from: connection)
        case .verdict:
            // Only from the connection attached as the phone the verdict names.
            guard let message = envelope.verdictMessage, let attachedID = attached[connection],
                  message.approverID == attachedID
            else {
                PhoneUnlockLog.logger.error("verdict: ignored, not from the connection attached as that phone")
                return
            }
            settle(message, failure: envelope.failure)
        case .shown:
            receivedShown(envelope, from: connection)
        case .hello, .request, .cancel, .ping, .pong,
             .pairHello, .pairOffer, .pairConfirm, .pairGrant, .pairFailure,
             .pairSasKeys, .pairSasReveal, .pairSasConfirm, .pairSasGrant, .pairSasFailure,
             .unlockTargetsGet, .unlockTargets, .unlockAsk, .unlockAskFailure,
             .liveGrantsGet, .liveGrants,
             .syncList, .syncOffer, .syncGet, .syncBegin, .syncChunk, .syncEnd, .syncFailure,
             .syncPutBegin, .syncPutChunk, .syncPutEnd, .syncPutDone,
             .relayCall, .relayReply:
            break  // Mac-to-phone, pairing, relay, or unused sync/ask/live-grant kinds.
        }
    }

    /// `attach` must name the approver the TLS identity named and prove that phone's trust key
    /// over this connection's challenge. The challenge stays valid for the life of the
    /// connection, so a later `attach` on it (a rename) proves itself the same way; a
    /// failure closes the connection.
    private func receivedAttach(_ envelope: ApprovalEnvelope, from connection: ApprovalConnectionID) {
        guard let claimed = sessionIdentities[connection],
              let challenge = attachChallenges[connection],
              envelope.approverID == claimed,
              let proof = envelope.attachProof,
              let trustKey = sessionTrustKey(for: claimed),
              ApprovalSessionProof.isValid(proof, trustKey: trustKey, challenge: challenge, approverID: claimed, macID: macID)
        else {
            PhoneUnlockLog.logger.error("attach: refused, identity mismatch, repeated, or the proof did not verify; closing id=\(connection.description, privacy: .public)")
            transport.close(connection)
            return
        }
        attachDeadlines.removeValue(forKey: connection)?.cancel()
        // With `servesPhones == false` only a Mac client holds a session key and it was
        // handled above; anything that reaches here is refused.
        guard servesPhones else {
            PhoneUnlockLog.logger.error("attach: refused, no approver is served in this build; closing id=\(connection.description, privacy: .public)")
            transport.close(connection)
            return
        }
        // Session replaced (the same peer reconnected): the newest connection wins, the older one is closed.
        for (older, id) in attached where id == claimed && older != connection {
            PhoneUnlockLog.logger.notice("attach: replaced older connection id=\(older.description, privacy: .public)")
            attached[older] = nil
            transport.close(older)
        }
        attached[connection] = claimed
        PhoneUnlockLog.logger.notice("attach: verified approverID=\(claimed.uuidString, privacy: .public)")
        followRename(of: claimed, to: envelope.deviceName)
    }

    /// A paired phone's `attach` carries the name the person typed on it. Display
    /// text only; it arrives only on a connection proved to be that phone.
    private func followRename(of approverID: UUID, to rawName: String?) {
        guard let rawName else { return }
        let name = ApprovalCanonical.truncated(
            rawName.trimmingCharacters(in: .whitespacesAndNewlines),
            maximumBytes: ApprovalRequest.maximumStringBytes
        )
        guard !name.isEmpty, let index = approvers.firstIndex(where: { $0.approverID == approverID }),
              approvers[index].deviceName != name
        else { return }
        let old = approvers[index]
        var updated = approvers
        updated[index] = PairedApprover(
            approverID: old.approverID,
            deviceName: name,
            publicKeyX963: old.publicKeyX963,
            pairedAt: old.pairedAt,
            agreementPublicKeyX963: old.agreementPublicKeyX963,
            trustKey: old.trustKey
        )
        guard store.save(updated) else {
            PhoneUnlockLog.logger.error("attach: rename not saved approverID=\(approverID.uuidString, privacy: .public)")
            return
        }
        approvers = updated
        PhoneUnlockLog.logger.notice("attach: renamed approverID=\(approverID.uuidString, privacy: .public)")
    }

    private static func describe(_ reason: ApprovalPendingTable.Reason) -> String {
        switch reason {
        case .unknownRequest: "unknown request"
        case .expired: "expired"
        case .unknownApprover: "unknown phone"
        case .badSignature: "bad signature"
        case .wrongApprover: "wrong phone"
        }
    }

    private func settle(_ message: ApprovalVerdictMessage, failure: String?) {
        let outcome = table.settle(message, approvers: approvers, now: now())
        PhoneUnlockLog.logger.notice("settle: requestID=\(message.requestID.uuidString, privacy: .public) approverID=\(message.approverID.uuidString, privacy: .public) decision=\(String(describing: message.decision), privacy: .public) outcome=\(String(describing: outcome), privacy: .public)")
        let answer = PhoneAnswer(requestID: message.requestID, approverID: message.approverID)
        if case .rejected(.unknownRequest) = outcome {
            // No waiter is left to compose a text (the Mac withdrew the request, or another answer
            // settled it first), so the coordinator tells the phone itself.
            sendOutcome(answer, text: Self.noLongerWaitingText)
            return
        }
        remember(answer)
        if let waiter = unlockWaiters.removeValue(forKey: message.requestID) {
            timeouts.removeValue(forKey: message.requestID)?.cancel()
            stopReceiptTimers(message.requestID)
            switch outcome {
            case .approved:
                // `settle` verified the signature over exactly this response.
                waiter.resume(
                    returning: message.response.map { .approved(response: $0) } ?? .rejected(reason: "missing response")
                )
            case .denied:
                waiter.resume(returning: .denied(failure: failure))
            case .rejected(let reason):
                waiter.resume(returning: .rejected(reason: Self.describe(reason)))
            }
            return
        }
        guard let waiter = waiters.removeValue(forKey: message.requestID) else { return }
        timeouts.removeValue(forKey: message.requestID)?.cancel()
        stopReceiptTimers(message.requestID)
        switch outcome {
        case .approved:
            waiter.resume(returning: PhoneGrantReply(result: .verified, answer: answer))
        case .denied:
            waiter.resume(returning: PhoneGrantReply(result: .refused, answer: answer))
        case .rejected(let reason):
            waiter.resume(returning: PhoneGrantReply(result: .refused, answer: answer, rejection: Self.describe(reason)))
        }
    }

    // MARK: - The Mac's outcome to the phone

    private func remember(_ answer: PhoneAnswer) {
        answered.removeAll { $0.requestID == answer.requestID }
        answered.append(answer)
        if answered.count > Self.answeredMemory { answered.removeFirst(answered.count - Self.answeredMemory) }
    }

    /// The answer a phone gave to `requestID`, while the Mac still owes it an outcome; `nil` when
    /// no phone answered it (withdrawn, timed out) or its outcome was already sent.
    func answer(to requestID: UUID) -> PhoneAnswer? {
        answered.last { $0.requestID == requestID }
    }

    /// Tells the phone that gave `answer` what the Mac made of it, when the Mac rejected it or
    /// could not use it: `text` is the Mac's own text for that outcome, the one it shows (or logs)
    /// itself. Sent once per answer, only to the connections attached as that phone, as a `cancel`
    /// carrying `macMessage`; an older phone ignores it. Returns whether a frame went out.
    @discardableResult
    func reportOutcome(_ answer: PhoneAnswer, text: String) -> Bool {
        guard answered.contains(answer) else {
            PhoneUnlockLog.logger.notice("outcome: not sent, no answer awaits one, requestID=\(answer.requestID.uuidString, privacy: .public)")
            return false
        }
        answered.removeAll { $0 == answer }
        return sendOutcome(answer, text: text)
    }

    @discardableResult
    private func sendOutcome(_ answer: PhoneAnswer, text: String) -> Bool {
        guard let envelope = ApprovalEnvelope.macOutcome(requestID: answer.requestID, text: text) else {
            PhoneUnlockLog.logger.error("outcome: not sent, the text is empty, requestID=\(answer.requestID.uuidString, privacy: .public)")
            return false
        }
        let connections = attached.filter { $0.value == answer.approverID && openConnections.contains($0.key) }.map(\.key)
        guard !connections.isEmpty else {
            PhoneUnlockLog.logger.notice("outcome: not sent, the phone is not connected, requestID=\(answer.requestID.uuidString, privacy: .public) approverID=\(answer.approverID.uuidString, privacy: .public)")
            return false
        }
        for connection in connections { transport.send(envelope, to: connection) }
        PhoneUnlockLog.logger.notice("outcome: sent to approverID=\(answer.approverID.uuidString, privacy: .public) requestID=\(answer.requestID.uuidString, privacy: .public) text=\(envelope.macMessage ?? "", privacy: .public)")
        return true
    }

    /// The Mac's outcome for an answer to a request it no longer holds.
    static var noLongerWaitingText: String {
        "The Mac was no longer waiting for this request, so the answer was not used."
    }

    private func reconcileTransport() {
        let wanted = isEnabled && servesPhones
        if wanted, !transportRunning {
            transportRunning = true
            beginListenerActivity()
            transport.start(macID: macID, macName: macName, sessionKeys: sessionKeys)
        } else if !wanted, transportRunning {
            transportRunning = false
            endListenerActivity()
            transport.stop()
        }
    }

    /// Keeps the process out of App Nap while the listener is on, and still lets the machine
    /// idle-sleep.
    @ObservationIgnored private var listenerActivity: NSObjectProtocol?

    private func beginListenerActivity() {
        guard listenerActivity == nil else { return }
        listenerActivity = ProcessInfo.processInfo.beginActivity(
            options: .userInitiatedAllowingIdleSystemSleep, reason: "Gate425 phone-approval listener"
        )
        PhoneUnlockLog.logger.notice("activity: App Nap assertion taken")
    }

    private func endListenerActivity() {
        guard let activity = listenerActivity else { return }
        ProcessInfo.processInfo.endActivity(activity)
        listenerActivity = nil
        PhoneUnlockLog.logger.notice("activity: App Nap assertion released")
    }

    /// Goodbye on quit: closes
    /// every phone connection and stops the listeners so the phone sees an orderly close, not a
    /// reset. Returns whether there was anything to close; the caller then waits ~300 ms for the
    /// FIN to leave before it lets the process exit.
    func sayGoodbye() -> Bool {
        let had = !openConnections.isEmpty || transportRunning
        PhoneUnlockLog.logger.notice("quit: goodbye, closing \(self.openConnections.count) connection(s)")
        if pairingWindow != nil { closePairingWindow() }
        transportRunning = false
        endListenerActivity()
        transport.stop()
        return had
    }
}
