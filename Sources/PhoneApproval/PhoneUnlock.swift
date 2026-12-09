import CryptoKit
import Foundation
import os
import Security

/// Diagnostics for the iPhone unlock path (never secrets, ids and counts only).
enum PhoneUnlockLog {
    static let logger = Logger(subsystem: "app.gate425", category: "phone-unlock")
}

/// Where the Mac keeps "unlock with iPhone" enrollments: one record
/// (database, phone). Nothing here opens a database without that phone's Face ID.
@MainActor
protocol PhoneUnlockEnrollmentStoring: AnyObject {
    func enrollments(databaseID: String) -> [PhoneUnlockEnrollment]
    /// Every record, for the 7-day expiry sweep.
    func allEnrollments() -> [PhoneUnlockEnrollment]
    /// The databases that have at least one record (counted against the limit).
    func enrolledDatabaseIDs() -> Set<String>
    /// `false` when it could not be persisted.
    func save(_ enrollment: PhoneUnlockEnrollment) -> Bool
    func delete(databaseID: String, approverID: UUID)
    func deleteAll(databaseID: String)
    func deleteAll(approverID: UUID)
}

/// Generic-password items in the data-protection keychain: this device only, never synced, and
/// no biometric ACL (the phone's Face ID is the gate). Same store and accessibility class as the
/// Touch ID and PIN items (`KeychainSecretStore`). Account = `<databaseID>|<approverID>`.
@MainActor
final class KeychainPhoneUnlockEnrollmentStore: PhoneUnlockEnrollmentStoring {
    static let service = "app.gate425.phone-unlock"

    init() {}

    private static func account(databaseID: String, approverID: UUID) -> String {
        "\(databaseID)|\(approverID.uuidString)"
    }

    private var serviceQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false
        ]
    }

    private func query(account: String) -> [String: Any] {
        var query = serviceQuery
        query[kSecAttrAccount as String] = account
        return query
    }

    /// Every account in the service, attributes only (no data, so no prompt and no legacy
    /// keychain restriction on returning data for many items).
    private func accounts() -> [String] {
        var query = serviceQuery
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let items = result as? [[String: Any]]
        else { return [] }
        return items.compactMap { $0[kSecAttrAccount as String] as? String }
    }

    func enrolledDatabaseIDs() -> Set<String> {
        Set(accounts().compactMap { $0.split(separator: "|", maxSplits: 1).first.map(String.init) })
    }

    func enrollments(databaseID: String) -> [PhoneUnlockEnrollment] {
        accounts().filter { $0.hasPrefix(databaseID + "|") }.compactMap { account in
            guard let enrollment = enrollment(account: account), enrollment.databaseID == databaseID
            else { return nil }
            return enrollment
        }
    }

    func allEnrollments() -> [PhoneUnlockEnrollment] {
        accounts().compactMap { enrollment(account: $0) }
    }

    private func enrollment(account: String) -> PhoneUnlockEnrollment? {
        var query = query(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data
        else { return nil }
        return try? JSONDecoder().decode(PhoneUnlockEnrollment.self, from: data)
    }

    func save(_ enrollment: PhoneUnlockEnrollment) -> Bool {
        guard let data = try? JSONEncoder().encode(enrollment) else { return false }
        let account = Self.account(databaseID: enrollment.databaseID, approverID: enrollment.approverID)
        // Update in place when the record exists, so a failed write never loses the old record;
        // add only when there is none.
        let update = SecItemUpdate(
            query(account: account) as CFDictionary, [kSecValueData as String: data] as CFDictionary
        )
        if update == errSecSuccess { return true }
        guard update == errSecItemNotFound else {
            PhoneUnlockLog.logger.error("keychain update failed: status=\(update)")
            return false
        }
        var add = query(account: account)
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        if status != errSecSuccess {
            PhoneUnlockLog.logger.error("keychain add failed: status=\(status)")
        }
        return status == errSecSuccess
    }

    func delete(databaseID: String, approverID: UUID) {
        SecItemDelete(query(account: Self.account(databaseID: databaseID, approverID: approverID)) as CFDictionary)
    }

    func deleteAll(databaseID: String) {
        for account in accounts() where account.hasPrefix(databaseID + "|") {
            SecItemDelete(query(account: account) as CFDictionary)
        }
    }

    func deleteAll(approverID: UUID) {
        for account in accounts() where account.hasSuffix("|" + approverID.uuidString) {
            SecItemDelete(query(account: account) as CFDictionary)
        }
    }
}

/// For tests and previews.
@MainActor
final class InMemoryPhoneUnlockEnrollmentStore: PhoneUnlockEnrollmentStoring {
    private(set) var all: [PhoneUnlockEnrollment] = []

    init() {}

    func enrolledDatabaseIDs() -> Set<String> { Set(all.map(\.databaseID)) }

    func allEnrollments() -> [PhoneUnlockEnrollment] { all }

    func enrollments(databaseID: String) -> [PhoneUnlockEnrollment] {
        all.filter { $0.databaseID == databaseID }
    }

    func save(_ enrollment: PhoneUnlockEnrollment) -> Bool {
        delete(databaseID: enrollment.databaseID, approverID: enrollment.approverID)
        all.append(enrollment)
        return true
    }

    func delete(databaseID: String, approverID: UUID) {
        all.removeAll { $0.databaseID == databaseID && $0.approverID == approverID }
    }

    func deleteAll(databaseID: String) { all.removeAll { $0.databaseID == databaseID } }

    func deleteAll(approverID: UUID) { all.removeAll { $0.approverID == approverID } }

}

/// Re-seals Mac iPhone-unlock records after a master-password change.
///
/// Each record holds the master password sealed to the phone's agreement public key, which is
/// stored on the record. The Mac can seal a new secret to that key with no phone and no Face ID
/// (`PhoneUnlockCrypto.enroll`). The phone's own Face ID secret for its copy of the database is
/// not here. A record that cannot be re-sealed is not left behind: every record for the database
/// is deleted, so none of them still opens with the old key.
///
/// `apply` reseals every record it is given and stamps `now` onto `createdAt`. It does not
/// decide expiry: a `now` earlier than `createdAt` is a test's re-seal stamp, and treating that
/// as a lapse would delete a fresh record. The password-change caller deletes records past 7
/// days before calling it.
enum PhoneUnlockSecretUpdate {
    static func resealed(
        _ existing: [PhoneUnlockEnrollment],
        secret: SecureBytes,
        now: Date
    ) -> [PhoneUnlockEnrollment]? {
        var updated: [PhoneUnlockEnrollment] = []
        updated.reserveCapacity(existing.count)
        for enrollment in existing {
            guard let sealed = try? secret.withUnsafeBytes({ bytes in
                try PhoneUnlockCrypto.enroll(
                    secret: bytes,
                    databaseID: enrollment.databaseID,
                    approverID: enrollment.approverID,
                    phoneAgreementPublicKey: enrollment.phoneAgreementPublicKey,
                    now: now
                )
            }) else { return nil }
            updated.append(sealed)
        }
        return updated
    }

    @MainActor
    static func apply(
        secret: SecureBytes,
        databaseID: String,
        store: any PhoneUnlockEnrollmentStoring,
        now: Date
    ) -> UnlockSecretDisposition {
        let existing = store.enrollments(databaseID: databaseID)
        guard !existing.isEmpty else { return .absent }
        guard let updated = resealed(existing, secret: secret, now: now) else {
            store.deleteAll(databaseID: databaseID)
            return .removed
        }
        for item in updated {
            guard store.save(item) else {
                store.deleteAll(databaseID: databaseID)
                return .removed
            }
        }
        return .replaced
    }
}

/// What the unlock screen can offer for one database.
enum PhoneUnlockAvailability: Equatable {
    /// The per-Mac switch is off, or no phone is paired: nothing can work yet (red).
    case notPaired
    /// Paired, but this database was never allowed to unlock it from the phone (per-database permission): the unlock screen shows no button for it.
    case notEnrolled
    /// Enrolled, but every enrolled phone was re-paired or removed: its key no longer matches.
    case needsRepair(deviceName: String)
    /// Enrolled, and the phone is paired, but not connected right now.
    case notConnected(deviceName: String)
    case ready(approverID: UUID, deviceName: String)
}

enum PhoneUnlockResult: Equatable {
    case unlocked(SecureBytes)
    /// The person said no on the phone, or cancelled on the Mac. Not an error.
    case denied
    /// The phone reported its keys are gone (Face ID re-enrolled). Unsigned, so nothing deleted.
    case keyInvalidated(deviceName: String)
    /// The enrolled phone signed, and the KEK it released does not open the record: the record
    /// can never work again and was deleted.
    case staleEnrollmentRemoved(deviceName: String)
    /// No answer that counts (timeout, forged, malformed). Nothing deleted. `reason` is a short
    /// string for the unlock screen ("bad signature", "timeout", ...), never key material.
    case failed(reason: String)
    case unavailable
    /// The phone never confirmed it put the request on screen within the delivery
    /// window (5 s), so the request was withdrawn.
    case notDelivered
    /// The request was on the phone's screen but not answered within the Face ID
    /// window (60 s), so it was withdrawn on both sides.
    case expired
}

/// An iPhone unlock's end with the phone answer behind it: `answer` is set when a phone
/// answered and the Mac may still owe it an outcome (the record did not open, the answer was
/// rejected, or the released secret will not open the database), `nil` otherwise.
struct PhoneUnlockReply: Equatable {
    var result: PhoneUnlockResult
    var answer: PhoneAnswer? = nil
}

enum PhoneUnlockUnavailableReason: Equatable {
    case noPhonePaired
    case pairedPhonesCannotUnlock
}

enum PhoneUnlockEnrollResult: Equatable {
    case enrolled(count: Int)
    /// No paired phone has a key-agreement key (paired before unlock existed, or none paired).
    case noCapablePhone
    /// Another database would exceed `ApprovalPairing.maximumPhoneUnlockDatabases`.
    case limitReached(maximum: Int)
    case failed
}

extension PhoneApprovalCoordinator {
    /// Paired phones that can hold an unlock enrollment. A phone paired before has no trust
    /// key and can never connect again, so it gets no new enrollment.
    var unlockCapableApprovers: [PairedApprover] {
        approvers.filter { $0.agreementPublicKeyX963 != nil && !$0.needsRepairing }
    }

    /// Why no phone can hold an unlock enrollment, for the Settings footnote: no phone
    /// paired at all, or phones paired that cannot (an old pairing without a key). `nil` when one can.
    var unlockUnavailableReason: PhoneUnlockUnavailableReason? {
        guard unlockCapableApprovers.isEmpty else { return nil }
        return approvers.isEmpty ? .noPhonePaired : .pairedPhonesCannotUnlock
    }

    /// Seals `secret` (the master password, exactly what Touch ID stores) for every capable paired
    /// phone, replacing this database's earlier enrollments. The phones need not be online.
    func enrollUnlock(secret: SecureBytes, databaseID: String) -> PhoneUnlockEnrollResult {
        let capable = unlockCapableApprovers
        guard !capable.isEmpty else {
            PhoneUnlockLog.logger.notice("enroll: no capable phone, databaseID=\(databaseID, privacy: .public)")
            return .noCapablePhone
        }
        // A database that is already enrolled is re-sealed in place and never counts twice.
        let enrolled = unlockStore.enrolledDatabaseIDs()
        if !enrolled.contains(databaseID), enrolled.count >= ApprovalPairing.maximumPhoneUnlockDatabases {
            PhoneUnlockLog.logger.notice("enroll: refused, limit reached enrolled=\(enrolled.count) maximum=\(ApprovalPairing.maximumPhoneUnlockDatabases) databaseID=\(databaseID, privacy: .public)")
            return .limitReached(maximum: ApprovalPairing.maximumPhoneUnlockDatabases)
        }
        unlockStore.deleteAll(databaseID: databaseID)
        var count = 0
        for approver in capable {
            guard let key = approver.agreementPublicKeyX963,
                  let enrollment = try? secret.withUnsafeBytes({ bytes in
                      try PhoneUnlockCrypto.enroll(
                          secret: bytes, databaseID: databaseID, approverID: approver.approverID,
                          phoneAgreementPublicKey: key, now: now()
                      )
                  }),
                  unlockStore.save(enrollment)
            else { continue }
            count += 1
        }
        guard count > 0 else {
            unlockStore.deleteAll(databaseID: databaseID)
            PhoneUnlockLog.logger.error("enroll: failed, databaseID=\(databaseID, privacy: .public)")
            return .failed
        }
        unlockUsage.remove(forKey: UnlockSecretExpiry.lapsedKey(databaseID: databaseID))
        PhoneUnlockLog.logger.notice("enroll: enrolled count=\(count) databaseID=\(databaseID, privacy: .public)")
        // A phone that asked for the list sees the database appear (while it is locked).
        return .enrolled(count: count)
    }

    func disableUnlock(databaseID: String) {
        unlockStore.deleteAll(databaseID: databaseID)
    }

    /// After a master-password change. Re-seals this database's records to `secret`,
    /// or deletes them when they cannot be re-sealed. A record unused for 7 days is deleted first
    /// and not re-sealed: the re-seal stamps `createdAt` to now, which would start
    /// the 7 days over. Does nothing when this database has none left and none just expired.
    func updateUnlockSecretAfterMasterPasswordChange(_ secret: SecureBytes, databaseID: String) -> UnlockSecretDisposition {
        let expired = expireStaleUnlockEnrollments(databaseID: databaseID)
        let result = PhoneUnlockSecretUpdate.apply(
            secret: secret, databaseID: databaseID, store: unlockStore, now: now()
        )
        if result == .absent {
            guard expired.contains(databaseID) else { return result }
            return .removed
        }
        unlockUsage.remove(forKey: UnlockSecretExpiry.lapsedKey(databaseID: databaseID))
        return result
    }

    /// The enrollments for one database that are still within their 7 days. Expired
    /// ones are deleted first, so the unlock screen never offers a record that lapsed.
    func currentUnlockEnrollments(databaseID: String) -> [PhoneUnlockEnrollment] {
        expireStaleUnlockEnrollments(databaseID: databaseID)
        return unlockStore.enrollments(databaseID: databaseID)
    }

    /// Deletes every record unused for 7 days (`createdAt` is the enrolment time, re-stamped by the
    /// re-seal after each successful unlock), optionally only for one database. A database left with
    /// no record at all gets the "lapsed" marker the unlock screen explains; one phone expiring
    /// while another is still current does not, and the next typed unlock re-enrols the missing
    /// phone through `enrollUnlockIfNeeded`. Returns the databases that lost their last record.
    @discardableResult
    func expireStaleUnlockEnrollments(databaseID: String? = nil) -> Set<String> {
        let current = now()
        var touched = Set<String>()
        for record in unlockStore.allEnrollments()
        where databaseID == nil || record.databaseID == databaseID {
            guard UnlockSecretExpiry.isExpired(databaseID: record.databaseID, lastUsed: record.createdAt, now: current) else { continue }
            unlockStore.delete(databaseID: record.databaseID, approverID: record.approverID)
            touched.insert(record.databaseID)
        }
        var lapsed = Set<String>()
        for id in touched where unlockStore.enrollments(databaseID: id).isEmpty {
            unlockUsage.set(current, forKey: UnlockSecretExpiry.lapsedKey(databaseID: id))
            lapsed.insert(id)
            UnlockSecretExpiryLog.logger.notice("iphone: unlock record expired after 7 days without use, databaseID=\(id, privacy: .public)")
        }
        return lapsed
    }

    /// Called after every successful MASTER-PASSWORD unlock. A TOP-UP only: the person sets a
    /// database up explicitly (the "Open with iPhone" tick, which calls ``enrollUnlock``).
    /// Returns `nil` when the database has NO enrollment at all (the explicit tick is required),
    /// when no capable phone is paired, or when every capable paired phone already holds a record
    /// for its current key. Otherwise (a phone paired after the database was set up, or re-paired
    /// with a new key) it re-enrolls so that phone gets its record. Does not look at the switch:
    /// a database that was set up stays set up.
    @discardableResult
    func enrollUnlockIfNeeded(secret: SecureBytes, databaseID: String) -> PhoneUnlockEnrollResult? {
        guard !unlockCapableApprovers.isEmpty else { return nil }
        let existing = unlockStore.enrollments(databaseID: databaseID)
        guard !existing.isEmpty else { return nil }
        let covered = phonesNotSetUp(enrollments: existing).isEmpty
        guard !covered else { return nil }
        return enrollUnlock(secret: secret, databaseID: databaseID)
    }

    /// Capable paired phones with no record (for their current key) among `enrollments`, so the
    /// unlock screen can name them.
    func phonesNotSetUp(enrollments: [PhoneUnlockEnrollment]) -> [PairedApprover] {
        unlockCapableApprovers.filter { approver in
            !enrollments.contains {
                $0.approverID == approver.approverID && $0.phoneAgreementPublicKey == approver.agreementPublicKeyX963
            }
        }
    }

    /// Pure over its inputs plus the observed pairing state, so a view can call it per render
    /// with enrollments it cached (reading them is a keychain query).
    func unlockAvailability(enrollments: [PhoneUnlockEnrollment]) -> PhoneUnlockAvailability {
        guard isEnabled, !approvers.isEmpty else { return .notPaired }
        guard !enrollments.isEmpty else { return .notEnrolled }
        let usable = enrollments.compactMap { enrollment -> PairedApprover? in
            approvers.first {
                $0.approverID == enrollment.approverID
                    && $0.agreementPublicKeyX963 == enrollment.phoneAgreementPublicKey
                    && !$0.needsRepairing
            }
        }
        guard let first = usable.first else {
            let name = approvers.first { $0.approverID == enrollments[0].approverID }?.deviceName ?? "iPhone"
            return .needsRepair(deviceName: name)
        }
        if let connected = usable.first(where: { isConnected($0.approverID) }) {
            return .ready(approverID: connected.approverID, deviceName: connected.deviceName)
        }
        return .notConnected(deviceName: first.deviceName)
    }

    /// Every paired, connected phone that holds a usable record among `enrollments`, in pairing
    /// order, each with its own record.
    func connectedEnrolledPhones(enrollments: [PhoneUnlockEnrollment]) -> [(approver: PairedApprover, enrollment: PhoneUnlockEnrollment)] {
        approvers.compactMap { approver in
            guard isConnected(approver.approverID),
                  let enrollment = enrollments.first(where: {
                      $0.approverID == approver.approverID && $0.phoneAgreementPublicKey == approver.agreementPublicKeyX963
                  })
            else { return nil }
            return (approver, enrollment)
        }
    }

    /// The whole Mac side of an iPhone unlock. One request goes to EVERY connected paired phone
    /// that holds a record for the database (each with its own fresh response key `R`, request id
    /// and record), like a 2FA prompt on every device. The first valid approve wins: the other
    /// requests are withdrawn (a `cancel` frame goes to those phones). A deny from one phone does
    /// not end the wait; all denied, the timeout, or ``cancelUnlocks()`` does. On success the
    /// winning record is re-sealed under a fresh `E` and salt, so a KEK captured from one unlock
    /// opens nothing afterwards.
    ///
    /// `requester` and `reason` (an agent-initiated unlock) are displayed by the phone;
    /// they are inside the canonical bytes, so the signature and binding code cover
    /// them.
    ///
    /// `onCode` is called once per phone with `(deviceName, bindingCode)`; the person compares the
    /// code on the phone they pick ("17e-test: ABC-DEF").
    func unlockWithPhone(
        databaseID: String,
        databaseName: String,
        enrollments: [PhoneUnlockEnrollment],
        requester: String? = nil,
        reason: String? = nil,
        onCode: @escaping @MainActor (_ deviceName: String, _ code: String) -> Void
    ) async -> PhoneUnlockResult {
        await unlockWithPhoneReply(
            databaseID: databaseID, databaseName: databaseName, enrollments: enrollments,
            requester: requester, reason: reason, onCode: onCode
        ).result
    }

    /// As ``unlockWithPhone(databaseID:databaseName:enrollments:requester:reason:onCode:)``, plus
    /// the phone answer behind the result, so the caller can send that phone the
    /// Mac's own text when the answer was rejected or the released secret could not be used.
    func unlockWithPhoneReply(
        databaseID: String,
        databaseName: String,
        enrollments: [PhoneUnlockEnrollment],
        requester: String? = nil,
        reason: String? = nil,
        onlyApprover: UUID? = nil,
        onRequest: (@MainActor (UUID) -> Void)? = nil,
        onCode: @escaping @MainActor (_ deviceName: String, _ code: String) -> Void
    ) async -> PhoneUnlockReply {
        // The caller's list may be a screen's cached copy: a record that lapsed meanwhile (issue
        // ) is deleted and not used.
        expireStaleUnlockEnrollments(databaseID: databaseID)
        let current = now()
        let enrollments = enrollments.filter {
            !UnlockSecretExpiry.isExpired(databaseID: $0.databaseID, lastUsed: $0.createdAt, now: current)
        }
        guard case .ready = unlockAvailability(enrollments: enrollments) else { return PhoneUnlockReply(result: .unavailable) }
        struct Attempt {
            let approver: PairedApprover
            let enrollment: PhoneUnlockEnrollment
            let responseKey: P256.KeyAgreement.PrivateKey
            let request: UnlockRequest
        }
        // A phone-initiated unlock goes to the phone that asked, never to the others.
        let phones = connectedEnrolledPhones(enrollments: enrollments).filter {
            onlyApprover == nil || $0.approver.approverID == onlyApprover
        }
        let attempts = phones.map { phone -> Attempt in
            let responseKey = P256.KeyAgreement.PrivateKey()
            let request = UnlockRequest.make(
                macID: macID,
                databaseName: databaseName,
                requester: requester ?? "",
                reason: reason ?? "",
                databaseID: databaseID,
                approverID: phone.approver.approverID,
                enrollmentPublicKey: phone.enrollment.enrollmentPublicKey,
                salt: phone.enrollment.salt,
                responsePublicKey: responseKey.publicKey.x963Representation,
                now: current,
                window: requestWindow
            )
            return Attempt(approver: phone.approver, enrollment: phone.enrollment, responseKey: responseKey, request: request)
        }
        guard !attempts.isEmpty else { return PhoneUnlockReply(result: .unavailable) }
        PhoneUnlockLog.logger.notice("unlock: sending to \(attempts.count) phone(s), databaseID=\(databaseID, privacy: .public) onlyApprover=\(onlyApprover?.uuidString ?? "none", privacy: .public)")

        var winner: (index: Int, response: Data, canonical: Data)?
        var verdicts: [Int: UnlockVerdict] = [:]
        // One request per phone, answered through a stream so the first valid approve can
        // withdraw the rest while the others are still waiting.
        let (stream, results) = AsyncStream.makeStream(of: (Int, UnlockVerdict, Data).self)
        for (index, attempt) in attempts.enumerated() {
            let request = attempt.request
            let name = attempt.approver.deviceName
            Task { @MainActor in
                // Each request id goes to the caller once it is out, so a
                // cancelled caller withdraws exactly its own requests.
                let (verdict, canonical) = await self.sendUnlock(request, onRequest: onRequest) { code in onCode(name, code) }
                results.yield((index, verdict, canonical))
            }
        }
        var remaining = attempts.count
        for await (index, verdict, canonical) in stream {
            verdicts[index] = verdict
            PhoneUnlockLog.logger.notice("unlock: verdict from approverID=\(attempts[index].approver.approverID.uuidString, privacy: .public) \(Self.describe(verdict), privacy: .public)")
            if winner == nil, case .approved(let response) = verdict {
                winner = (index, response, canonical)
                for other in attempts.indices where other != index {
                    withdraw(attempts[other].request.requestID)
                }
            }
            remaining -= 1
            if remaining == 0 { results.finish() }
        }

        guard let winner else {
            let all = verdicts.values
            let denials = all.compactMap { verdict -> String?? in
                if case .denied(let failure) = verdict { return .some(failure) }
                return nil
            }
            if !denials.isEmpty {
                let everyKeyInvalidated = denials.count == attempts.count
                    && denials.allSatisfy { $0 == ApprovalPairing.failureKeyInvalidated }
                PhoneUnlockLog.logger.notice("unlock: denied by \(denials.count) of \(attempts.count) phone(s)")
                return PhoneUnlockReply(
                    result: everyKeyInvalidated ? .keyInvalidated(deviceName: attempts[0].approver.deviceName) : .denied
                )
            }
            for (index, verdict) in verdicts.sorted(by: { $0.key < $1.key }) {
                guard case .rejected(let reason) = verdict else { continue }
                // A phone's answer the Mac's check refused carries an answer; a withdrawal
                // ("cancelled", "timeout") does not, since no phone answered.
                let answer = self.answer(to: attempts[index].request.requestID)
                PhoneUnlockLog.logger.error("unlock: rejected, reason=\(reason, privacy: .public) answered=\(answer != nil)")
                return PhoneUnlockReply(result: .failed(reason: reason), answer: answer)
            }
            if all.contains(.expired) {
                PhoneUnlockLog.logger.notice("unlock: expired")
                return PhoneUnlockReply(result: .expired)
            }
            if all.contains(.notDelivered) {
                PhoneUnlockLog.logger.notice("unlock: not delivered")
                return PhoneUnlockReply(result: .notDelivered)
            }
            PhoneUnlockLog.logger.notice("unlock: unavailable")
            return PhoneUnlockReply(result: .unavailable)
        }

        let attempt = attempts[winner.index]
        let approverID = attempt.approver.approverID
        let deviceName = attempt.approver.deviceName
        let answer = self.answer(to: attempt.request.requestID)
        // The signature over this response verified, so whatever happens next is the phone's own
        // answer, not something swapped on the wire.
        guard let kek = try? PhoneUnlockCrypto.openResponse(
            winner.response, canonical: winner.canonical, responseKey: attempt.responseKey
        ) else {
            PhoneUnlockLog.logger.error("unlock: failed, reason=response could not be decrypted")
            return PhoneUnlockReply(result: .failed(reason: "response could not be decrypted"), answer: answer)
        }
        guard var secret = try? PhoneUnlockCrypto.openSecret(attempt.enrollment, kek: kek) else {
            unlockStore.delete(databaseID: databaseID, approverID: approverID)
            PhoneUnlockLog.logger.error("unlock: stale enrollment removed, databaseID=\(databaseID, privacy: .public)")
            return PhoneUnlockReply(result: .staleEnrollmentRemoved(deviceName: deviceName), answer: answer)
        }
        PhoneUnlockLog.logger.notice("unlock: record opened, databaseID=\(databaseID, privacy: .public)")
        // Into `SecureBytes` at once, and the plaintext `Data` zeroed.
        let bytes = SecureBytes(secret)
        secret.wipe()
        if let rotated = try? bytes.withUnsafeBytes({ raw in
            try PhoneUnlockCrypto.enroll(
                secret: raw, databaseID: databaseID, approverID: approverID,
                // `createdAt` of the re-sealed record is the unlock time: it is what restarts the
                // 7-day expiry.
                phoneAgreementPublicKey: attempt.enrollment.phoneAgreementPublicKey, now: now()
            )
        }) {
            let saved = unlockStore.save(rotated)
            PhoneUnlockLog.logger.notice("unlock: rotation save ok=\(saved) databaseID=\(databaseID, privacy: .public)")
        }
        PhoneUnlockLog.logger.notice("unlock: unlocked databaseID=\(databaseID, privacy: .public)")
        return PhoneUnlockReply(result: .unlocked(bytes), answer: answer)
    }

    private static func describe(_ verdict: PhoneApprovalCoordinator.UnlockVerdict) -> String {
        switch verdict {
        case .approved: "approved"
        case .denied(let failure): "denied failure=\(failure ?? "none")"
        case .rejected(let reason): "rejected reason=\(reason)"
        case .unavailable: "unavailable"
        case .notDelivered: "notDelivered"
        case .expired: "expired"
        }
    }
}
