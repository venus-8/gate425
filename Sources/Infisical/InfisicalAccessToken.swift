import Foundation

/// Access token from Universal Auth login. `description` redacts the token value.
struct InfisicalAccessToken: Sendable, Equatable {
    let token: String
    let expiresAt: Date
    let issuedAt: Date

    func isExpired(at now: Date) -> Bool {
        now >= expiresAt
    }
}

extension InfisicalAccessToken: CustomStringConvertible, CustomDebugStringConvertible {
    var description: String {
        "InfisicalAccessToken(redacted, issuedAt: \(issuedAt.timeIntervalSince1970), "
            + "expiresAt: \(expiresAt.timeIntervalSince1970))"
    }

    var debugDescription: String { description }
}
