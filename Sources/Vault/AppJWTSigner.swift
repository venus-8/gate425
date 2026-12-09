import Foundation

/// GitHub App JWT: `{"alg":"RS256","typ":"JWT"}`, claims `iat = now − 60`, `exp = now + 540`,
/// `iss = "<appID>"`, base64url without padding, RS256 signature. Same values as
/// `claude-edu/github/lib.ts:67-77`.
///
/// The JSON is assembled by hand so the bytes are fixed (key order included). That is safe only
/// because `VaultConfig` admits ASCII digits alone as an App ID, so `iss` never needs escaping.
struct AppJWTSigner: Sendable {
    static let header = #"{"alg":"RS256","typ":"JWT"}"#
    /// Back-dated for clock drift between this Mac and GitHub.
    static let issuedAtSkew = 60
    /// GitHub caps `exp` at 10 minutes after `iat`; 540 s after now is 600 s after `iat`.
    static let lifetime = 540

    let appID: String
    let clock: @Sendable () -> Date

    init(appID: String, clock: @escaping @Sendable () -> Date) {
        self.appID = appID
        self.clock = clock
    }

    func claims(now: Int) -> String {
        #"{"iat":\#(now - Self.issuedAtSkew),"exp":\#(now + Self.lifetime),"iss":"\#(appID)"}"#
    }

    func sign(with key: VaultKey) throws -> String {
        let now = Int(clock().timeIntervalSince1970.rounded(.down))
        let signingInput = Self.base64URL(Data(Self.header.utf8)) + "." + Self.base64URL(Data(claims(now: now).utf8))
        let signature = try key.sign(Data(signingInput.utf8))
        return signingInput + "." + Self.base64URL(signature)
    }

    static func base64URL(_ data: Data) -> String {
        var text = data.base64EncodedString()
        text = text.replacingOccurrences(of: "+", with: "-")
        text = text.replacingOccurrences(of: "/", with: "_")
        while text.hasSuffix("=") { text.removeLast() }
        return text
    }
}
