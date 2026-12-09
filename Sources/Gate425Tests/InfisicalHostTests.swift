import Foundation
import Testing
@testable import Gate425

struct InfisicalHostTests {
    @Test(arguments: [
        ("https://app.infisical.com", "https://app.infisical.com"),
        ("https://app.infisical.com/", "https://app.infisical.com"),
        ("https://eu.infisical.com", "https://eu.infisical.com"),
        ("https://infisical.example.com:8443/prefix", "https://infisical.example.com:8443/prefix"),
        ("https://infisical.example.com:8443/prefix/", "https://infisical.example.com:8443/prefix"),
        ("  https://app.infisical.com/path  ", "https://app.infisical.com/path"),
    ])
    func acceptsValidHosts(raw: String, expected: String) throws {
        let host = try InfisicalHost.parse(raw)
        #expect(host.url.absoluteString == expected)
    }

    @Test(arguments: [
        ("http://app.infisical.com", InfisicalHost.ParseError.notHTTPS),
        ("https://app.infisical.com?x=1", InfisicalHost.ParseError.queryOrFragmentForbidden),
        ("https://app.infisical.com#frag", InfisicalHost.ParseError.queryOrFragmentForbidden),
        ("https://user:pass@app.infisical.com", InfisicalHost.ParseError.userInfoForbidden),
        ("https:///path", InfisicalHost.ParseError.missingHost),
        ("", InfisicalHost.ParseError.empty),
        ("   ", InfisicalHost.ParseError.empty),
        ("not-a-url", InfisicalHost.ParseError.notHTTPS),
    ])
    func refusesInvalidHosts(raw: String, error: InfisicalHost.ParseError) {
        #expect(throws: error) {
            _ = try InfisicalHost.parse(raw)
        }
    }

    @Test func buildsLoginAndRevokeURLsForCloud() throws {
        let host = try InfisicalHost.parse("https://app.infisical.com")
        #expect(host.loginURL.absoluteString == "https://app.infisical.com/api/v1/auth/universal-auth/login")
        #expect(host.revokeURL.absoluteString == "https://app.infisical.com/api/v1/auth/token/revoke")
    }

    @Test func buildsLoginAndRevokeURLsForSelfHostedPrefix() throws {
        let host = try InfisicalHost.parse("https://infisical.example.com:8443/gate/")
        #expect(host.url.absoluteString == "https://infisical.example.com:8443/gate")
        #expect(
            host.loginURL.absoluteString
                == "https://infisical.example.com:8443/gate/api/v1/auth/universal-auth/login"
        )
        #expect(
            host.revokeURL.absoluteString
                == "https://infisical.example.com:8443/gate/api/v1/auth/token/revoke"
        )
    }
}
