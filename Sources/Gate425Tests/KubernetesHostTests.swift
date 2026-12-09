import Foundation
import Testing
@testable import Gate425

struct KubernetesHostTests {
    @Test func httpsHostPortAndPathPrefix() throws {
        let host = try KubernetesHost.parse("https://k8s.example:6443/prefix/")
        #expect(host.url.absoluteString == "https://k8s.example:6443/prefix")
        #expect(host.serverHost == "k8s.example:6443")
        #expect(host.displayString == "https://k8s.example:6443/prefix")
        let token = host.tokenURL(namespace: "agents", serviceAccount: "gate")
        #expect(
            token.absoluteString
                == "https://k8s.example:6443/prefix/api/v1/namespaces/agents/serviceaccounts/gate/token"
        )
    }

    @Test func hostWithoutPortOmitsPort() throws {
        let host = try KubernetesHost.parse("https://k8s.example")
        #expect(host.serverHost == "k8s.example")
        #expect(host.url.absoluteString == "https://k8s.example")
    }

    @Test func ipv6ServerHostKeepsBrackets() throws {
        let host = try KubernetesHost.parse("https://[::1]:6443")
        #expect(host.serverHost == "[::1]:6443")
    }

    @Test func refusesNonHTTPSUserInfoAndQuery() {
        #expect(throws: KubernetesHost.ParseError.notHTTPS) {
            try KubernetesHost.parse("http://k8s.example")
        }
        #expect(throws: KubernetesHost.ParseError.userInfoForbidden) {
            try KubernetesHost.parse("https://user:pass@k8s.example")
        }
        #expect(throws: KubernetesHost.ParseError.queryOrFragmentForbidden) {
            try KubernetesHost.parse("https://k8s.example/api?x=1")
        }
        #expect(throws: KubernetesHost.ParseError.queryOrFragmentForbidden) {
            try KubernetesHost.parse("https://k8s.example/api#frag")
        }
        #expect(throws: KubernetesHost.ParseError.empty) {
            try KubernetesHost.parse("   ")
        }
    }

    @Test func codableRoundTrip() throws {
        let host = try KubernetesHost.parse("https://k8s.example:6443/prefix/")
        let data = try JSONEncoder().encode(host)
        let restored = try JSONDecoder().decode(KubernetesHost.self, from: data)
        #expect(restored == host)
    }
}
