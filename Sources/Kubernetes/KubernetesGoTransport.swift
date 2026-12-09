import Foundation

/// Live Kubernetes HTTP. The bytes go through `gate425-k8s`, which speaks TLS with Go's
/// `crypto/tls` (the stack kubectl uses). Apple's URLSession, in the app sandbox, accepts
/// the server and then never sends the client certificate.
enum KubernetesGoTransport {
    static func data(
        credential: KubernetesCredential,
        method: String,
        url: URL,
        body: Data?
    ) async throws -> Data {
        guard let helper = helperURL() else {
            throw KubernetesProviderError.malformedResponse("kubernetes helper is not in the app")
        }
        guard let caPEM = credential.caPEM, let ca = String(data: caPEM, encoding: .utf8), !ca.isEmpty else {
            throw KubernetesProviderError.malformedResponse("credential CA is not PEM")
        }
        // The credential keeps its key. Wiping it here would blank the record before the
        // next call (namespace list, then service accounts) on the same import.
        let material = try clientMaterial(credential)
        var cert = ""
        var key = ""
        if let material {
            guard let text = String(data: material.certificatePEM, encoding: .utf8) else {
                throw KubernetesProviderError.malformedResponse("client certificate is not PEM")
            }
            cert = text
            key = try material.key.utf8String()
        }
        var bearer = ""
        if case .bearer(let token) = credential.master {
            bearer = try token.utf8String()
        }
        let payload = Request(
            method: method,
            url: url.absoluteString,
            body: body.flatMap { String(data: $0, encoding: .utf8) } ?? "",
            ca: ca,
            cert: cert,
            key: key,
            bearer: bearer
        )
        let request = try JSONEncoder().encode(payload)
        let result = try await Task.detached(priority: .userInitiated) {
            try run(helper: helper, request: request)
        }.value
        guard let http = HTTPURLResponse(
            url: url,
            statusCode: result.status,
            httpVersion: "HTTP/1.1",
            headerFields: nil
        ) else {
            throw KubernetesProviderError.malformedResponse("kubernetes helper status is not HTTP")
        }
        if (300..<400).contains(http.statusCode) {
            throw KubernetesProviderError.redirectRefused(status: http.statusCode)
        }
        guard (200..<300).contains(http.statusCode) else {
            throw KubernetesProviderError.upstream(status: http.statusCode, message: apiMessage(result.body))
        }
        return result.body
    }

    private static func helperURL() -> URL? {
        resolveHelperURL(
            environment: ProcessInfo.processInfo.environment,
            bundled: Bundle.main.url(forAuxiliaryExecutable: "gate425-k8s")
        )
    }

    /// Bundled `gate425-k8s` only. `GATE425_K8S_HELPER` is ignored in every build —
    /// stdin carries CA, cert, key, and bearer, so an override path is not trusted.
    static func resolveHelperURL(environment: [String: String], bundled: URL?) -> URL? {
        _ = environment
        return bundled
    }

    private static func run(helper: URL, request: Data) throws -> (status: Int, body: Data) {
        let process = Process()
        process.executableURL = helper
        let input = Pipe()
        let output = Pipe()
        let errors = Pipe()
        process.standardInput = input
        process.standardOutput = output
        process.standardError = errors
        // `request` shares its buffer with the caller (Data is copy-on-write). Wipe the
        // local copy after the helper has read it; a shared buffer is copied first.
        var bytes = request
        defer { SecretBytes.wipe(&bytes) }
        try process.run()
        input.fileHandleForWriting.write(bytes)
        try input.fileHandleForWriting.close()
        let stdout = output.fileHandleForReading.readDataToEndOfFile()
        _ = errors.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw KubernetesProviderError.malformedResponse("kubernetes helper failed")
        }
        let decoded = try JSONDecoder().decode(Response.self, from: stdout)
        return (decoded.status, Data(decoded.body.utf8))
    }

    private static func clientMaterial(
        _ credential: KubernetesCredential
    ) throws -> (certificatePEM: Data, key: SecretBytes)? {
        guard case .clientCertificate(let certificatePEM, let keyPEM) = credential.master else {
            return nil
        }
        return (certificatePEM, keyPEM)
    }

    /// API `message`, capped. Same bound as `KubernetesAPIClient`.
    private static func apiMessage(_ data: Data) -> String {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let message = object["message"] as? String
        else { return "" }
        if message.count <= 300 { return message }
        return String(message.prefix(300))
    }
}

private struct Request: Encodable {
    var method: String
    var url: String
    var body: String
    var ca: String
    var cert: String
    var key: String
    var bearer: String
}

private struct Response: Decodable {
    var status: Int
    var body: String
}

private extension SecretBytes {
    func utf8String() throws -> String {
        try withUnsafeBytes { raw in
            guard let text = String(bytes: raw, encoding: .utf8) else {
                throw KubernetesProviderError.malformedResponse("kubernetes secret is not UTF-8")
            }
            return text
        }
    }
}
