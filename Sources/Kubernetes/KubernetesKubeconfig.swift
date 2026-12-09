import Foundation

/// Why a kubeconfig was refused. The default is refusal: a field this build does not
/// accept is not stored.
enum KubernetesKubeconfigError: Error, Equatable, Sendable {
    case empty
    case malformed
    case missingContext
    case missingCluster
    case missingUser
    case exec
    case authProvider
    case basicAuth
    case bothMethods
    case incompleteClientCertificate
    case unexpectedAuth
    case insecureSkipTLSVerify
    case notHTTPS
    case invalidServer
    case missingCA
    case unreadableCA
}

/// The one context a kubeconfig import keeps: `current-context`'s cluster and user.
/// Other contexts are dropped and not inspected. The context's own `namespace` is kubectl's
/// default namespace, not the ServiceAccount namespace named at import, so it is not returned.
struct KubernetesKubeconfigImport: Sendable {
    let contextName: String
    let server: KubernetesHost
    /// PEM bytes of the cluster CA (one certificate, or a bundle).
    let caPEM: Data
    let user: UserMaterial

    enum UserMaterial: Sendable {
        case clientCertificate(certificatePEM: Data, keyPEM: SecretBytes)
        case bearer(SecretBytes)
    }
}

enum KubernetesKubeconfig {
    /// Context names for the Settings picker. Does not inspect user auth; a later
    /// `parse` still refuses exec / insecure / … for the chosen context.
    static func contexts(_ text: String) throws -> (current: String, names: [String]) {
        let root = try rootMap(text)
        guard let current = root["current-context"]?.scalar, !current.isEmpty else {
            throw KubernetesKubeconfigError.missingContext
        }
        guard let contexts = root["contexts"]?.sequence else { throw KubernetesKubeconfigError.malformed }
        try refuseDuplicateNames(contexts)
        var names: [String] = []
        for item in contexts {
            guard let name = item.map?["name"]?.scalar, !name.isEmpty else {
                throw KubernetesKubeconfigError.malformed
            }
            names.append(name)
        }
        guard names.contains(current) else { throw KubernetesKubeconfigError.missingContext }
        return (current, names)
    }

    /// `readFile` is called once for a `certificate-authority` path. The default reads that
    /// path as given. A thrown error becomes `unreadableCA` and the bytes are not stored.
    /// `contextName` overrides `current-context` when the owner picks another context.
    static func parse(
        _ text: String,
        contextName: String? = nil,
        readFile: (String) throws -> Data = { try Data(contentsOf: URL(fileURLWithPath: $0)) }
    ) throws -> KubernetesKubeconfigImport {
        let root = try rootMap(text)
        let resolvedName: String
        if let override = contextName?.trimmingCharacters(in: .whitespacesAndNewlines), !override.isEmpty {
            resolvedName = override
        } else if let current = root["current-context"]?.scalar, !current.isEmpty {
            resolvedName = current
        } else {
            throw KubernetesKubeconfigError.missingContext
        }
        guard let contexts = root["contexts"]?.sequence else { throw KubernetesKubeconfigError.malformed }
        try refuseDuplicateNames(contexts)
        guard let context = try namedEntry(contexts, name: resolvedName, nestedKey: "context") else {
            throw KubernetesKubeconfigError.missingContext
        }
        guard Set(context.keys).isSubset(of: ["cluster", "user", "namespace"]),
              let clusterName = context["cluster"]?.scalar, !clusterName.isEmpty,
              let userName = context["user"]?.scalar, !userName.isEmpty
        else { throw KubernetesKubeconfigError.malformed }
        guard let clusters = root["clusters"]?.sequence else { throw KubernetesKubeconfigError.missingCluster }
        try refuseDuplicateNames(clusters)
        guard let cluster = try namedEntry(clusters, name: clusterName, nestedKey: "cluster") else {
            throw KubernetesKubeconfigError.missingCluster
        }
        guard let users = root["users"]?.sequence else { throw KubernetesKubeconfigError.missingUser }
        try refuseDuplicateNames(users)
        guard let user = try namedEntry(users, name: userName, nestedKey: "user") else {
            throw KubernetesKubeconfigError.missingUser
        }
        let server = try serverURL(cluster)
        let ca = try caPEM(cluster, readFile: readFile)
        let material = try userMaterial(user)
        return KubernetesKubeconfigImport(
            contextName: resolvedName,
            server: server,
            caPEM: ca,
            user: material
        )
    }

    private static func rootMap(_ text: String) throws -> [String: KubeconfigYAML] {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw KubernetesKubeconfigError.empty }
        let rootValue = try KubeconfigYAML.parse(text)
        guard let root = rootValue.map else { throw KubernetesKubeconfigError.malformed }
        if let apiVersion = root["apiVersion"]?.scalar, apiVersion != "v1" {
            throw KubernetesKubeconfigError.malformed
        }
        if let kind = root["kind"]?.scalar, kind != "Config" {
            throw KubernetesKubeconfigError.malformed
        }
        let knownRoot: Set<String> = [
            "apiVersion", "kind", "current-context", "contexts", "clusters", "users", "preferences",
        ]
        guard Set(root.keys).isSubset(of: knownRoot) else { throw KubernetesKubeconfigError.malformed }
        return root
    }

    private static func serverURL(_ cluster: [String: KubeconfigYAML]) throws -> KubernetesHost {
        // Any value that is not an explicit false (`false` / `no` / `off`), including a
        // nested map, a number, or `yes`, is the insecure flag. Absence is allowed.
        if let skip = cluster["insecure-skip-tls-verify"] {
            guard let scalar = skip.scalar, isFalse(scalar) else {
                throw KubernetesKubeconfigError.insecureSkipTLSVerify
            }
        }
        let allowed: Set<String> = [
            "server", "certificate-authority-data", "certificate-authority", "insecure-skip-tls-verify",
        ]
        guard Set(cluster.keys).isSubset(of: allowed) else { throw KubernetesKubeconfigError.malformed }
        guard let raw = cluster["server"]?.scalar, !raw.isEmpty else {
            throw KubernetesKubeconfigError.invalidServer
        }
        try refuseControls(raw)
        do {
            return try KubernetesHost.parse(raw)
        } catch let error as KubernetesHost.ParseError {
            switch error {
            case .notHTTPS: throw KubernetesKubeconfigError.notHTTPS
            default: throw KubernetesKubeconfigError.invalidServer
            }
        } catch {
            throw KubernetesKubeconfigError.invalidServer
        }
    }

    private static func caPEM(
        _ cluster: [String: KubeconfigYAML],
        readFile: (String) throws -> Data
    ) throws -> Data {
        let inline = cluster["certificate-authority-data"]?.scalar
        let path = cluster["certificate-authority"]?.scalar
        switch (inline, path) {
        case (nil, nil):
            throw KubernetesKubeconfigError.missingCA
        case (.some, .some):
            throw KubernetesKubeconfigError.malformed
        case (let .some(encoded), nil):
            try refuseControls(encoded)
            guard let pem = decodeBase64(encoded), isPEM(pem) else { throw KubernetesKubeconfigError.malformed }
            _ = try KubernetesCertificatePEM.ders(in: pem, allowMany: true)
            return pem
        case (nil, let .some(path)):
            try refuseControls(path)
            let pem: Data
            do { pem = try readFile(path) } catch { throw KubernetesKubeconfigError.unreadableCA }
            guard isPEM(pem) else { throw KubernetesKubeconfigError.malformed }
            do { _ = try KubernetesCertificatePEM.ders(in: pem, allowMany: true) }
            catch { throw KubernetesKubeconfigError.malformed }
            return pem
        }
    }

    private static func userMaterial(_ user: [String: KubeconfigYAML]) throws -> KubernetesKubeconfigImport.UserMaterial {
        if user["exec"] != nil { throw KubernetesKubeconfigError.exec }
        if user["auth-provider"] != nil { throw KubernetesKubeconfigError.authProvider }
        if user["username"] != nil || user["password"] != nil { throw KubernetesKubeconfigError.basicAuth }
        let cert = user["client-certificate-data"]?.scalar
        let key = user["client-key-data"]?.scalar
        let token = user["token"]?.scalar
        let hasCert = cert != nil || key != nil
        let hasToken = token != nil
        if hasCert && hasToken { throw KubernetesKubeconfigError.bothMethods }
        if hasToken {
            guard Set(user.keys) == ["token"], let token, !token.isEmpty else {
                throw KubernetesKubeconfigError.unexpectedAuth
            }
            try refuseControls(token)
            var data = Data(token.utf8)
            return .bearer(SecretBytes.consuming(&data))
        }
        if hasCert {
            guard Set(user.keys) == ["client-certificate-data", "client-key-data"],
                  let cert, let key
            else { throw KubernetesKubeconfigError.incompleteClientCertificate }
            guard let certificatePEM = decodeBase64(cert), isPEM(certificatePEM),
                  let keyPEMData = decodeBase64(key), isPEM(keyPEMData)
            else { throw KubernetesKubeconfigError.malformed }
            do { _ = try KubernetesCertificatePEM.ders(in: certificatePEM, allowMany: false) }
            catch { throw KubernetesKubeconfigError.malformed }
            var keyCopy = keyPEMData
            let keyPEM = SecretBytes.consuming(&keyCopy)
            do {
                let parsed = try KubernetesPrivateKeyPEM.parse(keyPEM)
                parsed.wipe()
            } catch { throw KubernetesKubeconfigError.malformed }
            return .clientCertificate(certificatePEM: certificatePEM, keyPEM: keyPEM)
        }
        throw KubernetesKubeconfigError.unexpectedAuth
    }

    /// The same `name` twice in contexts, clusters, or users is a malformed file. The first
    /// match would hide the second, including a second user with a different credential.
    private static func refuseDuplicateNames(_ items: [KubeconfigYAML]) throws {
        var seen = Set<String>()
        for item in items {
            guard let name = item.map?["name"]?.scalar else { throw KubernetesKubeconfigError.malformed }
            guard seen.insert(name).inserted else { throw KubernetesKubeconfigError.malformed }
        }
    }

    /// Control characters in a scalar that becomes the token, the server, or the CA.
    /// A newline inside a base64 block is a control character and is refused; kubeconfig
    /// values this parser accepts are single-line.
    private static func refuseControls(_ value: String) throws {
        for scalar in value.unicodeScalars where scalar.properties.generalCategory == .control {
            throw KubernetesKubeconfigError.malformed
        }
    }

    private static func namedEntry(
        _ items: [KubeconfigYAML],
        name: String,
        nestedKey: String
    ) throws -> [String: KubeconfigYAML]? {
        for item in items {
            guard let map = item.map,
                  Set(map.keys).isSubset(of: ["name", nestedKey]),
                  let itemName = map["name"]?.scalar
            else { throw KubernetesKubeconfigError.malformed }
            if itemName == name {
                guard let nested = map[nestedKey]?.map else { throw KubernetesKubeconfigError.malformed }
                return nested
            }
        }
        return nil
    }

    private static func decodeBase64(_ scalar: String) -> Data? {
        let filtered = scalar.unicodeScalars.filter { !$0.properties.isWhitespace }
        return Data(base64Encoded: String(String.UnicodeScalarView(filtered)))
    }

    private static func isPEM(_ data: Data) -> Bool {
        guard let text = String(bytes: data, encoding: .utf8) else { return false }
        return text.contains("-----BEGIN ")
    }

    private static func isFalse(_ value: String) -> Bool {
        ["false", "no", "off"].contains(value.lowercased())
    }
}

/// Block-style YAML sufficient for a kubeconfig: mappings, sequences, plain and quoted
/// scalars, empty `{}` / `[]`, and `|` / `>` blocks. Non-empty flow collections, anchors
/// (`&`), aliases (`*`), tags (`!`) and tabs are refused. `#` starts a comment only at the
/// start of a line or after whitespace, and only outside quotes. Blank lines inside a block
/// scalar are dropped.
private enum KubeconfigYAML {
    case scalar(String)
    case map([String: KubeconfigYAML])
    case sequence([KubeconfigYAML])

    var scalar: String? { if case .scalar(let value) = self { return value }; return nil }
    var map: [String: KubeconfigYAML]? { if case .map(let value) = self { return value }; return nil }
    var sequence: [KubeconfigYAML]? { if case .sequence(let value) = self { return value }; return nil }

    static func parse(_ text: String) throws -> KubeconfigYAML {
        let parser = Parser(try tokenize(text))
        let value = try parser.parseNode(parser.lines[0].indent)
        guard parser.index == parser.lines.count else { throw KubernetesKubeconfigError.malformed }
        return value
    }

    private struct Line {
        let indent: Int
        let text: String
    }

    private static func tokenize(_ text: String) throws -> [Line] {
        var lines: [Line] = []
        var skippedStart = false
        for rawLine in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
            let raw = String(rawLine)
            if raw.contains("\t") { throw KubernetesKubeconfigError.malformed }
            let space: Unicode.Scalar = " "
            var indent = 0
            for scalar in raw.unicodeScalars {
                if scalar == space { indent += 1 } else { break }
            }
            let stripped = String(raw.dropFirst(indent))
            try refuseAnchorsAliasesAndTags(stripped)
            let body = stripComment(stripped)
            if body.isEmpty { continue }
            if body == "---" || body == "..." {
                if body == "---", !skippedStart, lines.isEmpty {
                    skippedStart = true
                    continue
                }
                throw KubernetesKubeconfigError.malformed
            }
            lines.append(Line(indent: indent, text: body))
        }
        guard !lines.isEmpty else { throw KubernetesKubeconfigError.empty }
        return lines
    }

    /// `&` / `*` / `!` outside quotes are an anchor, an alias, or a tag. Inside quotes they
    /// are scalar text. A comment is stripped only after this scan, so `&` in a comment is
    /// still refused: the comment marker is not an excuse for a node the parser does not model.
    private static func refuseAnchorsAliasesAndTags(_ line: String) throws {
        var single = false
        var double = false
        var escape = false
        for character in line {
            if escape {
                escape = false
                continue
            }
            if double, character == "\\" {
                escape = true
                continue
            }
            if character == "\"", !single {
                double.toggle()
                continue
            }
            if character == "'", !double {
                single.toggle()
                continue
            }
            if !single, !double, character == "&" || character == "*" || character == "!" {
                throw KubernetesKubeconfigError.malformed
            }
        }
    }

    private static func stripComment(_ line: String) -> String {
        var out = ""
        var single = false
        var double = false
        var escape = false
        for character in line {
            if escape {
                out.append(character)
                escape = false
                continue
            }
            if double, character == "\\" {
                out.append(character)
                escape = true
                continue
            }
            if character == "\"", !single {
                double.toggle()
                out.append(character)
                continue
            }
            if character == "'", !double {
                single.toggle()
                out.append(character)
                continue
            }
            // YAML: `#` starts a comment only at the beginning of a line or after whitespace.
            if character == "#", !single, !double, out.isEmpty || out.last?.isWhitespace == true {
                break
            }
            out.append(character)
        }
        return out.trimmingCharacters(in: .whitespaces)
    }

    private final class Parser {
        let lines: [Line]
        var index = 0
        init(_ lines: [Line]) { self.lines = lines }

        func parseNode(_ indent: Int) throws -> KubeconfigYAML {
            guard index < lines.count, lines[index].indent == indent else {
                throw KubernetesKubeconfigError.malformed
            }
            if isDash(lines[index].text) { return .sequence(try parseSequence(indent)) }
            return .map(try parseMap(indent, first: nil))
        }

        private func parseMap(_ keyIndent: Int, first: (String, String?)?) throws -> [String: KubeconfigYAML] {
            var pairs: [String: KubeconfigYAML] = [:]
            if let first {
                pairs[first.0] = try value(rest: first.1, keyIndent: keyIndent)
            }
            while index < lines.count, lines[index].indent == keyIndent, !isDash(lines[index].text) {
                let (key, rest) = try splitKey(lines[index].text)
                index += 1
                guard pairs[key] == nil else { throw KubernetesKubeconfigError.malformed }
                pairs[key] = try value(rest: rest, keyIndent: keyIndent)
            }
            return pairs
        }

        private func parseSequence(_ dashIndent: Int) throws -> [KubeconfigYAML] {
            var items: [KubeconfigYAML] = []
            while index < lines.count, lines[index].indent == dashIndent, isDash(lines[index].text) {
                let after = stripDash(lines[index].text)
                index += 1
                if after.isEmpty {
                    guard index < lines.count, lines[index].indent > dashIndent else {
                        items.append(.scalar(""))
                        continue
                    }
                    items.append(try parseNode(lines[index].indent))
                } else if let (key, rest) = try? splitKey(after), isPlainKey(key) {
                    items.append(.map(try parseMap(dashIndent + 2, first: (key, rest))))
                } else {
                    items.append(.scalar(try unquote(after)))
                }
            }
            guard !items.isEmpty else { throw KubernetesKubeconfigError.malformed }
            return items
        }

        private func value(rest: String?, keyIndent: Int) throws -> KubeconfigYAML {
            if let rest {
                let trimmed = rest.trimmingCharacters(in: .whitespaces)
                if !trimmed.isEmpty {
                    if isBlock(trimmed) { return try parseBlock(trimmed, parentIndent: keyIndent) }
                    if trimmed == "{}" { return .map([:]) }
                    if trimmed == "[]" { return .sequence([]) }
                    if trimmed.hasPrefix("{") || trimmed.hasPrefix("[") {
                        throw KubernetesKubeconfigError.malformed
                    }
                    return .scalar(try unquote(trimmed))
                }
            }
            guard index < lines.count else { return .scalar("") }
            let next = lines[index]
            if next.indent > keyIndent { return try parseNode(next.indent) }
            if isDash(next.text), next.indent >= keyIndent {
                return .sequence(try parseSequence(next.indent))
            }
            return .scalar("")
        }

        private func parseBlock(_ indicator: String, parentIndent: Int) throws -> KubeconfigYAML {
            guard ["|", "|-", "|+", ">", ">-", ">+"].contains(indicator) else {
                throw KubernetesKubeconfigError.malformed
            }
            var rows: [String] = []
            var contentIndent: Int?
            while index < lines.count, lines[index].indent > parentIndent {
                let line = lines[index]
                if contentIndent == nil { contentIndent = line.indent }
                guard let contentIndent, line.indent >= contentIndent else { break }
                rows.append(String(repeating: " ", count: line.indent - contentIndent) + line.text)
                index += 1
            }
            var text = rows.joined(separator: indicator.hasPrefix(">") ? " " : "\n")
            if !indicator.hasSuffix("-"), indicator.hasPrefix("|") { text += "\n" }
            return .scalar(text)
        }
    }
}

private func isDash(_ text: String) -> Bool {
    text == "-" || text.hasPrefix("- ")
}

private func stripDash(_ text: String) -> String {
    if text == "-" { return "" }
    return String(text.dropFirst(2)).trimmingCharacters(in: .whitespaces)
}

private func isPlainKey(_ key: String) -> Bool {
    guard let first = key.unicodeScalars.first else { return false }
    func ok(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar {
        case "A"..."Z", "a"..."z", "0"..."9", "-", "_": true
        default: false
        }
    }
    guard ok(first) else { return false }
    return key.unicodeScalars.allSatisfy(ok)
}

private func splitKey(_ text: String) throws -> (String, String?) {
    guard let colon = text.firstIndex(of: ":") else { throw KubernetesKubeconfigError.malformed }
    let key = text[..<colon].trimmingCharacters(in: .whitespaces)
    guard isPlainKey(key) else { throw KubernetesKubeconfigError.malformed }
    let rest = text[text.index(after: colon)...].trimmingCharacters(in: .whitespaces)
    if rest.isEmpty { return (key, nil) }
    return (key, rest)
}

private func isBlock(_ text: String) -> Bool {
    ["|", "|-", "|+", ">", ">-", ">+"].contains(text)
}

private func unquote(_ text: String) throws -> String {
    if text.hasPrefix("\""), text.hasSuffix("\""), text.count >= 2 {
        let body = text.dropFirst().dropLast()
        var out = ""
        var escape = false
        for character in body {
            if escape {
                switch character {
                case "n": out.append("\n")
                case "t": out.append("\t")
                case "\"": out.append("\"")
                case "\\": out.append("\\")
                default: throw KubernetesKubeconfigError.malformed
                }
                escape = false
                continue
            }
            if character == "\\" {
                escape = true
                continue
            }
            out.append(character)
        }
        if escape { throw KubernetesKubeconfigError.malformed }
        return out
    }
    if text.hasPrefix("'"), text.hasSuffix("'"), text.count >= 2 {
        return String(text.dropFirst().dropLast()).replacingOccurrences(of: "''", with: "'")
    }
    return text
}
