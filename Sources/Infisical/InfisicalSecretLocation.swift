import Foundation

/// The upstream address of a secret. The caller's output name does not authorize access.
struct InfisicalSecretLocation: Codable, Hashable, Sendable {
    let projectID: String
    let environment: String
    let secretPath: String
    let secretName: String

    private enum CodingKeys: String, CodingKey {
        case projectID = "project_id"
        case environment
        case secretPath = "secret_path"
        case secretName = "secret_name"
    }

    private var fields: [String] { [projectID, environment, secretPath, secretName] }

    var isValid: Bool {
        let validFields = fields.allSatisfy {
            !$0.isEmpty && $0.count <= ValidatedInfisicalSecretsArguments.maxFieldCharacters
                && $0 == $0.trimmingCharacters(in: .whitespacesAndNewlines)
                && $0.unicodeScalars.allSatisfy { !CharacterSet.controlCharacters.contains($0) }
        }
        guard validFields,
              !secretName.contains("/"), !secretName.contains("\\"), !secretName.contains("%"),
              secretName != ".", secretName != "..",
              secretPath.hasPrefix("/"), !secretPath.contains("\\"), !secretPath.contains("%")
        else { return false }
        return secretPath == "/" || secretPath.dropFirst().split(separator: "/", omittingEmptySubsequences: false)
            .allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
    }

    /// String equality folds canonically equivalent Unicode spellings. Match the bytes sent
    /// to Infisical so distinct upstream identifiers cannot match the same rule.
    static func == (lhs: Self, rhs: Self) -> Bool {
        zip(lhs.fields, rhs.fields).allSatisfy { $0.0.utf8.elementsEqual($0.1.utf8) }
    }

    func hash(into hasher: inout Hasher) {
        for field in fields {
            hasher.combine(field.utf8.count)
            for byte in field.utf8 {
                hasher.combine(byte)
            }
        }
    }
}

extension InfisicalSecretRequestItem {
    var location: InfisicalSecretLocation {
        InfisicalSecretLocation(
            projectID: projectID,
            environment: environment,
            secretPath: secretPath,
            secretName: secretName
        )
    }
}
