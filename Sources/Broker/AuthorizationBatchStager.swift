import Foundation

enum AuthorizationBatchStager {
    static func stage<Target, Credential>(
        _ targets: [Target],
        load: (Target) throws -> Credential,
        matches: (Target, Credential) -> Bool,
        discard: (Credential) -> Void
    ) throws -> [Credential] {
        var staged: [Credential] = []
        do {
            for target in targets {
                let credential = try load(target)
                guard matches(target, credential) else {
                    discard(credential)
                    throw AuthorizationBatchStagingError.mismatch
                }
                staged.append(credential)
            }
            return staged
        } catch {
            staged.forEach(discard)
            throw error
        }
    }
}

enum AuthorizationBatchStagingError: Error, Equatable {
    case mismatch
}
