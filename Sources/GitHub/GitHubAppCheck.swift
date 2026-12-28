import Foundation

/// What `GET /app` returns for the authenticated App.
struct GitHubAppInfo: Sendable, Equatable {
    let id: Int
    let name: String
    let slug: String
}

/// One row of `GET /app/installations`.
struct GitHubAppInstallation: Sendable, Equatable {
    let id: Int
    let accountLogin: String
}

/// One step of the Settings Check button.
enum GitHubAppCheckStep: String, Sendable, Equatable, CaseIterable {
    case unlock
    case jwt
    case getApp
    case installations
    case mint
    case revoke
}

/// Per-step outcome of a Check. `status` / `message` carry GitHub's HTTP status and `message`
/// when the step talks to GitHub; otherwise `message` is the owner-facing reason.
struct GitHubAppCheckStepResult: Sendable, Equatable {
    let step: GitHubAppCheckStep
    let ok: Bool
    let status: Int?
    let message: String?

    static func ok(_ step: GitHubAppCheckStep, message: String? = nil) -> Self {
        Self(step: step, ok: true, status: nil, message: message)
    }

    static func failed(_ step: GitHubAppCheckStep, status: Int? = nil, message: String) -> Self {
        Self(step: step, ok: false, status: status, message: message)
    }
}

/// Full Check report: every step tried, plus the App name and installation owners on success.
struct GitHubAppCheckReport: Sendable, Equatable {
    let steps: [GitHubAppCheckStepResult]
    let appName: String?
    let owners: [String]?
    /// Present once the Check has signed a JWT. Unlock and signing errors are transient UI feedback.
    var signingKey: GitHubAppSigningKey?
    /// The confirmation the Check asked for; words the unlock failure.
    var factor: VaultAtRestMode? = .biometric

    func isCurrent(in apps: [GitHubAppRecord]) -> Bool {
        guard let signingKey else { return true }
        return apps.contains(where: signingKey.matches)
    }

    var succeeded: Bool { steps.allSatisfy(\.ok) }

    /// One line for Settings: success names the App and owners; failure names the first failed step.
    var summaryLine: String {
        if succeeded, let appName, let owners {
            let ownersText = owners.joined(separator: ", ")
            return String(localized: "\(appName) works · installed on \(ownersText) · test token revoked")
        }
        if let failed = steps.first(where: { !$0.ok }) {
            let detail = failed.message ?? String(localized: "failed")
            let github = failed.status.map { String(localized: "GitHub HTTP \(String($0)): ") } ?? ""
            // step.rawValue is the Check step id (unlock / jwt / …), left as data.
            return "\(failed.step.rawValue): \(github)\(detail)\n\(Self.whatToDo(for: failed, factor: factor))"
        }
        return String(localized: "Check did not run.")
    }

    private static func whatToDo(for failed: GitHubAppCheckStepResult, factor: VaultAtRestMode?) -> String {
        switch failed.step {
        case .unlock:
            switch factor {
            case .biometric: return String(localized: "Approve with Touch ID.")
            case .password: return String(localized: "Approve with your Mac password.")
            case nil: return String(localized: "Turn on Allow password approval in Settings → Sources.")
            }
        case .jwt:
            return String(localized: "Import the App's private key again in Settings → GitHub Apps.")
        case .getApp:
            return String(localized: "Confirm the App ID matches the key's App on GitHub → Developer settings → GitHub Apps.")
        case .installations:
            return String(localized: "Install the App on at least one account or org on GitHub.")
        case .mint:
            return String(localized: "Check the App's installation permissions on GitHub (metadata: read is enough for Check).")
        case .revoke:
            return String(localized: "The test token was minted; revoke it on GitHub if it is still listed.")
        }
    }
}

/// Settings Check: Touch ID unlock → App JWT → `GET /app` → installations → mint a
/// `metadata: read` installation token → revoke it at once. The token is never cached, returned
/// or logged. After the check, keys leave memory when no live grant holds them.
enum GitHubAppCheck {
    static var checkTouchIDReason: String {
        String(localized: "Check GitHub App in gate425")
    }

    /// Runs the Check for `id`. `confirm` is the sheet of `factor` (import pattern); `hasLiveGrant`
    /// decides whether `vault.drop()` runs after the GitHub steps (keys stay while a grant lives).
    /// Returns nil when the App no longer has the signing key used for this Check.
    static func run(
        id: GitHubAppRecord.ID,
        vault: Vault,
        client: GitHubAPIClient,
        factor: VaultAtRestMode? = .biometric,
        confirm: @Sendable () async -> VaultAuthorization?,
        hasLiveGrant: @Sendable () async -> Bool
    ) async -> GitHubAppCheckReport? {
        let apps = await vault.apps()
        guard apps.contains(where: { $0.id == id }) else {
            return GitHubAppCheckReport(
                steps: [.failed(.unlock, message: String(localized: "No App with that id."))],
                appName: nil,
                owners: nil
            )
        }

        guard let authorization = await confirm() else {
            return GitHubAppCheckReport(
                steps: [.failed(.unlock, message: refusedMessage(factor))],
                appName: nil,
                owners: nil,
                factor: factor
            )
        }
        do {
            try await vault.load(authorization: authorization)
        } catch {
            return GitHubAppCheckReport(
                steps: [.failed(.unlock, message: ownerMessage(for: error, factor: factor))],
                appName: nil,
                owners: nil,
                factor: factor
            )
        }

        var report: GitHubAppCheckReport
        do {
            let (jwt, signingKey) = try await vault.checkJWT(for: id)
            report = await runGitHubSteps(jwt: jwt, appID: signingKey.appID, client: client)
            report.signingKey = signingKey
        } catch {
            report = GitHubAppCheckReport(
                steps: [.ok(.unlock), .failed(.jwt, message: ownerMessage(for: error))],
                appName: nil,
                owners: nil
            )
        }
        if await !hasLiveGrant() {
            await vault.drop()
        }
        return report.isCurrent(in: await vault.apps()) ? report : nil
    }

    private static func runGitHubSteps(
        jwt: String,
        appID: String,
        client: GitHubAPIClient
    ) async -> GitHubAppCheckReport {
        var steps: [GitHubAppCheckStepResult] = [.ok(.unlock), .ok(.jwt)]

        let appInfo: GitHubAppInfo
        do {
            appInfo = try await client.getApp(jwt: jwt)
            guard String(appInfo.id) == appID else {
                steps.append(.failed(
                    .getApp,
                    message: String(localized: "this key belongs to App \(String(appInfo.id))")
                ))
                return GitHubAppCheckReport(steps: steps, appName: appInfo.name, owners: nil)
            }
            steps.append(.ok(.getApp, message: appInfo.name))
        } catch let error as GitHubProviderError {
            steps.append(stepFailure(.getApp, error))
            return GitHubAppCheckReport(steps: steps, appName: nil, owners: nil)
        } catch {
            steps.append(.failed(.getApp, message: ownerMessage(for: error)))
            return GitHubAppCheckReport(steps: steps, appName: nil, owners: nil)
        }

        let installations: [GitHubAppInstallation]
        do {
            installations = try await client.listInstallations(jwt: jwt)
            guard let first = installations.first else {
                steps.append(.failed(.installations, message: String(localized: "not installed anywhere")))
                return GitHubAppCheckReport(steps: steps, appName: appInfo.name, owners: [])
            }
            steps.append(.ok(.installations, message: installations.map(\.accountLogin).joined(separator: ", ")))
            _ = first
        } catch let error as GitHubProviderError {
            steps.append(stepFailure(.installations, error))
            return GitHubAppCheckReport(steps: steps, appName: appInfo.name, owners: nil)
        } catch {
            steps.append(.failed(.installations, message: ownerMessage(for: error)))
            return GitHubAppCheckReport(steps: steps, appName: appInfo.name, owners: nil)
        }

        let owners = installations.map(\.accountLogin)
        let installationID = installations[0].id

        var mintedToken: String?
        do {
            let minted = try await client.createAccessToken(
                installationID: installationID,
                jwt: jwt,
                repositories: nil,
                permissions: ["metadata": "read"]
            )
            mintedToken = minted.token
            steps.append(.ok(.mint))
        } catch let error as GitHubProviderError {
            steps.append(stepFailure(.mint, error))
            return GitHubAppCheckReport(steps: steps, appName: appInfo.name, owners: owners)
        } catch {
            steps.append(.failed(.mint, message: ownerMessage(for: error)))
            return GitHubAppCheckReport(steps: steps, appName: appInfo.name, owners: owners)
        }

        // Never cached, never returned, never logged: revoke then forget the string.
        var token = mintedToken ?? ""
        mintedToken = nil
        defer { token = "" }
        do {
            try await client.revokeInstallationToken(token)
            token = ""
            steps.append(.ok(.revoke, message: String(localized: "test token revoked")))
        } catch let error as GitHubProviderError {
            token = ""
            steps.append(stepFailure(.revoke, error))
            return GitHubAppCheckReport(steps: steps, appName: appInfo.name, owners: owners)
        } catch {
            token = ""
            steps.append(.failed(.revoke, message: ownerMessage(for: error)))
            return GitHubAppCheckReport(steps: steps, appName: appInfo.name, owners: owners)
        }

        return GitHubAppCheckReport(steps: steps, appName: appInfo.name, owners: owners)
    }

    private static func stepFailure(_ step: GitHubAppCheckStep, _ error: GitHubProviderError) -> GitHubAppCheckStepResult {
        switch error {
        case .upstream(let status, let message):
            // GitHub's own `message` body is data; empty → localized HTTP status only.
            return .failed(
                step,
                status: status,
                message: message.isEmpty ? String(localized: "GitHub HTTP \(String(status))") : message
            )
        case .notInstalled(let owner, _):
            return .failed(
                step,
                status: 404,
                message: String(localized: "GitHub App is not installed on \(String(describing: owner))")
            )
        case .malformedResponse(let detail):
            return .failed(step, message: detail)
        case .grantEnded:
            return .failed(step, message: error.message)
        case .minimumRemainingLifetimeNotMet:
            return .failed(step, message: error.message)
        }
    }

    private static func refusedMessage(_ factor: VaultAtRestMode?) -> String {
        switch factor {
        case .biometric: String(localized: "Touch ID was refused or unavailable.")
        case .password: String(localized: "The password prompt was refused or unavailable.")
        case nil: String(localized: "Password approval is off.")
        }
    }

    private static func ownerMessage(for error: Error, factor: VaultAtRestMode? = .biometric) -> String {
        if let github = error as? GitHubProviderError {
            return github.message
        }
        switch error as? VaultError {
        case .cancelled: return refusedMessage(factor)
        case .authorizationRequired:
            return factor == .password
                ? String(localized: "Password authorization failed.")
                : String(localized: "Touch ID authorization failed.")
        case .notConfigured: return String(localized: "No key imported.")
        case .keyNotLoaded: return String(localized: "The key is not loaded.")
        case .noBiometry: return String(localized: "This Mac has no Touch ID.")
        case .keychain: return String(localized: "Keychain could not store or read the key.")
        case .signingFailed: return String(localized: "The key could not sign.")
        case .some(let other): return String(describing: other)
        case .none: return String(describing: error)
        }
    }
}
