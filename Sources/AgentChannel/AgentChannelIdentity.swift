import Foundation

/// The fixed identities both ends of the agent channel authenticate against.
///
/// Compiled into BOTH the app and the embedded `gate425` tool, so the two sides can never disagree
/// about which group container holds the socket or what signature the other side must carry.
///
/// None of these values is derived at runtime from the running binary's own signature: a process
/// that reads "who am I" and then accepts any peer that looks the same would accept a copy of
/// itself re-signed by anyone. They are pinned here, to the same strings `Gate425/project.yml`
/// sets.
enum AgentChannelIdentity {
    /// Apple Team ID the app and `gate425` are signed with (`DEVELOPMENT_TEAM` in `project.yml`).
    static let teamID = "2ZZ7AW39AW"

    /// The App Group both binaries claim. Team-prefixed on purpose: on macOS 15+ a group
    /// container whose identifier is NOT prefixed with the Team ID is protected and raises a
    /// consent prompt outside the Mac App Store. The entitlement files spell the literal
    /// `2ZZ7AW39AW.app.gate425` (not `$(TeamIdentifierPrefix)…`) so an unsigned build does not
    /// drop the prefix. This string is that value.
    static let appGroupID = "\(teamID).app.gate425"

    /// Code-signing identifier of the signed app (`APP_BUNDLE_ID` in `project.yml`).
    static let appSigningIdentifier = "app.gate425"

    /// Code-signing identifier of the embedded CLI (its bundle id, from the Info.plist section
    /// embedded in the Mach-O). `project.yml` sets this for every configuration; unsigned builds
    /// do not override it, so there is no second CLI identifier.
    static let cliSigningIdentifier = "app.gate425.gate425"

    /// Requirement the app evaluates against a connecting client. See `requirement(for:)`.
    static let clientRequirement = requirement(for: cliSigningIdentifier)

    /// Requirement `gate425` evaluates against the process that owns the socket, before it sends a
    /// single byte. The signed app. See `requirement(for:)`.
    static let serverRequirement = requirement(for: appSigningIdentifier)

    /// A code-signing requirement pinning `identifier` to this team.
    ///
    /// Two accepted shapes, the same two Xcode puts in a designated requirement:
    /// - **Mac App Store**: Apple re-signs the binary, so the leaf is Apple's own certificate
    ///   (marker extension `1.2.840.113635.100.6.1.9`) and carries no team OU. Apple only signs an
    ///   identifier for the team that registered it, so the identifier is the pin there.
    /// - **Everything signed by us** (Apple Development, Apple Distribution, Developer ID): the
    ///   leaf OU is the Team ID. Without the OU clause any registered developer could sign a
    ///   binary called `app.gate425.gate425` and pass.
    ///
    /// `anchor apple generic` rejects ad-hoc and self-signed code, so an unsigned
    /// `CODE_SIGNING_ALLOWED=NO` build never authenticates — fail closed, by design.
    static func requirement(for identifier: String) -> String {
        "anchor apple generic and identifier \"\(identifier)\" and "
            + "(certificate leaf[field.1.2.840.113635.100.6.1.9] /* exists */ "
            + "or certificate leaf[subject.OU] = \"\(teamID)\")"
    }
}
