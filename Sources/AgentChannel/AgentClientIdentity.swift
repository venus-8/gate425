import Darwin
import Foundation

/// The AI client behind a `gate425` connection, as the app derives it from the verified peer's
/// parent-process chain.
///
/// Two connections share a grant only when their `key`s are equal. Equality and hashing are on
/// `key` alone; `displayName` and `detail` are for the approval sheet and the grant lists, and
/// may come from caller-chosen data (`argv[0]`), so nothing decides on them.
struct AgentClientIdentity: Sendable, Hashable {
    enum Kind: Sendable, Equatable {
        /// An executable inside an `.app` bundle; keyed by the outermost bundle.
        case application
        /// A plain executable outside any bundle; keyed by its path, with a `versions/<component>`
        /// or Homebrew `Cellar/<name>/<component>` component replaced by `*`.
        case executable
        /// A known AI agent CLI (`AgentClientClassifier.knownAgentCLIs`), native or run by
        /// an interpreter, the topmost one on the walk; keyed by its program path with no version
        /// (version directories `*`, the file name's version and platform suffix dropped) and no
        /// process instance, so everything it starts shares its grant.
        case agentCLI
        /// `node`, `python`… running a script; keyed by interpreter, script and process instance.
        /// The interpreter and script paths use the same version normalisation as `executable`.
        case interpreter
        /// `gate425` run in a terminal tab with no AI process in between; keyed by the tab.
        case terminal
        /// The chain could not be attributed; keyed by the `gate425` process itself.
        case unattributed
    }

    /// The grant key. Built only by `AgentClientClassifier` (or `unattributed`), from kernel
    /// facts about the processes, never from anything the agent sends over the wire.
    let key: String
    let kind: Kind
    /// Short name for people: the app bundle name, else `argv[0]`'s base name, else the
    /// executable's file name. Display only.
    let displayName: String
    /// Technical line under the name: the path, plus the script for an interpreter, or the
    /// `gate425` pid when unattributed. Display only, never localized (paths and numbers).
    let detail: String?

    init(key: String, kind: Kind, displayName: String, detail: String?) {
        self.key = key
        self.kind = kind
        self.displayName = displayName
        self.detail = detail
    }

    static func == (lhs: AgentClientIdentity, rhs: AgentClientIdentity) -> Bool { lhs.key == rhs.key }
    func hash(into hasher: inout Hasher) { hasher.combine(key) }

    /// The fail-safe identity: the `gate425` process itself. Nothing else ever has this key, so a
    /// grant issued to it reaches no other process. Used when the chain cannot be read or
    /// attributed, and as the default of `AgentPeer`.
    static func unattributed(pid: pid_t?, startTime: UInt64?) -> AgentClientIdentity {
        // Without a pid there is nothing to tie the identity to: a fresh UUID keeps it unique.
        let instance = pid.map { "\($0)@\(startTime.map(String.init) ?? "?")" } ?? UUID().uuidString
        return AgentClientIdentity(
            key: "unattributed:\(instance)",
            kind: .unattributed,
            displayName: "gate425",
            detail: pid.map { "pid \($0)" }
        )
    }
}
