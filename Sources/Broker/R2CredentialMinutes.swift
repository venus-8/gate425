import Foundation

/// Persistent AWS/R2 credential lifetime. Seconds are canonical; minutes remain a transitional
/// projection for the broker path. Old UserDefaults minute values migrate on first read.
struct R2CredentialMinutes: Sendable, Equatable {
    static let defaultSeconds = 15 * 60
    static let defaultMinutes = 15
    static let secondsKey = "grants.r2TtlSeconds"
    static let minutesKey = "grants.r2TtlMinutes"
    static let userCeilingSeconds = 720 * 60
    static let userCeiling = 720

    static func forApproval(_ minutes: Int?) -> Int { minutes ?? defaultMinutes }

    static func storedSeconds(_ raw: Int, policyCeilingSeconds: Int) -> Int {
        let ceiling = max(1, min(userCeilingSeconds, max(policyCeilingSeconds, 1)))
        let value = raw > 0 ? raw : defaultSeconds
        return min(max(value, 1), ceiling)
    }

    static func loadSeconds(from defaults: UserDefaults, policyCeilingSeconds: Int) -> Int {
        let raw: Int
        if defaults.object(forKey: secondsKey) != nil {
            raw = defaults.integer(forKey: secondsKey)
        } else {
            raw = seconds(fromMinutes: defaults.integer(forKey: minutesKey))
        }
        return storedSeconds(raw, policyCeilingSeconds: policyCeilingSeconds)
    }

    static func saveSeconds(_ seconds: Int, to defaults: UserDefaults, policyCeilingSeconds: Int) {
        defaults.set(storedSeconds(seconds, policyCeilingSeconds: policyCeilingSeconds), forKey: secondsKey)
    }

    static func stored(_ raw: Int, policyCeiling: Int) -> Int {
        let (converted, overflow) = raw.multipliedReportingOverflow(by: 60)
        let seconds = storedSeconds(overflow ? Int.max : converted, policyCeilingSeconds: Self.seconds(fromMinutes: policyCeiling))
        return Self.roundedMinutes(seconds)
    }

    static func load(from defaults: UserDefaults, policyCeiling: Int) -> Int {
        roundedMinutes(loadSeconds(from: defaults, policyCeilingSeconds: seconds(fromMinutes: policyCeiling)))
    }

    static func save(_ minutes: Int, to defaults: UserDefaults, policyCeiling: Int) {
        saveSeconds(seconds(fromMinutes: minutes), to: defaults, policyCeilingSeconds: seconds(fromMinutes: policyCeiling))
    }

    private static func seconds(fromMinutes minutes: Int) -> Int {
        guard minutes > 0 else { return minutes }
        let (seconds, overflow) = minutes.multipliedReportingOverflow(by: 60)
        return overflow ? Int.max : seconds
    }

    private static func roundedMinutes(_ seconds: Int) -> Int {
        guard seconds > 0 else { return 0 }
        return seconds / 60 + (seconds % 60 == 0 ? 0 : 1)
    }
}
