import Foundation

/// Adapts the app-level grant-lifetime contract between paired Gate425 versions.
/// The authenticated catalog is the capability signal; transport protocol versions stay fixed.
enum RelayDurationCompatibility {
    static func supportsSeconds(_ catalog: AgentJSON) -> Bool {
        guard case .object(let object) = catalog else { return false }
        return object["ttl_seconds"] != nil || object["elevation_ttl_seconds"] != nil
    }

    static func normalizedCatalog(_ catalog: AgentJSON) -> AgentJSON {
        guard case .object(var object) = catalog else { return catalog }
        if object["ttl_seconds"] == nil,
           case .object(let legacy)? = object["ttl_hours"],
           let converted = convertBounds(legacy)
        {
            object["ttl_seconds"] = .object(converted)
        }
        if object["elevation_ttl_seconds"] == nil,
           case .number(let hours)? = object["elevation_ttl_hours"],
           let converted = wholeSeconds(hours)
        {
            object["elevation_ttl_seconds"] = .number(Double(converted))
        }
        object.removeValue(forKey: "ttl_hours")
        object.removeValue(forKey: "elevation_ttl_hours")
        return .object(object)
    }

    static func normalizedArguments(
        _ args: [String: AgentJSON]?,
        gateSupportsSeconds: Bool
    ) -> Result<[String: AgentJSON]?, RelayForwardFailure> {
        guard var args else { return .success(nil) }
        let seconds = try? integer(args["ttl_seconds"], name: "ttl_seconds")
        let hours = try? integer(args["ttl_hours"], name: "ttl_hours")
        if args["ttl_seconds"] != nil && seconds == nil {
            return .failure(badRequest("ttl_seconds must be a positive whole number of seconds."))
        }
        if args["ttl_hours"] != nil && hours == nil {
            return .failure(badRequest("ttl_hours must be a positive whole number of hours."))
        }
        if seconds != nil && hours != nil {
            return .failure(badRequest("Pass ttl_seconds or ttl_hours, not both."))
        }
        let requestedSeconds: Int?
        if let seconds { requestedSeconds = seconds }
        else if let hours { requestedSeconds = wholeSeconds(Double(hours)) }
        else { requestedSeconds = nil }
        guard let requestedSeconds else { return .success(args) }

        if gateSupportsSeconds {
            args.removeValue(forKey: "ttl_hours")
            args["ttl_seconds"] = .number(Double(requestedSeconds))
            return .success(args)
        }
        guard requestedSeconds.isMultiple(of: 3_600) else {
            return .failure(badRequest(
                "The paired gate only supports whole-hour grant lifetimes; this seconds value cannot be represented safely."
            ))
        }
        args.removeValue(forKey: "ttl_seconds")
        args["ttl_hours"] = .number(Double(requestedSeconds / 3_600))
        return .success(args)
    }

    private static func convertBounds(_ bounds: [String: AgentJSON]) -> [String: AgentJSON]? {
        var result: [String: AgentJSON] = [:]
        for key in ["min", "default", "max", "policy_max"] {
            guard case .number(let hours)? = bounds[key], let seconds = wholeSeconds(hours) else { return nil }
            result[key] = .number(Double(seconds))
        }
        return result
    }

    private static func integer(_ value: AgentJSON?, name: String) throws -> Int? {
        guard let value else { return nil }
        let maxValue = name == "ttl_hours" ? 24 * 365 : 24 * 365 * 3_600
        guard case .number(let number) = value,
              number.isFinite, number.rounded() == number,
              number >= 1, number <= Double(maxValue)
        else { throw badRequest("\(name) must be a positive whole number.") }
        return Int(number)
    }

    private static func wholeSeconds(_ hours: Double) -> Int? {
        guard hours.isFinite, hours.rounded() == hours,
              hours >= 1, hours <= Double(Int.max / 3_600)
        else { return nil }
        return Int(hours) * 3_600
    }

    private static func badRequest(_ message: String) -> RelayForwardFailure {
        RelayForwardFailure(code: .badRequest, message: message)
    }
}
