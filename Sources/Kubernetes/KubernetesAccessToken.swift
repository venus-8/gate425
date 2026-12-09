import Foundation

/// ServiceAccount token from a TokenRequest. `description` redacts the token value.
/// `expiresAt` is the server's `status.expirationTimestamp`, not `now + expirationSeconds`.
struct KubernetesAccessToken: Sendable, Equatable {
    let token: String
    let expiresAt: Date
    let issuedAt: Date

    func isExpired(at now: Date) -> Bool {
        now >= expiresAt
    }
}

extension KubernetesAccessToken: CustomStringConvertible, CustomDebugStringConvertible {
    var description: String {
        "KubernetesAccessToken(redacted, issuedAt: \(issuedAt.timeIntervalSince1970), "
            + "expiresAt: \(expiresAt.timeIntervalSince1970))"
    }

    var debugDescription: String { description }
}

/// Kubernetes `meta/v1` time: RFC3339, fractional seconds optional (up to nanoseconds),
/// `Z` or a numeric offset. `ISO8601DateFormatter` rejects more than 6 fractional digits,
/// and the apiserver emits 9.
enum KubernetesTimestamp {
    static func parse(_ value: String) -> Date? {
        let text = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard text.count >= 20 else { return nil }
        let scalars = Array(text.unicodeScalars)
        func mark(_ index: Int, _ scalar: Unicode.Scalar) -> Bool {
            index < scalars.count && scalars[index] == scalar
        }
        func digitValue(_ scalar: Unicode.Scalar) -> Int? {
            let zero: Unicode.Scalar = "0"
            let nine: Unicode.Scalar = "9"
            guard scalar >= zero, scalar <= nine else { return nil }
            return Int(scalar.value - zero.value)
        }
        func digits(_ range: Range<Int>) -> Int? {
            guard range.upperBound <= scalars.count else { return nil }
            var value = 0
            for index in range {
                guard let digit = digitValue(scalars[index]) else { return nil }
                value = value * 10 + digit
            }
            return value
        }
        guard mark(4, "-"), mark(7, "-"), mark(10, "T"), mark(13, ":"), mark(16, ":"),
              let year = digits(0..<4), let month = digits(5..<7), let day = digits(8..<10),
              let hour = digits(11..<13), let minute = digits(14..<16), let second = digits(17..<19)
        else { return nil }
        var index = 19
        var nanosecond = 0
        if mark(index, ".") {
            index += 1
            let start = index
            while index < scalars.count, digitValue(scalars[index]) != nil {
                index += 1
            }
            let count = index - start
            guard (1...9).contains(count), let frac = digits(start..<index) else { return nil }
            nanosecond = frac
            var scale = count
            while scale < 9 {
                nanosecond *= 10
                scale += 1
            }
        }
        var offset = 0
        if mark(index, "Z") {
            index += 1
        } else if mark(index, "+") || mark(index, "-") {
            let sign = mark(index, "+") ? 1 : -1
            index += 1
            guard index + 5 <= scalars.count, mark(index + 2, ":"),
                  let offHour = digits(index..<(index + 2)),
                  let offMinute = digits((index + 3)..<(index + 5))
            else { return nil }
            offset = sign * (offHour * 3600 + offMinute * 60)
            index += 5
        } else {
            return nil
        }
        guard index == scalars.count else { return nil }
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0) ?? .gmt
        var components = DateComponents()
        components.year = year
        components.month = month
        components.day = day
        components.hour = hour
        components.minute = minute
        components.second = second
        components.nanosecond = nanosecond
        guard let date = calendar.date(from: components) else { return nil }
        return date.addingTimeInterval(TimeInterval(-offset))
    }
}
