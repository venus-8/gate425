import Foundation
import Testing
@testable import Gate425

@MainActor
struct GrantsTTLSettingsRenderTests {
    @Test func captionUsesTheCurrentClampedRequestAndAWSDurations() {
        let locale = Locale(identifier: "en_US")
        let shortRange = GrantsTTLSettingsContent.defaultsCaption(
            minSeconds: 30, maxSeconds: 180, policyCeilingSeconds: 28_800,
            r2Seconds: 80, r2PolicyCeilingSeconds: 90, locale: locale
        )
        #expect(shortRange.hasPrefix("A request without a lifetime gets 180 s. AWS credentials default to 80 s"))
        let longRange = GrantsTTLSettingsContent.defaultsCaption(
            minSeconds: 20_000, maxSeconds: 40_000, policyCeilingSeconds: 28_800,
            r2Seconds: 200, r2PolicyCeilingSeconds: 90, locale: locale
        )
        #expect(longRange.hasPrefix("A request without a lifetime gets 20,000 s. AWS credentials default to 90 s"))
    }

    @Test(arguments: ["en_US", "de_DE"])
    func captionsUseEffectivePolicyAndDefaultValues(localeID: String) {
        let locale = Locale(identifier: localeID)
        let separator = localeID == "en_US" ? "," : "."
        let ceilingValue = "54\(separator)321"
        let defaultValue = "14\(separator)400"
        let awsCeilingValue = "23\(separator)456"
        let highRisk = GrantsTTLSettingsContent.highRiskCaption(policyCeilingSeconds: 54_321, locale: locale)
        let defaults = GrantsTTLSettingsContent.defaultsCaption(
            minSeconds: 3_600, maxSeconds: 14_400, policyCeilingSeconds: 54_321,
            r2Seconds: 900,
            r2PolicyCeilingSeconds: 23_456,
            locale: locale
        )
        let ceiling = GrantsTTLSettingsContent.signedCeilingCaption(policyCeilingSeconds: 54_321, locale: locale)

        #expect(highRisk == "Own timer for high-risk sources (720…\(ceilingValue) s), never longer than an ordinary grant.")
        #expect(defaults.hasPrefix("A request without a lifetime gets \(defaultValue) s. AWS credentials default to "))
        #expect(defaults.contains("900 s (1…\(awsCeilingValue))"))
        #expect(defaults.contains("A live grant keeps the seconds shown at approval."))
        #expect(ceiling.contains("\(ceilingValue) s"))
    }
}
