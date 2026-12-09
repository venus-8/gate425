import Foundation

/// The agent's `reason` string, made safe to put in front of the human.
///
/// The text comes from the agent and is UNTRUSTED: it is shown so the human can judge the
/// request, never interpreted. Rendering stays plain (`Text(verbatim:)`, no markdown, no
/// links), and before that this strips what could make it lie about itself on screen:
/// - control characters and line breaks (a fake second line such as "Approved by Gate425"),
/// - Unicode format characters, which include the bidi overrides that reorder visible text,
/// - combining marks beyond a few per character (a stack that draws over the sheet),
/// - runs of whitespace (layout tricks), collapsed to one space;
/// and caps the length, so a request cannot push the sheet's own wording off screen.
enum AgentReasonText {
    /// Characters kept, counted as `Character`s (what the user sees).
    static let maxLength = 200

    /// Combining marks kept after one base character. Real text stacks at most two or three (a
    /// Thai consonant with a vowel and a tone mark); a longer run is a "zalgo" stack that draws
    /// over the rest of the approval sheet while still counting as a single `Character`.
    static let maxMarksPerCharacter = 3

    /// The display form, or `nil` when nothing printable is left.
    static func sanitize(_ raw: String?) -> String? {
        guard let raw else { return nil }
        var scalars = String.UnicodeScalarView()
        var lastWasSpace = true
        var markRun = 0
        for scalar in raw.unicodeScalars {
            let category = scalar.properties.generalCategory
            let isSpace = scalar.properties.isWhitespace
                || category == .control
                || category == .lineSeparator
                || category == .paragraphSeparator
            if isSpace {
                if !lastWasSpace { scalars.append(" ") }
                lastWasSpace = true
                markRun = 0
                continue
            }
            if category == .format || category == .unassigned || category == .privateUse
                || category == .surrogate {
                continue
            }
            if category == .nonspacingMark || category == .enclosingMark {
                markRun += 1
                if markRun > maxMarksPerCharacter { continue }
            } else {
                markRun = 0
            }
            scalars.append(scalar)
            lastWasSpace = false
        }
        var text = String(scalars).trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return nil }
        if text.count > maxLength {
            text = String(text.prefix(maxLength - 1)) + "…"
        }
        return text
    }
}
