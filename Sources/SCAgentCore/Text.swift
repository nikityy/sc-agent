/// Makes untrusted text (labels from smartcards, names from requests or processes) safe to show
/// in prompts, logs and `authorized_keys` lines: control, format (e.g. bidi overrides) and
/// line/paragraph separator characters become `_`, and the length is bounded.
/// - Parameter space: replacement for whitespace (including U+0020).
public func displaySafe(_ s: String, maxLength: Int = 64, space: String = " ") -> String {
    var out = ""
    for u in s.unicodeScalars {
        switch u.properties.generalCategory {
        case .spaceSeparator:
            out += u == " " ? space : "_"
        case .control, .format, .surrogate, .privateUse, .unassigned, .lineSeparator, .paragraphSeparator:
            out += "_"
        default:
            out.unicodeScalars.append(u)
        }
    }
    if out.count > maxLength { out = String(out.prefix(maxLength - 1)) + "…" }
    return out
}

/// Quotes `s` for POSIX shells.
public func shellQuote(_ s: String) -> String {
    "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
}
