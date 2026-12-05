import Foundation

/// Why a JSON value could not be canonicalised. The caller must refuse to sign
/// rather than sign a form the verifier might canonicalise differently.
public enum JCSError: Error, Equatable {
    case notJSON
    /// A number this implementation does not canonicalise: a non-integer, or
    /// an integer outside ±(2^53 − 1). RFC 8785 formats those through the
    /// ECMAScript double-to-string algorithm, which is not reproduced here;
    /// refusing is safe, guessing is not.
    case unsupportedNumber(String)
    case unsupportedValue
}

/// RFC 8785 JSON Canonicalization Scheme, for the values this app has to hash
/// byte-for-byte as the VTA does (`serde_json_canonicalizer::to_string`):
/// object members sorted by the UTF-16 code units of their names, no
/// whitespace, strings escaped as ECMAScript `JSON.stringify` escapes them, and
/// integers in plain decimal. Non-integral and out-of-range numbers are refused
/// (``JCSError/unsupportedNumber(_:)``).
public enum JCS {
    /// The largest integer every JSON implementation represents exactly.
    static let maxSafeInteger: Int64 = 9_007_199_254_740_991

    /// Canonicalise a JSON text.
    public static func canonicalize(json: String) throws -> String {
        guard let data = json.data(using: .utf8),
            let value = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
        else { throw JCSError.notJSON }
        return try canonicalize(value: value)
    }

    /// Canonicalise a value as `JSONSerialization` produces it.
    public static func canonicalize(value: Any) throws -> String {
        var out = ""
        try write(value, into: &out)
        return out
    }

    private static func write(_ value: Any, into out: inout String) throws {
        switch value {
        case is NSNull:
            out += "null"
        case let n as NSNumber:
            // NSNumber also carries booleans; tell them apart by CF type, not
            // by value (a `1` must not become `true`).
            if CFGetTypeID(n) == CFBooleanGetTypeID() {
                out += n.boolValue ? "true" : "false"
            } else {
                out += try integer(n)
            }
        case let s as String:
            writeString(s, into: &out)
        case let a as [Any]:
            out += "["
            for (i, element) in a.enumerated() {
                if i > 0 { out += "," }
                try write(element, into: &out)
            }
            out += "]"
        case let o as [String: Any]:
            out += "{"
            let keys = o.keys.sorted { Array($0.utf16).lexicographicallyPrecedes(Array($1.utf16)) }
            for (i, key) in keys.enumerated() {
                if i > 0 { out += "," }
                writeString(key, into: &out)
                out += ":"
                try write(o[key]!, into: &out)
            }
            out += "}"
        default:
            throw JCSError.unsupportedValue
        }
    }

    private static func integer(_ n: NSNumber) throws -> String {
        let type = String(cString: n.objCType)
        switch type {
        case "c", "C", "s", "S", "i", "I", "l", "L", "q":
            let v = n.int64Value
            guard v >= -maxSafeInteger, v <= maxSafeInteger else {
                throw JCSError.unsupportedNumber(n.stringValue)
            }
            return String(v)
        case "Q":
            let v = n.uint64Value
            guard v <= UInt64(maxSafeInteger) else { throw JCSError.unsupportedNumber(n.stringValue) }
            return String(v)
        case "f", "d":
            let d = n.doubleValue
            guard d.isFinite, d.rounded(.towardZero) == d, abs(d) <= Double(maxSafeInteger) else {
                throw JCSError.unsupportedNumber(n.stringValue)
            }
            // -0 canonicalises as 0.
            return String(Int64(d))
        default:
            throw JCSError.unsupportedNumber(n.stringValue)
        }
    }

    /// ECMAScript `JSON.stringify` string escaping: `"` and `\`, the five
    /// short escapes, other C0 controls as lowercase `\u00xx`, everything
    /// else (DEL, U+2028, non-ASCII) as itself.
    private static func writeString(_ s: String, into out: inout String) {
        out += "\""
        for scalar in s.unicodeScalars {
            switch scalar {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\u{08}": out += "\\b"
            case "\u{0C}": out += "\\f"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            default:
                if scalar.value < 0x20 {
                    let hex = String(scalar.value, radix: 16)
                    out += "\\u" + String(repeating: "0", count: 4 - hex.count) + hex
                } else {
                    out.unicodeScalars.append(scalar)
                }
            }
        }
        out += "\""
    }
}
