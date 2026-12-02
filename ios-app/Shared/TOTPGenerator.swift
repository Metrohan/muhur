import CryptoKit
import Foundation

public struct TOTPConfig: Sendable {
    public let secret: Data
    public let digits: Int
    public let period: Int
    public let algorithm: String
}

public struct TOTPCode: Sendable {
    public let code: String
    public let remaining: Int
    public let period: Int

    public var formatted: String {
        if code.count == 6 {
            let idx = code.index(code.startIndex, offsetBy: 3)
            return "\(code[..<idx]) \(code[idx...])"
        }
        if code.count == 8 {
            let idx = code.index(code.startIndex, offsetBy: 4)
            return "\(code[..<idx]) \(code[idx...])"
        }
        return code
    }
}

public enum TOTPGenerator {
    public static func extractURI(from notes: String) -> String? {
        guard let range = notes.range(of: "otpauth://totp/[^\\s]+", options: [.regularExpression, .caseInsensitive]) else {
            return nil
        }
        return String(notes[range]).trimmingCharacters(in: CharacterSet(charactersIn: ".,;)"))
    }

    public static func parse(uri: String) -> TOTPConfig? {
        guard let comps = URLComponents(string: uri),
              comps.scheme?.lowercased() == "otpauth",
              comps.host?.lowercased() == "totp",
              let items = comps.queryItems,
              let rawSecret = items.first(where: { $0.name.lowercased() == "secret" })?.value,
              let secretData = decodeBase32(rawSecret), !secretData.isEmpty
        else {
            return nil
        }
        let digits = Int(items.first(where: { $0.name.lowercased() == "digits" })?.value ?? "6") ?? 6
        let period = Int(items.first(where: { $0.name.lowercased() == "period" })?.value ?? "30") ?? 30
        let algo = (items.first(where: { $0.name.lowercased() == "algorithm" })?.value ?? "SHA1").uppercased()
        guard (6...8).contains(digits), period > 0 else { return nil }
        return TOTPConfig(secret: secretData, digits: digits, period: period, algorithm: algo)
    }

    public static func generate(config: TOTPConfig, date: Date = Date()) -> TOTPCode {
        let ts = UInt64(max(0, Int64(date.timeIntervalSince1970)))
        let period = UInt64(config.period)
        let counter = ts / period
        let remaining = Int(period - (ts % period))

        var bigEndian = counter.bigEndian
        let counterData = Data(bytes: &bigEndian, count: MemoryLayout<UInt64>.size)
        let key = SymmetricKey(data: config.secret)

        let digest: [UInt8]
        switch config.algorithm {
        case "SHA256":
            digest = Array(HMAC<SHA256>.authenticationCode(for: counterData, using: key))
        case "SHA512":
            digest = Array(HMAC<SHA512>.authenticationCode(for: counterData, using: key))
        default:
            digest = Array(HMAC<Insecure.SHA1>.authenticationCode(for: counterData, using: key))
        }

        let offset = Int(digest[digest.count - 1] & 0x0F)
        let truncated =
            (UInt32(digest[offset] & 0x7F) << 24)
            | (UInt32(digest[offset + 1]) << 16)
            | (UInt32(digest[offset + 2]) << 8)
            | UInt32(digest[offset + 3])

        var mod: UInt32 = 1
        for _ in 0..<config.digits { mod *= 10 }
        let value = truncated % mod
        let code = String(format: "%0\(config.digits)u", value)
        return TOTPCode(code: code, remaining: remaining, period: config.period)
    }

    public static func codeForNotes(_ notes: String, date: Date = Date()) -> TOTPCode? {
        guard let uri = extractURI(from: notes), let cfg = parse(uri: uri) else { return nil }
        return generate(config: cfg, date: date)
    }

    public static func normalizeInput(_ raw: String, title: String, username: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return "" }
        if trimmed.lowercased().hasPrefix("otpauth://totp/") {
            return parse(uri: trimmed) != nil ? trimmed : nil
        }
        let cleaned = trimmed.uppercased().filter { $0 != " " && $0 != "-" }
        guard decodeBase32(cleaned) != nil else { return nil }
        let issuer = title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "Muhur" : title.trimmingCharacters(in: .whitespacesAndNewlines)
        let acct = username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? issuer : username.trimmingCharacters(in: .whitespacesAndNewlines)
        let label = "\(issuer):\(acct)".addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? "Muhur"
        let encIssuer = issuer.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? "Muhur"
        return "otpauth://totp/\(label)?secret=\(cleaned)&issuer=\(encIssuer)"
    }

    public static func stripFromNotes(_ notes: String) -> String {
        let lines = notes.components(separatedBy: .newlines).filter { line in
            let t = line.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            return !(t.hasPrefix("otpauth://totp/") || t.hasPrefix("totp: otpauth://totp/") || t.hasPrefix("totp:otpauth://totp/"))
        }
        return lines.joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public static func mergeIntoNotes(_ notes: String, totpRaw: String, title: String, username: String) -> String? {
        guard let uri = normalizeInput(totpRaw, title: title, username: username) else { return nil }
        let clean = stripFromNotes(notes)
        if uri.isEmpty { return clean }
        return clean.isEmpty ? "TOTP: \(uri)" : "\(clean)\nTOTP: \(uri)"
    }

    private static func decodeBase32(_ input: String) -> Data? {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var lookup: [Character: UInt8] = [:]
        for (i, ch) in alphabet.enumerated() { lookup[ch] = UInt8(i) }

        let cleaned = input.uppercased().filter { $0 != " " && $0 != "-" && $0 != "=" }
        guard !cleaned.isEmpty else { return nil }

        var output = Data()
        var buffer: UInt32 = 0
        var bitsLeft = 0
        for ch in cleaned {
            guard let val = lookup[ch] else { return nil }
            buffer = (buffer << 5) | UInt32(val)
            bitsLeft += 5
            if bitsLeft >= 8 {
                bitsLeft -= 8
                output.append(UInt8((buffer >> bitsLeft) & 0xFF))
            }
        }
        return output
    }
}
