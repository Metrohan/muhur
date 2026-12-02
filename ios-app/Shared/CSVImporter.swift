import Foundation

public struct CSVImportRow: Sendable {
    public let title: String
    public let username: String
    public let url: String
    public let password: String
    public let notes: String
}

public struct CSVParseResult: Sendable {
    public let sourceFormat: String
    public let rows: [CSVImportRow]
    public let skippedInvalid: Int
}

public enum CSVImportError: LocalizedError {
    case emptyFile
    case missingPasswordColumn

    public var errorDescription: String? {
        switch self {
        case .emptyFile:
            return "CSV dosyası boş veya okunamadı."
        case .missingPasswordColumn:
            return "CSV başlıklarında parola sütunu (Password / password) bulunamadı."
        }
    }
}

public enum CSVImporter {
    private static let titleAliases = ["title", "name", "entry", "account", "service"]
    private static let urlAliases = ["url", "login_uri", "website", "web address", "origin", "hostname"]
    private static let userAliases = ["username", "login_username", "user", "user name", "email", "login"]
    private static let passAliases = ["password", "login_password", "pass", "passcode"]
    private static let notesAliases = ["notes", "note", "comments", "comment", "extra"]
    private static let otpAliases = ["otpauth", "login_totp", "totp", "otp"]

    public static func parse(text rawText: String) throws -> CSVParseResult {
        var text = rawText
        if text.hasPrefix("\u{FEFF}") {
            text.removeFirst()
        }
        let table = parseRFC4180(text)
        guard let headerRow = table.first, !headerRow.isEmpty else {
            throw CSVImportError.emptyFile
        }
        let headers = headerRow.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        let headerSet = Set(headers)
        guard passAliases.contains(where: { headerSet.contains($0) }) else {
            throw CSVImportError.missingPasswordColumn
        }

        let sourceFormat: String
        if headerSet.isSuperset(of: ["title", "url", "username", "password"]) {
            sourceFormat = "Apple Passwords"
        } else if headerSet.isSuperset(of: ["login_uri", "login_username", "login_password"]) {
            sourceFormat = "Bitwarden"
        } else if headerSet.isSuperset(of: ["name", "url", "username", "password"]) {
            sourceFormat = "Chrome"
        } else {
            sourceFormat = "CSV"
        }

        var rows: [CSVImportRow] = []
        var skippedInvalid = 0

        for record in table.dropFirst() {
            if record.allSatisfy({ $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }) {
                continue
            }
            var map: [String: String] = [:]
            for (idx, key) in headers.enumerated() where idx < record.count {
                if !key.isEmpty {
                    map[key] = record[idx]
                }
            }

            let password = firstValue(in: map, keys: passAliases)
            if password.isEmpty || password.contains("\n") || password.contains("\r") || password.contains("\0") {
                skippedInvalid += 1
                continue
            }

            let url = firstValue(in: map, keys: urlAliases)
            let username = firstValue(in: map, keys: userAliases)
            let rawTitle = firstValue(in: map, keys: titleAliases)
            var notes = firstValue(in: map, keys: notesAliases)
            let otp = firstValue(in: map, keys: otpAliases)
            if !otp.isEmpty {
                notes = notes.isEmpty ? "TOTP: \(otp)" : "\(notes)\nTOTP: \(otp)"
            }

            let title = sanitizeTitle(rawTitle, url: url, username: username)
            rows.append(CSVImportRow(title: title, username: username, url: url, password: password, notes: notes))
        }

        return CSVParseResult(sourceFormat: sourceFormat, rows: rows, skippedInvalid: skippedInvalid)
    }

    public static func normalizedHostKey(url: String, fallbackTitle: String) -> String {
        let trimmed = url.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
            if let host = URL(string: candidate)?.host?.lowercased(), !host.isEmpty {
                return host.hasPrefix("www.") ? String(host.dropFirst(4)) : host
            }
            return trimmed.lowercased()
        }
        return fallbackTitle.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    private static func firstValue(in map: [String: String], keys: [String]) -> String {
        for key in keys {
            if let val = map[key]?.trimmingCharacters(in: .whitespacesAndNewlines), !val.isEmpty {
                return val
            }
        }
        return ""
    }

    private static func sanitizeTitle(_ rawTitle: String, url: String, username: String) -> String {
        var title = rawTitle
            .replacingOccurrences(of: "/", with: " - ")
            .replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        while title.hasPrefix("-") {
            title = String(title.dropFirst()).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if !title.isEmpty { return title }
        if !url.isEmpty {
            let host = normalizedHostKey(url: url, fallbackTitle: "")
            if !host.isEmpty { return host }
        }
        if !username.isEmpty {
            return username.replacingOccurrences(of: "/", with: " - ")
        }
        return "Kayıt"
    }

    private static func parseRFC4180(_ input: String) -> [[String]] {
        var rows: [[String]] = []
        var row: [String] = []
        var field = ""
        var inQuotes = false
        let chars = Array(input)
        var i = 0

        while i < chars.count {
            let ch = chars[i]
            if inQuotes {
                if ch == "\"" {
                    if i + 1 < chars.count && chars[i + 1] == "\"" {
                        field.append("\"")
                        i += 2
                        continue
                    } else {
                        inQuotes = false
                    }
                } else {
                    field.append(ch)
                }
            } else {
                if ch == "\"" && field.isEmpty {
                    inQuotes = true
                } else if ch == "," {
                    row.append(field)
                    field = ""
                } else if ch == "\r" {
                    if i + 1 < chars.count && chars[i + 1] == "\n" {
                        i += 1
                    }
                    row.append(field)
                    rows.append(row)
                    row = []
                    field = ""
                } else if ch == "\n" {
                    row.append(field)
                    rows.append(row)
                    row = []
                    field = ""
                } else {
                    field.append(ch)
                }
            }
            i += 1
        }
        if !field.isEmpty || !row.isEmpty {
            row.append(field)
            rows.append(row)
        }
        return rows
    }
}
