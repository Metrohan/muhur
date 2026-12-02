import CryptoKit
import Foundation
import Security

/// Byte-compatible with Python `record_v1.py` and `RECORD-V1.md`.
/// Envelope layout: 12-byte nonce || ciphertext || 16-byte GCM tag.
/// AAD: ASCII "parola-kasasi/record/1:<vault_id>:<record_id>:<revision_id>"
public enum RecordV1Error: Error, LocalizedError {
    case invalidIdentity
    case invalidKeyLength
    case invalidEnvelopeLength
    case decryptFailed

    public var errorDescription: String? {
        switch self {
        case .invalidIdentity: return "Geçersiz kayıt kimliği."
        case .invalidKeyLength: return "Kasa anahtarı 32 bayt olmalı."
        case .invalidEnvelopeLength: return "Şifreli zarf boyutu geçersiz."
        case .decryptFailed: return "Kayıt çözülemedi (yanlış anahtar veya bozuk veri)."
        }
    }
}

public struct VaultEntry: Codable, Identifiable, Equatable, Sendable {
    public var id: String { recordId ?? uuid ?? "\(group)|\(title)|\(username)" }
    public let title: String
    public let group: String
    public let username: String
    public let url: String
    public let password: String
    public let notes: String
    public let uuid: String?
    public let deleted: Bool?
    public var recordId: String?

    enum CodingKeys: String, CodingKey {
        case title, group, username, url, password, notes, uuid, deleted
    }

    public init(
        title: String,
        group: String = "",
        username: String,
        url: String,
        password: String,
        notes: String = "",
        uuid: String? = nil,
        deleted: Bool? = nil,
        recordId: String? = nil
    ) {
        self.title = title
        self.group = group
        self.username = username
        self.url = url
        self.password = password
        self.notes = notes
        self.uuid = uuid
        self.deleted = deleted
        self.recordId = recordId
    }

    public var normalizedHost: String? {
        Self.extractHost(from: url)
    }

    public static func extractHost(from raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let withScheme = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let comps = URLComponents(string: withScheme),
              comps.scheme?.lowercased() == "https",
              let host = comps.host?.lowercased(),
              !host.isEmpty else {
            return nil
        }
        return host
    }

    public func matchesDomain(_ domain: String) -> Bool {
        guard let entryHost = normalizedHost else { return false }
        let target = domain.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        return entryHost == target || entryHost.hasSuffix("." + target) || target.hasSuffix("." + entryHost)
    }
}

public enum RecordV1 {
    public static let maxPayloadBytes = 64 * 1024

    private static func isValidHex32(_ value: String) -> Bool {
        guard value.utf8.count == 32 else { return false }
        return value.utf8.allSatisfy { b in
            (b >= 48 && b <= 57) || (b >= 97 && b <= 102)
        }
    }

    public static func associatedData(vaultId: String, recordId: String, revisionId: String) throws -> Data {
        guard isValidHex32(vaultId), isValidHex32(recordId), isValidHex32(revisionId) else {
            throw RecordV1Error.invalidIdentity
        }
        return Data("parola-kasasi/record/1:\(vaultId):\(recordId):\(revisionId)".utf8)
    }

    public static func seal(
        keyData: Data,
        payload: Data,
        vaultId: String,
        recordId: String,
        revisionId: String
    ) throws -> Data {
        guard keyData.count == 32 else { throw RecordV1Error.invalidKeyLength }
        guard payload.count <= maxPayloadBytes else { throw RecordV1Error.invalidEnvelopeLength }
        let aad = try associatedData(vaultId: vaultId, recordId: recordId, revisionId: revisionId)
        let key = SymmetricKey(data: keyData)
        let nonce = AES.GCM.Nonce()
        let box = try AES.GCM.seal(payload, using: key, nonce: nonce, authenticating: aad)
        guard let combined = box.combined else { throw RecordV1Error.decryptFailed }
        return combined
    }

    public static func open(
        keyData: Data,
        envelope: Data,
        vaultId: String,
        recordId: String,
        revisionId: String
    ) throws -> Data {
        guard keyData.count == 32 else { throw RecordV1Error.invalidKeyLength }
        guard envelope.count >= 28 && envelope.count <= maxPayloadBytes + 28 else {
            throw RecordV1Error.invalidEnvelopeLength
        }
        let aad = try associatedData(vaultId: vaultId, recordId: recordId, revisionId: revisionId)
        let key = SymmetricKey(data: keyData)
        do {
            let box = try AES.GCM.SealedBox(combined: envelope)
            return try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            throw RecordV1Error.decryptFailed
        }
    }

    public static func sha256Hex32(_ data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    public static func recordId(for entry: VaultEntry) -> String {
        let stable = (entry.uuid?.isEmpty == false ? entry.uuid! : "\(entry.group)\0\(entry.title)")
        return sha256Hex32(Data("record:\(stable)".utf8))
    }

    public static func encodeEntry(_ entry: VaultEntry) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(entry)
    }

    public static func generatePassword(length: Int = 20) -> String {
        let len = max(12, min(64, length))
        let pools = [
            Array("abcdefghijklmnopqrstuvwxyz"),
            Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
            Array("0123456789"),
            Array("!@#$%^&*-_=+?"),
        ]
        let all = pools.flatMap { $0 }
        func randInt(_ upper: Int) -> Int {
            var val: UInt32 = 0
            let limit = (UInt32.max / UInt32(upper)) * UInt32(upper)
            repeat {
                _ = SecRandomCopyBytes(kSecRandomDefault, MemoryLayout<UInt32>.size, &val)
            } while val >= limit
            return Int(val % UInt32(upper))
        }
        var chars = pools.map { $0[randInt($0.count)] }
        while chars.count < len {
            chars.append(all[randInt(all.count)])
        }
        for i in stride(from: chars.count - 1, through: 1, by: -1) {
            let j = randInt(i + 1)
            chars.swapAt(i, j)
        }
        return String(chars)
    }
}
