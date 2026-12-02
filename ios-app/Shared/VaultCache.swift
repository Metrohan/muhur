import Foundation

/// Encrypted-only App Group cache shared between the main SwiftUI app and AutoFill extension.
/// Plaintext passwords are NEVER written to disk — only `record_v1` encrypted envelopes.
public struct CachedEnvelope: Codable, Sendable {
    public let seq: Int64
    public let record: String
    public let revision: String
    public let envelope: String // base64
}

public struct CachedVaultState: Codable, Sendable {
    public var serverURL: String
    public var vaultId: String
    public var lastSeq: Int64
    public var envelopes: [String: CachedEnvelope] // record_id -> latest encrypted envelope

    public static let empty = CachedVaultState(
        serverURL: "https://muhur-sync.example.workers.dev",
        vaultId: "",
        lastSeq: 0,
        envelopes: [:]
    )
}

public enum VaultCache {
    public static let appGroupId = "group.dev.metrohan.parolakasasi"
    private static let fileName = "encrypted-cache.json"

    private static var cacheURL: URL {
        if let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupId) {
            return container.appendingPathComponent(fileName)
        }
        return FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent(fileName)
    }

    public static func load() -> CachedVaultState {
        guard let data = try? Data(contentsOf: cacheURL),
              let state = try? JSONDecoder().decode(CachedVaultState.self, from: data) else {
            return .empty
        }
        return state
    }

    public static func save(_ state: CachedVaultState) throws {
        let data = try JSONEncoder().encode(state)
        try data.write(to: cacheURL, options: [.atomic, .completeFileProtection])
    }

    /// Decrypt all cached envelopes in memory using the Face ID-protected 32-byte key.
    public static func decryptEntries(state: CachedVaultState, keyData: Data) -> [VaultEntry] {
        guard !state.vaultId.isEmpty else { return [] }
        let decoder = JSONDecoder()
        var result: [VaultEntry] = []
        for (recId, item) in state.envelopes {
            guard let envData = Data(base64Encoded: item.envelope),
                  let plain = try? RecordV1.open(
                    keyData: keyData,
                    envelope: envData,
                    vaultId: state.vaultId,
                    recordId: item.record,
                    revisionId: item.revision
                  ),
                  var entry = try? decoder.decode(VaultEntry.self, from: plain) else {
                continue
            }
            if entry.deleted == true {
                continue
            }
            entry.recordId = recId
            result.append(entry)
        }
        return result.sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
    }
}
