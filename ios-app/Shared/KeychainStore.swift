import Foundation
import LocalAuthentication
import Security

/// Shared Keychain wrapper protected with Face ID / Touch ID (.biometryCurrentSet).
public enum KeychainError: Error, LocalizedError {
    case accessControlFailed
    case osStatus(OSStatus)
    case notFound

    public var errorDescription: String? {
        switch self {
        case .accessControlFailed: return "Biyometrik erişim kuralı oluşturulamadı."
        case .osStatus(let code): return "Keychain hatası (\(code))."
        case .notFound: return "Keychain kaydı bulunamadı."
        }
    }
}

public enum KeychainStore {
    public static let service = "dev.metrohan.parolakasasi"
    /// Replace TEAMID prefix via $(AppIdentifierPrefix) in entitlements when building in Xcode.
    public static let vaultKeyAccount = "vault-sync-key-32b"
    public static let deviceTokenAccount = "evnode-device-token"

    /// Store the 32-byte symmetric vault key gated by Face ID (.biometryCurrentSet).
    public static func saveBiometricVaultKey(_ keyData: Data) throws {
        guard keyData.count == 32 else { throw RecordV1Error.invalidKeyLength }
        deleteItem(account: vaultKeyAccount)

        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .biometryCurrentSet,
            &error
        ) else {
            throw KeychainError.accessControlFailed
        }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: vaultKeyAccount,
            kSecValueData as String: keyData,
            kSecAttrAccessControl as String: access,
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError.osStatus(status) }
    }

    /// Read the 32-byte vault key — iOS automatically prompts Face ID / Touch ID.
    public static func loadBiometricVaultKey(prompt: String = "Parola Kasası kilidini aç") throws -> Data {
        let context = LAContext()
        context.localizedReason = prompt

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: vaultKeyAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecUseAuthenticationContext as String: context,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { throw KeychainError.notFound }
        guard status == errSecSuccess, let data = result as? Data else {
            throw KeychainError.osStatus(status)
        }
        return data
    }

    /// Store evnode Bearer token in shared Keychain (device-only, unlocked).
    public static func saveDeviceToken(_ token: String) throws {
        deleteItem(account: deviceTokenAccount)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: deviceTokenAccount,
            kSecValueData as String: Data(token.utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError.osStatus(status) }
    }

    public static func loadDeviceToken() -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: deviceTokenAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public static func deleteItem(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
    }
}
