import CryptoKit
import Foundation
import Security

public protocol SecretBackend: Sendable {
    func getSecret(account: String, service: String) throws -> Data?
    func setSecret(_ data: Data, account: String, service: String) throws
    func deleteSecret(account: String, service: String) throws
    func listAccounts(service: String) throws -> [String]
}

public enum KeychainError: Error, LocalizedError {
    case unexpectedStatus(OSStatus)

    public var errorDescription: String? {
        switch self {
        case .unexpectedStatus(let status):
            if let msg = SecCopyErrorMessageString(status, nil) as String? {
                return "Keychain error (\(status)): \(msg)"
            }
            return "Keychain error (\(status))"
        }
    }
}

public final class KeychainSecretBackend: SecretBackend, @unchecked Sendable {
    public static let secretsService = "dev.sidehatch.secrets"
    public static let sealService = "dev.sidehatch.policy-seal"

    public init() {}

    public func getSecret(account: String, service: String = KeychainSecretBackend.secretsService) throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
        return item as? Data
    }

    public func setSecret(_ data: Data, account: String, service: String = KeychainSecretBackend.secretsService) throws {
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let updateStatus = SecItemUpdate(baseQuery as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        if updateStatus == errSecItemNotFound {
            var addQuery = baseQuery
            for (k, v) in attributes { addQuery[k] = v }
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw KeychainError.unexpectedStatus(addStatus)
            }
            return
        }
        throw KeychainError.unexpectedStatus(updateStatus)
    }

    public func deleteSecret(account: String, service: String = KeychainSecretBackend.secretsService) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.unexpectedStatus(status)
        }
    }

    public func listAccounts(service: String = KeychainSecretBackend.secretsService) throws -> [String] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return []
        }
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
        guard let items = result as? [[String: Any]] else { return [] }
        return items.compactMap { $0[kSecAttrAccount as String] as? String }.sorted()
    }
}

public final class InMemorySecretBackend: SecretBackend, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: [String: Data]] = [:]

    public init() {}

    public func getSecret(account: String, service: String) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return storage[service]?[account]
    }

    public func setSecret(_ data: Data, account: String, service: String) throws {
        lock.lock()
        defer { lock.unlock() }
        storage[service, default: [:]][account] = data
    }

    public func deleteSecret(account: String, service: String) throws {
        lock.lock()
        defer { lock.unlock() }
        storage[service]?.removeValue(forKey: account)
    }

    public func listAccounts(service: String) throws -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return Array((storage[service] ?? [:]).keys).sorted()
    }
}

private struct SealedPolicyEnvelope: Codable {
    var payloadBase64: String
    var hmacHex: String
}

public enum PolicyStoreError: Error, LocalizedError {
    case tamperDetected(String)
    case corruptedEnvelope

    public var errorDescription: String? {
        switch self {
        case .tamperDetected(let path):
            return "Policy file signature mismatch at \(path). Refusing unauthorized modifications."
        case .corruptedEnvelope:
            return "Corrupted sealed policy envelope."
        }
    }
}

public final class SealedPolicyStore: @unchecked Sendable {
    public let fileURL: URL
    public let secretBackend: SecretBackend
    private let sealService = KeychainSecretBackend.sealService
    private let sealAccount = "policy-hmac-v1"

    public init(fileURL: URL? = nil, secretBackend: SecretBackend = KeychainSecretBackend()) {
        if let fileURL = fileURL {
            self.fileURL = fileURL
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? URL(fileURLWithPath: PathUtils.realUserHome()).appendingPathComponent("Library/Application Support")
            self.fileURL = appSupport
                .appendingPathComponent("Sidehatch", isDirectory: true)
                .appendingPathComponent("policies.sealed.json")
        }
        self.secretBackend = secretBackend
    }

    private func loadOrCreateSealKey() throws -> SymmetricKey {
        if let existing = try secretBackend.getSecret(account: sealAccount, service: sealService), existing.count == 32 {
            return SymmetricKey(data: existing)
        }
        let fresh = SymmetricKey(size: .bits256)
        let raw = fresh.withUnsafeBytes { Data($0) }
        try secretBackend.setSecret(raw, account: sealAccount, service: sealService)
        return fresh
    }

    public func exists() -> Bool {
        FileManager.default.fileExists(atPath: fileURL.path)
    }

    public func load() throws -> PolicyStoreData {
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            return PolicyStoreData()
        }
        let raw = try Data(contentsOf: fileURL)
        let envelope = try JSONDecoder().decode(SealedPolicyEnvelope.self, from: raw)
        guard let payload = Data(base64Encoded: envelope.payloadBase64) else {
            throw PolicyStoreError.corruptedEnvelope
        }
        let key = try loadOrCreateSealKey()
        let mac = HMAC<SHA256>.authenticationCode(for: payload, using: key)
        let expectedHex = mac.map { String(format: "%02x", $0) }.joined()
        guard expectedHex.lowercased() == envelope.hmacHex.lowercased() else {
            throw PolicyStoreError.tamperDetected(fileURL.path)
        }
        let decoder = JSONDecoder()
        return try decoder.decode(PolicyStoreData.self, from: payload)
    }

    public func save(_ policy: PolicyStoreData) throws {
        let dir = fileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let payload = try encoder.encode(policy)
        let key = try loadOrCreateSealKey()
        let mac = HMAC<SHA256>.authenticationCode(for: payload, using: key)
        let hex = mac.map { String(format: "%02x", $0) }.joined()

        let envelope = SealedPolicyEnvelope(payloadBase64: payload.base64EncodedString(), hmacHex: hex)
        let sealedData = try encoder.encode(envelope)

        let tmpURL = dir.appendingPathComponent(".policies.sealed.json.tmp.\(ProcessInfo.processInfo.processIdentifier)")
        try sealedData.write(to: tmpURL, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tmpURL.path)
        if FileManager.default.fileExists(atPath: fileURL.path) {
            _ = try FileManager.default.replaceItemAt(fileURL, withItemAt: tmpURL)
        } else {
            try FileManager.default.moveItem(at: tmpURL, to: fileURL)
        }
    }

    public func getStringSecret(_ name: String) throws -> String? {
        guard let data = try secretBackend.getSecret(account: name, service: KeychainSecretBackend.secretsService) else {
            return nil
        }
        return String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public func setStringSecret(_ value: String, name: String) throws {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = trimmed.data(using: .utf8) else { return }
        try secretBackend.setSecret(data, account: name, service: KeychainSecretBackend.secretsService)
    }
}

public enum HostCredentialImporter {
    /// Evaluates a host-only import hint when the user explicitly approves importing an existing local credential.
    /// Formats:
    /// - `env_file:<path>:<KEY>`
    /// - `json_file:<path>:<jsonKey>`
    public static func resolveHint(_ hint: String, homeDir: String = PathUtils.realUserHome()) -> String? {
        let parts = hint.split(separator: ":", maxSplits: 2).map(String.init)
        guard parts.count == 3 else { return nil }
        let kind = parts[0]
        let filePath = PathUtils.expandTilde(parts[1], homeDir: homeDir)
        let key = parts[2]

        guard let content = try? String(contentsOfFile: filePath, encoding: .utf8) else {
            return nil
        }

        if kind == "env_file" {
            for rawLine in content.components(separatedBy: .newlines) {
                var line = rawLine.trimmingCharacters(in: .whitespaces)
                if line.isEmpty || line.hasPrefix("#") { continue }
                if line.hasPrefix("export ") {
                    line = String(line.dropFirst("export ".count)).trimmingCharacters(in: .whitespaces)
                }
                guard let eqIdx = line.firstIndex(of: "=") else { continue }
                let k = String(line[..<eqIdx]).trimmingCharacters(in: .whitespaces)
                if k == key {
                    var val = String(line[line.index(after: eqIdx)...]).trimmingCharacters(in: .whitespaces)
                    if (val.hasPrefix("\"") && val.hasSuffix("\"")) || (val.hasPrefix("'") && val.hasSuffix("'")) {
                        val = String(val.dropFirst().dropLast())
                    }
                    if !val.isEmpty { return val }
                }
            }
        } else if kind == "json_file" {
            if let data = content.data(using: .utf8),
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let val = obj[key] as? String {
                let trimmed = val.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty { return trimmed }
            }
        }
        return nil
    }
}
