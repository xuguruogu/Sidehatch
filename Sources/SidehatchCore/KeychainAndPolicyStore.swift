import CryptoKit
import Darwin
import Foundation
import Security

public protocol SecretBackend: Sendable {
    func getSecret(account: String, service: String) throws -> Data?
    func setSecret(_ data: Data, account: String, service: String) throws
    func deleteSecret(account: String, service: String) throws
    func listAccounts(service: String) throws -> [String]
}

public enum SecretVaultConstants {
    public static let secretsService = "dev.sidehatch.secrets"
    public static let sealService = "dev.sidehatch.policy-seal"
}

public enum HostVaultError: Error, LocalizedError {
    case invalidMasterKey
    case corruptedVaultFile

    public var errorDescription: String? {
        switch self {
        case .invalidMasterKey:
            return "Invalid 256-bit master key in Sidehatch Host Vault."
        case .corruptedVaultFile:
            return "Corrupted AES-256-GCM encrypted vault file."
        }
    }
}

/// Host-isolated AES-256-GCM encrypted secret vault stored under Application Support/Sidehatch (0700 / 0600).
/// Avoids macOS legacy login.keychain cdhash ACL prompts across ad-hoc signed rebuilds while keeping
/// credentials encrypted at rest and outside AI workspace folders.
public final class HostVaultSecretBackend: SecretBackend, @unchecked Sendable {
    public let directoryURL: URL
    public let masterKeyURL: URL
    public let vaultFileURL: URL

    private let lock = NSLock()
    private var cachedMasterKey: SymmetricKey?
    private var cachedPayload: [String: [String: Data]]?

    public init(directoryURL: URL? = nil) {
        if let directoryURL = directoryURL {
            self.directoryURL = directoryURL
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? URL(fileURLWithPath: PathUtils.realUserHome())
                    .appendingPathComponent("Library", isDirectory: true)
                    .appendingPathComponent("Application Support", isDirectory: true)
            self.directoryURL = appSupport.appendingPathComponent("Sidehatch", isDirectory: true)
        }
        self.masterKeyURL = self.directoryURL.appendingPathComponent(".vault.key")
        self.vaultFileURL = self.directoryURL.appendingPathComponent("secrets.vault.sealed")
    }

    public func getSecret(account: String, service: String = SecretVaultConstants.secretsService) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        let store = try loadStoreLocked()
        return store[service]?[account]
    }

    public func setSecret(_ data: Data, account: String, service: String = SecretVaultConstants.secretsService) throws {
        lock.lock()
        defer { lock.unlock() }
        var store = try loadStoreLocked()
        store[service, default: [:]][account] = data
        try saveStoreLocked(store)
        cachedPayload = store
    }

    public func deleteSecret(account: String, service: String = SecretVaultConstants.secretsService) throws {
        lock.lock()
        defer { lock.unlock() }
        var store = try loadStoreLocked()
        store[service]?.removeValue(forKey: account)
        try saveStoreLocked(store)
        cachedPayload = store
    }

    public func listAccounts(service: String = SecretVaultConstants.secretsService) throws -> [String] {
        lock.lock()
        defer { lock.unlock() }
        let store = try loadStoreLocked()
        return Array((store[service] ?? [:]).keys).sorted()
    }

    // MARK: - Internal AES-256-GCM Storage

    private func ensureSecureDirectoryLocked() throws {
        var isDir: ObjCBool = false
        if !FileManager.default.fileExists(atPath: directoryURL.path, isDirectory: &isDir) {
            try FileManager.default.createDirectory(
                at: directoryURL,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } else {
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directoryURL.path)
        }
    }

    private func excludeFromBackup(_ url: URL) {
        var resourceValues = URLResourceValues()
        resourceValues.isExcludedFromBackup = true
        var mutableURL = url
        try? mutableURL.setResourceValues(resourceValues)
    }

    private func loadOrCreateMasterKeyLocked() throws -> SymmetricKey {
        if let key = cachedMasterKey {
            return key
        }
        try ensureSecureDirectoryLocked()

        if FileManager.default.fileExists(atPath: masterKeyURL.path) {
            let raw = try Data(contentsOf: masterKeyURL)
            guard raw.count == 32 else {
                throw HostVaultError.invalidMasterKey
            }
            let key = SymmetricKey(data: raw)
            cachedMasterKey = key
            return key
        }

        let fresh = SymmetricKey(size: .bits256)
        let raw = fresh.withUnsafeBytes { Data($0) }
        let tmpKey = directoryURL.appendingPathComponent(".vault.key.tmp.\(ProcessInfo.processInfo.processIdentifier)")
        try raw.write(to: tmpKey, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tmpKey.path)
        if FileManager.default.fileExists(atPath: masterKeyURL.path) {
            _ = try FileManager.default.replaceItemAt(masterKeyURL, withItemAt: tmpKey)
        } else {
            try FileManager.default.moveItem(at: tmpKey, to: masterKeyURL)
        }
        excludeFromBackup(masterKeyURL)
        cachedMasterKey = fresh
        return fresh
    }

    private func loadStoreLocked() throws -> [String: [String: Data]] {
        if let cached = cachedPayload {
            return cached
        }
        guard FileManager.default.fileExists(atPath: vaultFileURL.path) else {
            cachedPayload = [:]
            return [:]
        }

        let key = try loadOrCreateMasterKeyLocked()
        let combined = try Data(contentsOf: vaultFileURL)
        let sealedBox: AES.GCM.SealedBox
        do {
            sealedBox = try AES.GCM.SealedBox(combined: combined)
        } catch {
            throw HostVaultError.corruptedVaultFile
        }
        let plaintext = try AES.GCM.open(sealedBox, using: key)
        let encodedMap = try JSONDecoder().decode([String: [String: String]].self, from: plaintext)

        var decoded: [String: [String: Data]] = [:]
        for (svc, accounts) in encodedMap {
            var inner: [String: Data] = [:]
            for (acc, b64) in accounts {
                if let d = Data(base64Encoded: b64) {
                    inner[acc] = d
                }
            }
            decoded[svc] = inner
        }
        cachedPayload = decoded
        return decoded
    }

    private func saveStoreLocked(_ store: [String: [String: Data]]) throws {
        try ensureSecureDirectoryLocked()
        let key = try loadOrCreateMasterKeyLocked()

        var encodedMap: [String: [String: String]] = [:]
        for (svc, accounts) in store {
            var inner: [String: String] = [:]
            for (acc, data) in accounts {
                inner[acc] = data.base64EncodedString()
            }
            encodedMap[svc] = inner
        }

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let plaintext = try encoder.encode(encodedMap)
        let sealed = try AES.GCM.seal(plaintext, using: key)
        guard let combined = sealed.combined else {
            throw HostVaultError.corruptedVaultFile
        }

        let tmpURL = directoryURL.appendingPathComponent(".secrets.vault.tmp.\(ProcessInfo.processInfo.processIdentifier)")
        try combined.write(to: tmpURL, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tmpURL.path)
        if FileManager.default.fileExists(atPath: vaultFileURL.path) {
            _ = try FileManager.default.replaceItemAt(vaultFileURL, withItemAt: tmpURL)
        } else {
            try FileManager.default.moveItem(at: tmpURL, to: vaultFileURL)
        }
        excludeFromBackup(vaultFileURL)
    }
}

/// Retained for backwards compatibility / optional custom embedding; never triggers interactive auth UI.
public enum KeychainSecretBackend {
    public static let secretsService = SecretVaultConstants.secretsService
    public static let sealService = SecretVaultConstants.sealService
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
    private let sealService = SecretVaultConstants.sealService
    private let sealAccount = "policy-hmac-v1"
    private let keyLock = NSLock()
    private var cachedSealKey: SymmetricKey?

    public init(fileURL: URL? = nil, secretBackend: SecretBackend? = nil) {
        if let fileURL = fileURL {
            self.fileURL = fileURL
            self.secretBackend = secretBackend ?? HostVaultSecretBackend(directoryURL: fileURL.deletingLastPathComponent())
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? URL(fileURLWithPath: PathUtils.realUserHome())
                    .appendingPathComponent("Library", isDirectory: true)
                    .appendingPathComponent("Application Support", isDirectory: true)
            let dir = appSupport.appendingPathComponent("Sidehatch", isDirectory: true)
            self.fileURL = dir.appendingPathComponent("policies.sealed.json")
            self.secretBackend = secretBackend ?? HostVaultSecretBackend(directoryURL: dir)
        }
    }

    private func existingSealKey() throws -> SymmetricKey? {
        keyLock.lock()
        defer { keyLock.unlock() }
        if let cached = cachedSealKey {
            return cached
        }
        if let existing = try secretBackend.getSecret(account: sealAccount, service: sealService), existing.count == 32 {
            let key = SymmetricKey(data: existing)
            cachedSealKey = key
            return key
        }
        return nil
    }

    private func loadOrCreateSealKey() throws -> SymmetricKey {
        if let key = try existingSealKey() {
            return key
        }
        keyLock.lock()
        defer { keyLock.unlock() }
        if let cached = cachedSealKey {
            return cached
        }
        let fresh = SymmetricKey(size: .bits256)
        let raw = fresh.withUnsafeBytes { Data($0) }
        try secretBackend.setSecret(raw, account: sealAccount, service: sealService)
        cachedSealKey = fresh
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

        // One-time seamless migration from legacy Keychain-sealed policy file into HostVaultSecretBackend:
        // Only runs when no vault seal key exists yet AND the policy file is owned by the current UID with safe permissions.
        if try existingSealKey() == nil, ProcessRunner.verifyOwnerAndPermissions(path: fileURL.path) == nil {
            let migrated = try JSONDecoder().decode(PolicyStoreData.self, from: payload)
            try save(migrated)
            return migrated
        }

        let key = try loadOrCreateSealKey()
        let mac = HMAC<SHA256>.authenticationCode(for: payload, using: key)
        let expectedHex = mac.map { String(format: "%02x", $0) }.joined()
        guard expectedHex.lowercased() == envelope.hmacHex.lowercased() else {
            throw PolicyStoreError.tamperDetected(fileURL.path)
        }
        return try JSONDecoder().decode(PolicyStoreData.self, from: payload)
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
        guard let data = try secretBackend.getSecret(account: name, service: SecretVaultConstants.secretsService) else {
            return nil
        }
        return String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public func setStringSecret(_ value: String, name: String) throws {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = trimmed.data(using: .utf8) else { return }
        try secretBackend.setSecret(data, account: name, service: SecretVaultConstants.secretsService)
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
