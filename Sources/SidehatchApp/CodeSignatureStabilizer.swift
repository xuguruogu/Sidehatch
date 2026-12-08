import AppKit
import Foundation
import SidehatchCore

/// Promotes an ad-hoc (`codesign -s -`, `cdhash`-bound) Sidehatch.app bundle to a persistent
/// local self-signed code-signing identity (`Sidehatch Local Signer`) stored in an isolated
/// signing keychain under `Application Support/Sidehatch/signing.keychain-db`.
///
/// Why this matters on macOS:
/// When an app is ad-hoc signed, macOS TCC (`tccd`) binds folder grants (`Documents`, `Downloads`, `Desktop`)
/// to the exact binary `cdhash`, forcing repetitive folder authorization popups after every rebuild.
/// Signing with a persistent local certificate stabilizes the Designated Requirement to
/// `identifier "dev.sidehatch.app" and certificate ...` so macOS remembers folder grants across upgrades.
public enum CodeSignatureStabilizer {
    public static let certCommonName = "Sidehatch Local Signer"
    private static let stabilizedFlag = "--stabilized-once"
    private static let keychainPasswordAccount = "local-codesign-kc-pass-v1"

    private static func systemBinTool(_ name: String) -> String {
        URL(fileURLWithPath: "/", isDirectory: true)
            .appendingPathComponent("usr", isDirectory: true)
            .appendingPathComponent("bin", isDirectory: true)
            .appendingPathComponent(name)
            .path
    }

    /// Returns `true` if this call re-signed the bundle and launched a replacement instance
    /// (meaning the caller should exit immediately without starting duplicate UI/listeners).
    public static func stabilizeAndRelaunchIfAdHoc(policyStore: SealedPolicyStore) -> Bool {
        guard !CommandLine.arguments.contains(stabilizedFlag) else {
            return false
        }

        let bundleURL = Bundle.main.bundleURL
        let bundlePath = bundleURL.path
        guard bundlePath.hasSuffix(".app"),
              FileManager.default.isWritableFile(atPath: bundlePath),
              isCurrentlyAdHocSigned(bundlePath: bundlePath) else {
            return false
        }

        let supportDir = policyStore.fileURL.deletingLastPathComponent()
        let signingKeychainURL = supportDir.appendingPathComponent("signing.keychain-db")

        guard let kcPassword = try? loadOrCreateSigningKeychainPassword(policyStore: policyStore) else {
            return false
        }

        guard ensureSigningIdentity(at: signingKeychainURL, password: kcPassword, supportDir: supportDir) else {
            return false
        }

        let codesignBin = systemBinTool("codesign")
        let signRes = ProcessRunner.runSubprocess(
            executable: codesignBin,
            args: [
                "--force", "--deep",
                "--keychain", signingKeychainURL.path,
                "-s", certCommonName,
                bundlePath
            ],
            cwd: supportDir.path,
            env: ProcessRunner.buildHostEnvironment(envFiles: []),
            timeout: 20
        )
        guard signRes.exitCode == 0,
              !isCurrentlyAdHocSigned(bundlePath: bundlePath),
              verifyBundleSignature(bundlePath: bundlePath) else {
            return false
        }

        // Relaunch once so the running kernel process carries the stable certificate-anchored identity
        let cfg = NSWorkspace.OpenConfiguration()
        cfg.createsNewApplicationInstance = true
        cfg.arguments = ["--replace", stabilizedFlag]
        let sem = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var launched = false
        NSWorkspace.shared.openApplication(at: bundleURL, configuration: cfg) { runningApp, err in
            launched = (runningApp != nil && err == nil)
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + .seconds(3))
        return launched
    }

    private static func isCurrentlyAdHocSigned(bundlePath: String) -> Bool {
        let codesignBin = systemBinTool("codesign")
        let res = ProcessRunner.runSubprocess(
            executable: codesignBin,
            args: ["-d", "-r-", bundlePath],
            cwd: nil,
            env: ProcessRunner.buildHostEnvironment(envFiles: []),
            timeout: 5
        )
        let combined = res.stdout + "\n" + res.stderr
        return combined.contains("cdhash H\"")
    }

    private static func verifyBundleSignature(bundlePath: String) -> Bool {
        let codesignBin = systemBinTool("codesign")
        let res = ProcessRunner.runSubprocess(
            executable: codesignBin,
            args: ["--verify", "--deep", "--strict", bundlePath],
            cwd: nil,
            env: ProcessRunner.buildHostEnvironment(envFiles: []),
            timeout: 10
        )
        return res.exitCode == 0
    }

    private static func loadOrCreateSigningKeychainPassword(policyStore: SealedPolicyStore) throws -> String {
        if let existing = try policyStore.secretBackend.getSecret(
            account: keychainPasswordAccount,
            service: SecretVaultConstants.sealService
        ),
           let str = String(data: existing, encoding: .utf8), !str.isEmpty {
            return str
        }
        let generated = UUID().uuidString.replacingOccurrences(of: "-", with: "")
            + UUID().uuidString.replacingOccurrences(of: "-", with: "")
        try policyStore.secretBackend.setSecret(
            Data(generated.utf8),
            account: keychainPasswordAccount,
            service: SecretVaultConstants.sealService
        )
        return generated
    }

    private static func ensureSigningIdentity(at keychainURL: URL, password: String, supportDir: URL) -> Bool {
        let securityBin = systemBinTool("security")
        let opensslBin = systemBinTool("openssl")
        let env = ProcessRunner.buildHostEnvironment(envFiles: [])

        try? FileManager.default.createDirectory(
            at: supportDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )

        if FileManager.default.fileExists(atPath: keychainURL.path) {
            _ = ProcessRunner.runSubprocess(
                executable: securityBin,
                args: ["unlock-keychain", "-p", password, keychainURL.path],
                cwd: supportDir.path,
                env: env,
                timeout: 5
            )
            let check = ProcessRunner.runSubprocess(
                executable: securityBin,
                args: ["find-identity", "-v", "-p", "codesigning", keychainURL.path],
                cwd: supportDir.path,
                env: env,
                timeout: 5
            )
            if check.stdout.contains(certCommonName) {
                return true
            }
        }

        // Snapshot user's existing keychain search list so creating an isolated signing keychain never alters it
        let beforeList = currentKeychainSearchList(securityBin: securityBin, env: env)

        let tmpWork = supportDir.appendingPathComponent(".cert-gen-\(ProcessInfo.processInfo.processIdentifier)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpWork) }
        try? FileManager.default.createDirectory(at: tmpWork, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])

        let cnfURL = tmpWork.appendingPathComponent("codesign.cnf")
        let keyURL = tmpWork.appendingPathComponent("key.pem")
        let certURL = tmpWork.appendingPathComponent("cert.pem")
        let p12URL = tmpWork.appendingPathComponent("signer.p12")

        let cnf = """
        [req]
        distinguished_name = dn
        x509_extensions = v3_code
        prompt = no
        [dn]
        CN = \(certCommonName)
        O = Sidehatch Local Development
        [v3_code]
        basicConstraints = critical,CA:FALSE
        keyUsage = critical,digitalSignature
        extendedKeyUsage = critical,codeSigning
        subjectKeyIdentifier = hash
        """
        guard (try? cnf.write(to: cnfURL, atomically: true, encoding: .utf8)) != nil else {
            return false
        }

        let genReq = ProcessRunner.runSubprocess(
            executable: opensslBin,
            args: [
                "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", keyURL.path,
                "-out", certURL.path,
                "-days", "3650",
                "-config", cnfURL.path
            ],
            cwd: tmpWork.path,
            env: env,
            timeout: 15
        )
        guard genReq.exitCode == 0 else { return false }

        let genP12 = ProcessRunner.runSubprocess(
            executable: opensslBin,
            args: [
                "pkcs12", "-export",
                "-out", p12URL.path,
                "-inkey", keyURL.path,
                "-in", certURL.path,
                "-passout", "pass:\(password)"
            ],
            cwd: tmpWork.path,
            env: env,
            timeout: 10
        )
        guard genP12.exitCode == 0 else { return false }

        try? FileManager.default.removeItem(at: keychainURL)
        let createKC = ProcessRunner.runSubprocess(
            executable: securityBin,
            args: ["create-keychain", "-p", password, keychainURL.path],
            cwd: supportDir.path,
            env: env,
            timeout: 5
        )
        guard createKC.exitCode == 0 else { return false }
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: keychainURL.path)

        // Disable auto-lock timeout on the isolated signing keychain
        _ = ProcessRunner.runSubprocess(
            executable: securityBin,
            args: ["set-keychain-settings", keychainURL.path],
            cwd: supportDir.path,
            env: env,
            timeout: 5
        )
        _ = ProcessRunner.runSubprocess(
            executable: securityBin,
            args: ["unlock-keychain", "-p", password, keychainURL.path],
            cwd: supportDir.path,
            env: env,
            timeout: 5
        )

        let codesignBin = systemBinTool("codesign")
        let importRes = ProcessRunner.runSubprocess(
            executable: securityBin,
            args: [
                "import", p12URL.path,
                "-k", keychainURL.path,
                "-P", password,
                "-T", codesignBin
            ],
            cwd: supportDir.path,
            env: env,
            timeout: 10
        )
        guard importRes.exitCode == 0 else {
            restoreKeychainSearchListIfNeeded(beforeList, securityBin: securityBin, env: env)
            return false
        }

        _ = ProcessRunner.runSubprocess(
            executable: securityBin,
            args: [
                "set-key-partition-list",
                "-S", "apple-tool:,apple:,codesign:",
                "-s", "-k", password,
                keychainURL.path
            ],
            cwd: supportDir.path,
            env: env,
            timeout: 10
        )

        restoreKeychainSearchListIfNeeded(beforeList, securityBin: securityBin, env: env)

        let verify = ProcessRunner.runSubprocess(
            executable: securityBin,
            args: ["find-identity", "-v", "-p", "codesigning", keychainURL.path],
            cwd: supportDir.path,
            env: env,
            timeout: 5
        )
        return verify.stdout.contains(certCommonName)
    }

    private static func currentKeychainSearchList(securityBin: String, env: [String: String]) -> [String] {
        let res = ProcessRunner.runSubprocess(
            executable: securityBin,
            args: ["list-keychains", "-d", "user"],
            cwd: nil,
            env: env,
            timeout: 5
        )
        guard res.exitCode == 0 else { return [] }
        return res.stdout
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "\"")) }
            .filter { !$0.isEmpty }
    }

    private static func restoreKeychainSearchListIfNeeded(_ list: [String], securityBin: String, env: [String: String]) {
        guard !list.isEmpty else { return }
        _ = ProcessRunner.runSubprocess(
            executable: securityBin,
            args: ["list-keychains", "-d", "user", "-s"] + list,
            cwd: nil,
            env: env,
            timeout: 5
        )
    }
}
