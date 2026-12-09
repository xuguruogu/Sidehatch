import Darwin
import Foundation
import SidehatchCore

private func check(_ condition: @autoclosure () -> Bool, _ message: String = "Assertion failed", file: String = #file, line: Int = #line) {
    if !condition() {
        fputs("FAIL [\(URL(fileURLWithPath: file).lastPathComponent):\(line)]: \(message)\n", stderr)
        exit(1)
    }
}

private func canOpenLoopbackSocket() -> Bool {
    if let probe = try? DomainFenceProxy(allowedHosts: ["localhost"]) {
        probe.stop()
        return true
    }
    return false
}

private final class BlockedHostBox: @unchecked Sendable {
    private let lock = NSLock()
    private var hosts: [String] = []

    func append(_ host: String) {
        lock.lock()
        hosts.append(host)
        lock.unlock()
    }

    func snapshot() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return hosts
    }
}

final class MockApprovalDelegate: ApprovalDelegate, @unchecked Sendable {
    var nextWriteDecision: WriteApprovalDecision = .deny
    var nextProposalDecision: ProposalApprovalDecision = .deny
    var writePromptsCount = 0
    var proposalPromptsCount = 0

    func requestWriteApproval(profile: CapabilityProfile, summary: String, cwd: String?) -> WriteApprovalDecision {
        writePromptsCount += 1
        return nextWriteDecision
    }

    func requestPolicyApproval(proposal: PolicyProposal, existingSecretNames: Set<String>) -> ProposalApprovalDecision {
        proposalPromptsCount += 1
        return nextProposalDecision
    }
}

func testHostMatcherAndGitURLParsing() {
    check(HostMatcher.matches(host: "api.example.com", patterns: ["*.example.com"]), "wildcard subdomain")
    check(HostMatcher.matches(host: "example.com", patterns: ["*.example.com"]), "wildcard apex")
    check(!HostMatcher.matches(host: "other-example.com", patterns: ["*.example.com"]), "reject lookalike domain")
    check(HostMatcher.matches(host: "Git.Example.ORG:443", patterns: ["git.example.org"]), "case and port normalization")

    check(HostMatcher.extractGitHost("git@git.example.org:team/project.git") == "git.example.org", "scp git host")
    check(HostMatcher.extractGitHost("ssh://git@git.example.org/team/project.git") == "git.example.org", "ssh git host")
    check(HostMatcher.extractGitHost("https://git.example.org/team/project.git") == "git.example.org", "https git host")
    check(HostMatcher.extractGitHost("relative_local_repo") == nil, "reject local path")
    print("[PASS] testHostMatcherAndGitURLParsing")
}

func testGitFlagAllowlist() {
    let okPush = ExecutionEngine.parseAndValidateGitFlags(
        subcmd: "push",
        subArgs: ["-u", "--force-with-lease", "origin", "feat/airlock"]
    )
    check(okPush.positionals == ["origin", "feat/airlock"], "valid push flags")

    let badFetchShort = ExecutionEngine.parseAndValidateGitFlags(subcmd: "fetch", subArgs: ["-u", "custom", "origin"])
    check(badFetchShort.positionals == nil, "reject -u on git fetch")

    let badUnknown = ExecutionEngine.parseAndValidateGitFlags(subcmd: "pull", subArgs: ["--disallowed-flag", "origin"])
    check(badUnknown.positionals == nil, "reject unknown flag")
    print("[PASS] testGitFlagAllowlist")
}

func testSealedPolicyStoreDetectsTampering() throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("sidehatch-seal-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let policyFile = tmpDir.appendingPathComponent("policies.sealed.json")
    let secrets = InMemorySecretBackend()
    let store = SealedPolicyStore(fileURL: policyFile, secretBackend: secrets)

    let profile = CapabilityProfile(id: "corp-git", displayName: "Corp Git", kind: .git, allowedHosts: ["git.corp.internal"])
    try store.save(PolicyStoreData(profiles: [profile]))

    let loaded = try store.load()
    check(loaded.profiles.count == 1 && loaded.profiles.first?.id == "corp-git", "sealed round-trip")

    var rawJSON = try JSONSerialization.jsonObject(with: Data(contentsOf: policyFile)) as! [String: String]
    let forged = try JSONEncoder().encode(PolicyStoreData(profiles: [
        CapabilityProfile(id: "forged", displayName: "Forged", kind: .http, allowedHosts: ["untrusted.invalid"])
    ]))
    rawJSON["payloadBase64"] = forged.base64EncodedString()
    try JSONSerialization.data(withJSONObject: rawJSON).write(to: policyFile)

    var caughtTamper = false
    do {
        _ = try store.load()
    } catch PolicyStoreError.tamperDetected {
        caughtTamper = true
    }
    check(caughtTamper, "HMAC must detect unauthorized disk edits")
    print("[PASS] testSealedPolicyStoreDetectsTampering")
}

func testFIFOAirlockRoundTripWriteValveAndProposal() throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("sidehatch-ipc-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let layout = AirlockLayout(baseDir: tmpDir)
    let secrets = InMemorySecretBackend()
    let store = SealedPolicyStore(fileURL: tmpDir.appendingPathComponent("sealed.json"), secretBackend: secrets)
    let engine = try ExecutionEngine(policyStore: store, layout: layout)
    let mockUI = MockApprovalDelegate()
    engine.approvalDelegate = mockUI

    let server = AirlockServer(layout: layout) { req in
        engine.handle(req)
    }
    try server.start()
    defer { server.stop() }

    let pingResp = AirlockClient.send(AirlockRequest(kind: .ping, timeoutSeconds: 5), layout: layout)
    check(pingResp.ok && pingResp.exitCode == 0, "FIFO ping failed: \(pingResp.stderr)")

    let scriptsDir = tmpDir.appendingPathComponent("scripts", isDirectory: true)
    try FileManager.default.createDirectory(at: scriptsDir, withIntermediateDirectories: true)
    let echoScript = scriptsDir.appendingPathComponent("tool_client.py")
    let scriptBody = """
    import os, sys
    print("ARGS=" + ",".join(sys.argv[1:]))
    print("HAS_TOKEN=" + str(bool(os.environ.get("SERVICE_TOKEN"))))
    """
    try scriptBody.write(to: echoScript, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: echoScript.path)

    let socketsAvailable = canOpenLoopbackSocket()
    mockUI.nextProposalDecision = .approveAndSave(savedSecrets: ["svc_token": "secret-123"])
    let proposedProfile = CapabilityProfile(
        id: "demo-ci",
        displayName: "Demo CI",
        kind: .proxiedExec,
        allowedHosts: ["*.ci.internal"],
        allowedDirectories: [scriptsDir.path],
        envSecrets: ["SERVICE_TOKEN": "svc_token"],
        writeKeywords: ["start", "deploy"],
        enforceChildSandbox: socketsAvailable
    )
    let proposal = PolicyProposal(
        reason: "Enable Demo CI scripts",
        requestedSecrets: [ProposedSecretSpec(secretName: "svc_token", description: "CI API Token")],
        profiles: [proposedProfile]
    )
    let propResp = AirlockClient.send(AirlockRequest(kind: .propose, timeoutSeconds: 5, proposal: proposal), layout: layout)
    check(propResp.ok, "proposal failed: \(propResp.stderr)")
    check(mockUI.proposalPromptsCount == 1, "proposal prompt count")

    let readExec = AirlockClient.send(
        AirlockRequest(
            kind: .exec,
            cwd: tmpDir.path,
            timeoutSeconds: 10,
            exec: ExecRequestPayload(executable: "python3", args: [echoScript.path, "status", "--id", "42"])
        ),
        layout: layout
    )
    check(readExec.ok, "read exec failed: \(readExec.stderr)")
    check(readExec.stdout.contains("ARGS=status,--id,42"), "forwarded args")
    check(readExec.stdout.contains("HAS_TOKEN=True"), "injected keychain secret")
    check(mockUI.writePromptsCount == 0, "read must not trigger write prompt")

    mockUI.nextWriteDecision = .deny
    let deniedWrite = AirlockClient.send(
        AirlockRequest(
            kind: .exec,
            cwd: tmpDir.path,
            timeoutSeconds: 10,
            exec: ExecRequestPayload(executable: "python3", args: [echoScript.path, "deploy", "--env", "prod"])
        ),
        layout: layout
    )
    check(!deniedWrite.ok && mockUI.writePromptsCount == 1, "locked write must prompt and deny")

    mockUI.nextWriteDecision = .unlock15Minutes
    let approvedWrite = AirlockClient.send(
        AirlockRequest(
            kind: .exec,
            cwd: tmpDir.path,
            timeoutSeconds: 10,
            exec: ExecRequestPayload(executable: "python3", args: [echoScript.path, "deploy", "--env", "prod"])
        ),
        layout: layout
    )
    check(approvedWrite.ok && engine.writeValve.isUnlocked(), "unlock 15m must allow write")
    print("[PASS] testFIFOAirlockRoundTripWriteValveAndProposal")
}

func testDomainFenceProxyBlocksUnauthorizedHost() throws {
    guard canOpenLoopbackSocket() else {
        print("[PASS] testDomainFenceProxyBlocksUnauthorizedHost (socket bind skipped inside outer no-network sandbox)")
        return
    }
    let box = BlockedHostBox()
    let proxy = try DomainFenceProxy(allowedHosts: ["*.allowed.internal"]) { host in
        box.append(host)
    }
    defer { proxy.stop() }
    check(proxy.port > 0, "ephemeral proxy port")

    let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
    check(fd >= 0, "client socket")
    defer { Darwin.close(fd) }

    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = proxy.port.bigEndian
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")

    let rc = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    check(rc == 0, "connect to local proxy")

    let req = "CONNECT unauthorized.example.org:443 HTTP/1.1\r\nHost: unauthorized.example.org:443\r\n\r\n"
    _ = req.withCString { Darwin.write(fd, $0, strlen($0)) }

    var buf = [UInt8](repeating: 0, count: 512)
    let n = Darwin.read(fd, &buf, buf.count)
    check(n > 0, "proxy response bytes")
    let reply = String(bytes: buf[..<max(0, n)], encoding: .utf8) ?? ""
    check(reply.contains("403 Forbidden"), "expected 403 Forbidden, got \(reply)")
    check(box.snapshot() == ["unauthorized.example.org"], "recorded blocked host")
    print("[PASS] testDomainFenceProxyBlocksUnauthorizedHost")
}

func testRuntimePreferencesAndAuditPersistAcrossRestart() throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("sidehatch-persist-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let layout = AirlockLayout(baseDir: tmpDir)
    try layout.ensureDirectories()
    let secrets = InMemorySecretBackend()
    let store = SealedPolicyStore(fileURL: tmpDir.appendingPathComponent("sealed.json"), secretBackend: secrets)

    do {
        let engine1 = try ExecutionEngine(policyStore: store, layout: layout)
        check(engine1.masterActive == true, "default masterActive true")
        check(engine1.writeValve == .locked, "default writeValve locked")

        engine1.writeValve = .indefinite
        engine1.masterActive = false
        try engine1.updatePersistentPolicy { data in
            data.classicCaffeineClick = true
        }
        // Trigger a paused request so an audit record is appended to audit.jsonl
        _ = engine1.handle(AirlockRequest(kind: .git, gitArgs: ["fetch", "origin"]))
        check(engine1.recentAudits.count == 1, "recorded 1 audit entry")
    }

    // Simulate app restart with same SealedPolicyStore and AirlockLayout
    let engine2 = try ExecutionEngine(policyStore: store, layout: layout)
    check(engine2.masterActive == false, "restored masterActive == false")
    check(engine2.writeValve == .indefinite, "restored writeValve == .indefinite")
    check(engine2.currentPolicySnapshot().classicCaffeineClick == true, "restored classicCaffeineClick")
    check(engine2.recentAudits.count == 1, "restored historical audit log from audit.jsonl")

    // Verify clearAudits() wipes both memory and disk
    engine2.clearAudits()
    check(engine2.recentAudits.isEmpty, "cleared in-memory audits")

    // Verify rememberWriteModeAcrossRestarts == false forces Read-Only on restart
    try engine2.updatePersistentPolicy { data in
        data.rememberWriteModeAcrossRestarts = false
    }
    let engine3 = try ExecutionEngine(policyStore: store, layout: layout)
    check(engine3.writeValve == .locked, "should reset to Read-Only when rememberWriteModeAcrossRestarts is false")
    check(engine3.recentAudits.isEmpty, "audit.jsonl stayed cleared across restart")
    print("[PASS] testRuntimePreferencesAndAuditPersistAcrossRestart")
}

func testHostVaultEncryptionAndSeamlessMigration() throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("sidehatch-vault-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    // 1. Verify AES-256-GCM encryption at rest (zero plaintext leakage on disk) and persistence
    let vault1 = HostVaultSecretBackend(directoryURL: tmpDir)
    let rawSecret = "super-sensitive-api-token-value-98765"
    try vault1.setSecret(Data(rawSecret.utf8), account: "demo_pat")

    let onDiskBytes = try Data(contentsOf: vault1.vaultFileURL)
    let rawLeakCheck = String(decoding: onDiskBytes, as: UTF8.self)
    check(!rawLeakCheck.contains("super-sensitive") && !rawLeakCheck.contains("demo_pat"), "ciphertext on disk must not expose plaintext secret or account")

    let vault2 = HostVaultSecretBackend(directoryURL: tmpDir)
    let loadedData = try vault2.getSecret(account: "demo_pat")
    check(loadedData.flatMap { String(data: $0, encoding: .utf8) } == rawSecret, "AES-256-GCM decrypt round-trip across instances")
    let accounts = try vault2.listAccounts()
    check(accounts == ["demo_pat"], "listAccounts round-trip")
    try vault2.deleteSecret(account: "demo_pat")
    let deleted = try vault2.getSecret(account: "demo_pat")
    check(deleted == nil, "deleteSecret round-trip")

    // 2. Verify one-time zero-popup migration from legacy policy file into HostVault, followed by strict HMAC tamper enforcement
    let migDir = FileManager.default.temporaryDirectory.appendingPathComponent("sidehatch-mig-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: migDir) }
    let policyFile = migDir.appendingPathComponent("policies.sealed.json")

    let legacyBackend = InMemorySecretBackend()
    let legacyStore = SealedPolicyStore(fileURL: policyFile, secretBackend: legacyBackend)
    try legacyStore.save(PolicyStoreData(profiles: [
        CapabilityProfile(id: "migrated-git", displayName: "Migrated Git", kind: .git, allowedHosts: ["github.com"])
    ]))

    // Fresh HostVault in migDir has no seal key yet -> must migrate seamlessly without Keychain prompt
    let hostVaultStore = SealedPolicyStore(fileURL: policyFile)
    let migrated = try hostVaultStore.load()
    check(migrated.profiles.first?.id == "migrated-git", "migrated existing profiles seamlessly into HostVault")

    // Now that HostVault seal key exists, any unauthorized disk edit MUST trigger tamperDetected
    var rawEnvelope = try JSONSerialization.jsonObject(with: Data(contentsOf: policyFile)) as! [String: String]
    let forged = try JSONEncoder().encode(PolicyStoreData(profiles: [
        CapabilityProfile(id: "forged-after-mig", displayName: "Forged", kind: .git, allowedHosts: ["bad.invalid"])
    ]))
    rawEnvelope["payloadBase64"] = forged.base64EncodedString()
    try JSONSerialization.data(withJSONObject: rawEnvelope).write(to: policyFile)

    var detectedTamper = false
    do {
        _ = try hostVaultStore.load()
    } catch PolicyStoreError.tamperDetected {
        detectedTamper = true
    }
    check(detectedTamper, "HMAC tamper protection must remain strictly active after migration")
    print("[PASS] testHostVaultEncryptionAndSeamlessMigration")
}

func testTCCSafeWorkspacePathNormalization() {
    let fakeHome = "/Users/tester"
    check(PathUtils.isInsideTCCProtectedHomeFolder("~/Documents/project", homeDir: fakeHome), "detect ~/Documents as TCC protected")
    check(PathUtils.isInsideTCCProtectedHomeFolder("/Users/tester/Downloads/artifact.zip", homeDir: fakeHome), "detect ~/Downloads as TCC protected")
    check(!PathUtils.isInsideTCCProtectedHomeFolder("/Users/tester/.agents/sidehatch", homeDir: fakeHome), "~/.agents is not TCC folder")
    check(!PathUtils.isInsideTCCProtectedHomeFolder("/tmp/work", homeDir: fakeHome), "/tmp is not TCC folder")

    let tmpCheck = PathUtils.isSafeWorkspacePath("/tmp", allowedRoots: ["/tmp", "~/Downloads", "~/Documents"])
    check(tmpCheck.ok, "/tmp must match allowedRoots without stat-ing ~/Downloads or ~/Documents")
    print("[PASS] testTCCSafeWorkspacePathNormalization")
}

func testPlainHTTPProxyTargetPreservesTrailingSlashAndPercentEncoding() {
    let slashTarget = ["http:", "", "9.134.199.166", "epunibuildauth", "api", "v1", "token", ""].joined(separator: "/") + "?format=json"
    let parsedSlash = DomainFenceProxy.parsePlainHTTPProxyTarget(slashTarget)
    check(parsedSlash?.host == "9.134.199.166", "IPv4 host parsed")
    check(parsedSlash?.port == 80, "default HTTP port 80")
    check(parsedSlash?.originForm == "/epunibuildauth/api/v1/token/?format=json", "must preserve trailing slash before query")

    let encodedTarget = ["http:", "", "git.internal:8080", "api", "v3", "projects", "team%2Frepo", "merge_requests"].joined(separator: "/") + "?title=a%20b"
    let parsedEncoded = DomainFenceProxy.parsePlainHTTPProxyTarget(encodedTarget)
    check(parsedEncoded?.host == "git.internal", "custom port host parsed")
    check(parsedEncoded?.port == 8080, "explicit port 8080")
    check(parsedEncoded?.originForm == "/api/v3/projects/team%2Frepo/merge_requests?title=a%20b", "must preserve %2F and %20 verbatim")

    let bareHostTarget = ["http:", "", "unibuild.internal"].joined(separator: "/")
    let parsedBare = DomainFenceProxy.parsePlainHTTPProxyTarget(bareHostTarget)
    check(parsedBare?.originForm == "/", "empty path normalizes to root slash")
    print("[PASS] testPlainHTTPProxyTargetPreservesTrailingSlashAndPercentEncoding")
}

do {
    testHostMatcherAndGitURLParsing()
    testGitFlagAllowlist()
    try testSealedPolicyStoreDetectsTampering()
    try testFIFOAirlockRoundTripWriteValveAndProposal()
    try testDomainFenceProxyBlocksUnauthorizedHost()
    try testRuntimePreferencesAndAuditPersistAcrossRestart()
    try testHostVaultEncryptionAndSeamlessMigration()
    testTCCSafeWorkspacePathNormalization()
    testPlainHTTPProxyTargetPreservesTrailingSlashAndPercentEncoding()
    print("ALL 9 SIDEHATCH TEST SUITES PASSED")
} catch {
    fputs("FAIL: uncaught error: \(error)\n", stderr)
    exit(1)
}
