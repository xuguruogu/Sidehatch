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
    private let lock = NSLock()
    var nextWriteDecision: WriteApprovalDecision = .deny
    var nextProposalDecision: ProposalApprovalDecision = .deny
    var simulatedPromptDelaySeconds: Double = 0.0
    var writePromptsCount = 0
    var proposalPromptsCount = 0

    func requestWriteApproval(profile: CapabilityProfile, summary: String, cwd: String?) -> WriteApprovalDecision {
        if simulatedPromptDelaySeconds > 0 {
            Thread.sleep(forTimeInterval: simulatedPromptDelaySeconds)
        }
        lock.lock()
        defer { lock.unlock() }
        writePromptsCount += 1
        return nextWriteDecision
    }

    func requestPolicyApproval(proposal: PolicyProposal, existingSecretNames: Set<String>) -> ProposalApprovalDecision {
        lock.lock()
        defer { lock.unlock() }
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
    if len(sys.argv) > 1 and sys.argv[1] == "fail-compile":
        sys.stderr.write("error: undefined symbol foo()\\n")
        sys.exit(3)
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

    // Orthogonal audit semantics: permitted command returning exit 3 must record allowed=true, exitCode=3, outcomeKind=.failed(3)
    let failedExec = AirlockClient.send(
        AirlockRequest(
            kind: .exec,
            cwd: tmpDir.path,
            timeoutSeconds: 10,
            exec: ExecRequestPayload(executable: "python3", args: [echoScript.path, "fail-compile"])
        ),
        layout: layout
    )
    check(!failedExec.ok && failedExec.exitCode == 3, "expected exit 3")
    if let latestAudit = engine.recentAudits.first {
        check(latestAudit.allowed == true, "permitted non-zero command must still have allowed == true")
        check(latestAudit.exitCode == 3, "recorded exitCode == 3")
        check(latestAudit.outcomeKind == .failed(3), "outcomeKind == .failed(3)")
        check((latestAudit.errorExcerpt ?? "").contains("undefined symbol"), "captured stderr errorExcerpt")
    } else {
        check(false, "missing audit entry")
    }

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
    check(engine.recentAudits.first?.outcomeKind == .blocked, "denied write must have outcomeKind == .blocked")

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
        _ = engine1.handle(AirlockRequest(kind: .git, gitArgs: ["fetch", "origin"]))
        check(engine1.recentAudits.count == 1, "recorded 1 audit entry")
    }

    let engine2 = try ExecutionEngine(policyStore: store, layout: layout)
    check(engine2.masterActive == false, "restored masterActive == false")
    check(engine2.writeValve == .indefinite, "restored writeValve == .indefinite")
    check(engine2.currentPolicySnapshot().classicCaffeineClick == true, "restored classicCaffeineClick")
    check(engine2.recentAudits.count == 1, "restored historical audit log from audit.jsonl")

    engine2.clearAudits()
    check(engine2.recentAudits.isEmpty, "cleared in-memory audits")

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

    let migDir = FileManager.default.temporaryDirectory.appendingPathComponent("sidehatch-mig-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: migDir) }
    let policyFile = migDir.appendingPathComponent("policies.sealed.json")

    let legacyBackend = InMemorySecretBackend()
    let legacyStore = SealedPolicyStore(fileURL: policyFile, secretBackend: legacyBackend)
    try legacyStore.save(PolicyStoreData(profiles: [
        CapabilityProfile(id: "migrated-git", displayName: "Migrated Git", kind: .git, allowedHosts: ["github.com"])
    ]))

    let hostVaultStore = SealedPolicyStore(fileURL: policyFile)
    let migrated = try hostVaultStore.load()
    check(migrated.profiles.first?.id == "migrated-git", "migrated existing profiles seamlessly into HostVault")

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

func testProcessGroupTimeoutKillsGrandchildrenWithoutPipeHang() throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("sidehatch-pgid-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let pidFile = tmpDir.appendingPathComponent("grandchild.pid")
    let pyScript = tmpDir.appendingPathComponent("spawn_stubborn_tree.py")
    let code = """
    import os, signal, subprocess, sys, time
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    child = subprocess.Popen(
        [sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"],
    )
    open(sys.argv[1], "w").write(str(child.pid))
    sys.stdout.write("READY\\n")
    sys.stdout.flush()
    time.sleep(60)
    """
    try code.write(to: pyScript, atomically: true, encoding: .utf8)

    let pyBin = ProcessRunner.resolveSystemTool("python3")
    let t0 = Date()
    let res = ProcessRunner.runSubprocess(
        executable: pyBin,
        args: [pyScript.path, pidFile.path],
        cwd: tmpDir.path,
        env: ProcessRunner.buildHostEnvironment(envFiles: []),
        timeout: 1.2
    )
    let elapsed = Date().timeIntervalSince(t0)

    check(res.exitCode == 124, "expected timeout exitCode 124, got \(res.exitCode)")
    check(elapsed < 6.0, "runSubprocess must not hang on open grandchild stdout pipe (elapsed=\(elapsed)s)")
    check(res.stdout.contains("READY"), "captured stdout before timeout")

    let rawPID = try String(contentsOf: pidFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
    if let gpid = Int32(rawPID), gpid > 1 {
        Thread.sleep(forTimeInterval: 0.1)
        let alive = (Darwin.kill(gpid, 0) == 0)
        if alive { _ = Darwin.kill(gpid, SIGKILL) }
        check(!alive, "grandchild process \(gpid) ignoring SIGTERM must be killed by process-group SIGKILL")
    } else {
        check(false, "grandchild PID was not recorded")
    }

    // Verify macOS `/usr/bin/python3` wrapper-spawned child gets full SIGTERM grace window to run cleanup trap
    let trapSentinel = tmpDir.appendingPathComponent("sigterm_cleanup.done")
    let trapScript = tmpDir.appendingPathComponent("sigterm_trap_test.py")
    let trapCode = """
    import signal, sys, time
    def on_term(signum, frame):
        time.sleep(0.25)
        open(sys.argv[1], "w").write("CLEANED_UP\\n")
        sys.exit(0)
    signal.signal(signal.SIGTERM, on_term)
    sys.stdout.write("TRAP_READY\\n")
    sys.stdout.flush()
    time.sleep(30)
    """
    try trapCode.write(to: trapScript, atomically: true, encoding: .utf8)
    let trapRes = ProcessRunner.runSubprocess(
        executable: pyBin,
        args: [trapScript.path, trapSentinel.path],
        cwd: tmpDir.path,
        env: ProcessRunner.buildHostEnvironment(envFiles: []),
        timeout: 1.0
    )
    check(trapRes.exitCode == 124, "expected timeout 124 for trap script")
    check(FileManager.default.fileExists(atPath: trapSentinel.path), "wrapper-spawned Python SIGTERM cleanup trap must finish before SIGKILL")
    print("[PASS] testProcessGroupTimeoutKillsGrandchildrenWithoutPipeHang")
}

func testConcurrentAtomicAuditAppendAndCorruptionSelfHeal() throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("sidehatch-audit-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let layout = AirlockLayout(baseDir: tmpDir)
    try layout.ensureDirectories()
    let store = SealedPolicyStore(fileURL: tmpDir.appendingPathComponent("sealed.json"), secretBackend: InMemorySecretBackend())

    // 1. Seed audit.jsonl with 2 valid lines interspersed with 2 torn fragments (`"}` and `}`)
    let e1 = try String(data: JSONEncoder().encode(AuditEntry(profileId: "p1", tier: .read, allowed: true, durationMs: 10, summary: "cmd 1", exitCode: 0)), encoding: .utf8)!
    let e2 = try String(data: JSONEncoder().encode(AuditEntry(profileId: "p2", tier: .read, allowed: false, durationMs: 250, summary: "legacy fail")), encoding: .utf8)!
    let corruptedSeed = "\(e1)\n\"}\n\(e2)\n}\n"
    try corruptedSeed.write(to: layout.auditLogURL, atomically: true, encoding: .utf8)

    let engine = try ExecutionEngine(policyStore: store, layout: layout)
    check(engine.recentAudits.count == 2, "self-heal must preserve both valid historical lines")
    check(engine.recentAudits.first?.outcomeKind == .failed(1), "legacy allowed=false without reason maps to .failed(1)")

    // 2. Hammer recordAudit concurrently from 24 threads (480 total records)
    let threads = 24
    let perThread = 20
    let group = DispatchGroup()
    for t in 0..<threads {
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            for k in 0..<perThread {
                engine.recordAudit(
                    AuditEntry(
                        profileId: "fkvsql-ci-docker",
                        tier: .read,
                        allowed: true,
                        durationMs: t * 10 + k,
                        summary: "ci_docker.py build --worktree /Users/tester/wt-\(t)-\(k) --mode debug",
                        exitCode: (k % 5 == 0) ? 1 : 0,
                        errorExcerpt: (k % 5 == 0) ? "ninja: build stopped" : nil
                    )
                )
            }
            group.leave()
        }
    }
    group.wait()

    let diskLines = try String(contentsOf: layout.auditLogURL, encoding: .utf8)
        .components(separatedBy: .newlines)
        .filter { !$0.isEmpty }
    let expectedTotal = 2 + threads * perThread
    check(diskLines.count == expectedTotal, "expected \(expectedTotal) lines on disk, got \(diskLines.count)")

    let decoder = JSONDecoder()
    for (idx, ln) in diskLines.enumerated() {
        let decoded = try? decoder.decode(AuditEntry.self, from: Data(ln.utf8))
        check(decoded != nil, "corrupted JSONL line at index \(idx): \(ln)")
    }
    print("[PASS] testConcurrentAtomicAuditAppendAndCorruptionSelfHeal")
}

func testSerializedWriteApprovalAndStaleIPCReaper() throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("sidehatch-conc-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let layout = AirlockLayout(baseDir: tmpDir)
    let store = SealedPolicyStore(fileURL: tmpDir.appendingPathComponent("sealed.json"), secretBackend: InMemorySecretBackend())
    let engine = try ExecutionEngine(policyStore: store, layout: layout)
    let mockUI = MockApprovalDelegate()
    mockUI.nextWriteDecision = .unlock15Minutes
    mockUI.simulatedPromptDelaySeconds = 0.15
    engine.approvalDelegate = mockUI

    let scriptsDir = tmpDir.appendingPathComponent("scripts", isDirectory: true)
    try FileManager.default.createDirectory(at: scriptsDir, withIntermediateDirectories: true)
    let script = scriptsDir.appendingPathComponent("writer.py")
    try "print('OK')\n".write(to: script, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)

    try engine.updatePersistentPolicy { data in
        data.profiles = [
            CapabilityProfile(
                id: "writer-prof",
                displayName: "Writer",
                kind: .proxiedExec,
                allowedHosts: ["localhost"],
                allowedDirectories: [scriptsDir.path],
                writeKeywords: ["push"],
                enforceChildSandbox: false
            )
        ]
    }
    engine.writeValve = .locked

    let server = AirlockServer(layout: layout) { req in engine.handle(req) }
    try server.start()
    defer { server.stop() }

    // 1. Fire 4 concurrent locked write requests -> must prompt ONLY ONCE and allow all 4!
    let wg = DispatchGroup()
    let lock = NSLock()
    nonisolated(unsafe) var okCount = 0
    for _ in 0..<4 {
        wg.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let r = AirlockClient.send(
                AirlockRequest(
                    kind: .exec,
                    cwd: tmpDir.path,
                    timeoutSeconds: 10,
                    exec: ExecRequestPayload(executable: "python3", args: [script.path, "push"])
                ),
                layout: layout
            )
            if r.ok {
                lock.lock()
                okCount += 1
                lock.unlock()
            }
            wg.leave()
        }
    }
    wg.wait()
    check(okCount == 4, "all 4 concurrent write requests should succeed after unlock15m (okCount=\(okCount))")
    check(mockUI.writePromptsCount == 1, "concurrent writes must coalesce to 1 modal prompt, got \(mockUI.writePromptsCount)")

    // 2. Verify stale IPC artifact reaper cleans dead-PID responses & FIFOs
    let deadReqID = "1700000000000_999998_DEADCAFE01"
    let leakedResp = layout.responsesDir.appendingPathComponent("\(deadReqID).json")
    let leakedFIFO = layout.runDir.appendingPathComponent("resp_\(deadReqID).fifo")
    try "{\"ok\":true,\"exitCode\":0,\"stdout\":\"\",\"stderr\":\"\"}".write(to: leakedResp, atomically: true, encoding: .utf8)
    AirlockLayout.ensureFIFO(at: leakedFIFO.path)

    let futureNow = Date().addingTimeInterval(45)
    server.reapStaleIPCArtifacts(now: futureNow, deadClientGraceSeconds: 10)
    check(!FileManager.default.fileExists(atPath: leakedResp.path), "reaped orphaned response file for dead client PID")
    check(!FileManager.default.fileExists(atPath: leakedFIFO.path), "reaped orphaned response FIFO for dead client PID")

    // 3. Verify reload safety gates (bundle verification + write gate + graceful callback)
    nonisolated(unsafe) var reloadTriggered = false
    let reloadSem = DispatchSemaphore(value: 0)
    engine.onReloadRequested = {
        reloadTriggered = true
        reloadSem.signal()
    }
    engine.bundlePathForVerification = tmpDir.appendingPathComponent("Missing.app").path
    let badBundleReload = AirlockClient.send(
        AirlockRequest(kind: .reload, timeoutSeconds: 5, reload: ReloadRequestPayload(waitForIdle: false)),
        layout: layout
    )
    check(!badBundleReload.ok && !reloadTriggered, "reload must abort if bundle integrity check fails")

    engine.bundlePathForVerification = nil
    let okReload = AirlockClient.send(
        AirlockRequest(kind: .reload, timeoutSeconds: 5, reload: ReloadRequestPayload(waitForIdle: true, graceSeconds: 1.0)),
        layout: layout
    )
    check(okReload.ok && okReload.stdout.contains("\"reloading\""), "reload must return clean acknowledgement before restart")
    check(reloadSem.wait(timeout: .now() + .seconds(2)) == .success && reloadTriggered, "onReloadRequested fired after response flush")
    print("[PASS] testSerializedWriteApprovalAndStaleIPCReaper")
}

func testLiveOutputStreaming7200sTimeoutAndShimPathExclusion() throws {
    check(ProcessRunner.maxAllowedTimeoutSeconds == 7200.0, "monorepo max timeout must be 7200s")
    let dirs = ProcessRunner.defaultSearchDirectories().map(\.path)
    check(!dirs.contains(where: { $0.hasSuffix("/.agents/sidehatch/shims") || $0.hasSuffix("/.agents/sidehatch/bin") }),
          "defaultSearchDirectories must exclude Sidehatch shims/bin to prevent recursive dispatch")

    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("sidehatch-stream-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let layout = AirlockLayout(baseDir: tmpDir)
    let store = SealedPolicyStore(fileURL: tmpDir.appendingPathComponent("sealed.json"), secretBackend: InMemorySecretBackend())
    let engine = try ExecutionEngine(policyStore: store, layout: layout)

    let scriptsDir = tmpDir.appendingPathComponent("scripts", isDirectory: true)
    try FileManager.default.createDirectory(at: scriptsDir, withIntermediateDirectories: true)
    let streamScript = scriptsDir.appendingPathComponent("ninja_progress.py")
    let scriptCode = """
    import sys, time
    sys.stdout.write("[1/3] Compiling part 1\\n")
    sys.stdout.flush()
    time.sleep(0.35)
    sys.stderr.write("warning: sample diagnostic\\n")
    sys.stderr.flush()
    time.sleep(0.35)
    sys.stdout.write("[3/3] Linking target\\n")
    sys.stdout.flush()
    """
    try scriptCode.write(to: streamScript, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: streamScript.path)

    try engine.updatePersistentPolicy { data in
        data.profiles = [
            CapabilityProfile(
                id: "stream-prof",
                displayName: "Stream Runner",
                kind: .proxiedExec,
                allowedHosts: ["localhost"],
                allowedDirectories: [scriptsDir.path],
                enforceChildSandbox: false
            )
        ]
    }

    let server = AirlockServer(layout: layout, handlerWithRequestID: { req, reqID in
        engine.handle(req, reqID: reqID)
    })
    try server.start()
    defer { server.stop() }

    let started = Date()
    nonisolated(unsafe) var firstChunkLatency: TimeInterval? = nil
    nonisolated(unsafe) var liveOut = Data()
    nonisolated(unsafe) var liveErr = Data()
    let chunkLock = NSLock()

    let resp = AirlockClient.send(
        AirlockRequest(
            kind: .exec,
            cwd: tmpDir.path,
            timeoutSeconds: 30,
            streamOutput: true,
            exec: ExecRequestPayload(executable: "python3", args: [streamScript.path])
        ),
        layout: layout
    ) { outChunk, errChunk in
        chunkLock.lock()
        if firstChunkLatency == nil && (!outChunk.isEmpty || !errChunk.isEmpty) {
            firstChunkLatency = Date().timeIntervalSince(started)
        }
        liveOut.append(outChunk)
        liveErr.append(errChunk)
        chunkLock.unlock()
    }
    let totalElapsed = Date().timeIntervalSince(started)

    check(resp.ok && resp.exitCode == 0, "streamed exec failed: \(resp.stderr)")
    check(resp.streamedLive == true, "response must mark streamedLive == true")
    if let first = firstChunkLatency {
        check(first < totalElapsed - 0.25, "first chunk (\(first)s) must arrive well before process exit (\(totalElapsed)s)")
    } else {
        check(false, "did not receive live output chunks before completion")
    }
    let outText = String(decoding: liveOut, as: UTF8.self)
    let errText = String(decoding: liveErr, as: UTF8.self)
    check(outText.contains("[1/3] Compiling part 1") && outText.contains("[3/3] Linking target"), "live stdout missing lines: \(outText)")
    check(errText.contains("warning: sample diagnostic"), "live stderr missing diagnostic: \(errText)")

    let remainingStreams = (try? FileManager.default.contentsOfDirectory(atPath: layout.streamsDir.path)) ?? []
    check(remainingStreams.isEmpty, "temporary stream files must be unlinked after completion, found \(remainingStreams)")
    print("[PASS] testLiveOutputStreaming7200sTimeoutAndShimPathExclusion")
}

func testToolPathPrecedenceErrorExcerptAndGitRetryClassification() {
    let oldPath = ProcessInfo.processInfo.environment["PATH"]
    defer {
        if let old = oldPath {
            setenv("PATH", old, 1)
        } else {
            unsetenv("PATH")
        }
    }

    // 1. Simulate LaunchServices GUI PATH (/usr/bin:/bin:/usr/sbin:/sbin): Homebrew must precede /usr/bin
    setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin", 1)
    let launchDirs = ProcessRunner.defaultSearchDirectories().map(\.path)
    if let brewIdx = launchDirs.firstIndex(of: "/opt/homebrew/bin"),
       let usrIdx = launchDirs.firstIndex(of: "/usr/bin") {
        check(brewIdx < usrIdx, "/opt/homebrew/bin (\(brewIdx)) must precede /usr/bin (\(usrIdx)) under LaunchServices PATH")
    } else {
        check(false, "missing /opt/homebrew/bin or /usr/bin in defaultSearchDirectories: \(launchDirs)")
    }

    // 2. Explicit non-system PATH entry must still take top precedence over Homebrew
    setenv("PATH", "/tmp/custom-toolchain-bin:/usr/bin:/bin", 1)
    let customDirs = ProcessRunner.defaultSearchDirectories().map(\.path)
    let expectedCustom = PathUtils.standardizedWithoutTouchingDisk("/tmp/custom-toolchain-bin")
    if let customIdx = customDirs.firstIndex(of: expectedCustom),
       let brewIdx = customDirs.firstIndex(of: "/opt/homebrew/bin") {
        check(customIdx < brewIdx, "custom non-system PATH entry must precede /opt/homebrew/bin")
    } else {
        check(false, "custom non-system PATH entry (\(expectedCustom)) missing from \(customDirs)")
    }

    // 3. Error excerpt must retain leading root-cause headline when trailing lines are generic boilerplate
    let multiLineGitErr = """
    ssh: connect to host 100.12.0.5 port 22: Connection reset by peer
    fatal: Could not read from remote repository.

    Please make sure you have the correct access rights
    and the repository exists.
    """
    let excerpt = ProcessRunner.extractErrorExcerpt(stderr: multiLineGitErr, stdout: "") ?? ""
    check(excerpt.contains("Connection reset by peer"), "excerpt must preserve leading ssh root cause: \(excerpt)")
    check(excerpt.contains("and the repository exists."), "excerpt must preserve final diagnostic line: \(excerpt)")

    // 3b. Pretty-printed JSON error output on stdout (when stderr is empty) must extract error/reason fields, never "{ | } | }"
    let prettyJSONErr = """
    {
      "ok": false,
      "module_name": "mmtestfkvsqlmetasvr",
      "blocked_stage": "unibuild_vcs_verification",
      "error": "code=200090 镜像状态未发布",
      "nested": {
        "detail": {
          "step": 1
        }
      }
    }
    """
    let jsonExcerpt = ProcessRunner.extractErrorExcerpt(stderr: "", stdout: prettyJSONErr) ?? ""
    check(jsonExcerpt.contains("200090") && jsonExcerpt.contains("blocked_stage"),
          "JSON stdout error excerpt must surface error & blocked_stage instead of braces, got: \(jsonExcerpt)")
    check(jsonExcerpt != "{ | } | }", "JSON stdout error excerpt must never collapse to braces")

    // 4. Transient vs permanent Git transport error classification
    check(ProcessRunner.isTransientGitTransportFailure(stderr: multiLineGitErr, exitCode: 128), "SSH connection reset must be retryable")
    check(!ProcessRunner.isTransientGitTransportFailure(stderr: "ERROR: Repository not found.\nfatal: Could not read from remote repository.", exitCode: 128), "Repository not found must not retry")
    check(!ProcessRunner.isTransientGitTransportFailure(stderr: "git@git.woa.com: Permission denied (publickey).\nfatal: Could not read from remote repository.", exitCode: 128), "publickey auth failure must not retry")
    check(!ProcessRunner.isTransientGitTransportFailure(stderr: multiLineGitErr, exitCode: 124), "timeout 124 must not retry")
    print("[PASS] testToolPathPrecedenceErrorExcerptAndGitRetryClassification")
}

func testLongWaitTimeoutInferenceAndZeroPollClientDisconnect() throws {
    // 1. Long-wait script timeout inference must prevent 300s premature termination
    let fleetBuildTimeout = ProcessRunner.inferDefaultExecTimeout(
        scriptOrExecPath: "/Users/tester/.agents/skills/devcloud-fleet/scripts/devcloud_fleet.py",
        args: ["build-test", "--local", "~/Documents/cpp/fkvsql", "--timeout", "180"]
    )
    check(fleetBuildTimeout == 7200.0, "devcloud_fleet.py build-test per-CTest --timeout 180 must NOT shrink 7200s outer timeout, got \(fleetBuildTimeout)")

    let handoffWaitTimeout = ProcessRunner.inferDefaultExecTimeout(
        scriptOrExecPath: "/Users/tester/.agents/skills/devcloud-fleet/scripts/devcloud_fleet.py",
        args: ["handoff-wait", "--task-id", "t1,t2", "--timeout", "2400"]
    )
    check(handoffWaitTimeout == 2520.0, "handoff-wait --timeout 2400 must add 120s cushion -> 2520s, got \(handoffWaitTimeout)")

    let handoffDefaultWait = ProcessRunner.inferDefaultExecTimeout(
        scriptOrExecPath: "/Users/tester/.agents/skills/devcloud-fleet/scripts/devcloud_fleet.py",
        args: ["handoff-wait", "--all-active"]
    )
    check(handoffDefaultWait == 7200.0, "handoff-wait default timeout must be 7200s, got \(handoffDefaultWait)")

    let p6nPollTimeout = ProcessRunner.inferDefaultExecTimeout(
        scriptOrExecPath: "/Users/tester/.agents/skills/p6n-release/scripts/p6n_ops.py",
        args: ["bin-rollout", "mmtestfkvsqlstore", "--build-id", "123", "--apply", "--poll"]
    )
    check(p6nPollTimeout == 3600.0, "p6n_ops.py --poll must default to 3600s, got \(p6nPollTimeout)")

    let clusterRolloutTimeout = ProcessRunner.inferDefaultExecTimeout(
        scriptOrExecPath: "/Users/tester/.agents/skills/fkvsql-ops/scripts/fkvsql_cluster_ops.py",
        args: ["rollout-stage", "mmtestfkvsql", "--stage", "store", "--apply", "--poll"]
    )
    check(clusterRolloutTimeout == 3600.0, "fkvsql_cluster_ops.py rollout-stage --poll must default to 3600s, got \(clusterRolloutTimeout)")

    let pbWaitBuildTimeout = ProcessRunner.inferDefaultExecTimeout(
        scriptOrExecPath: "/Users/tester/.agents/skills/patchbuild/scripts/pb_remote.py",
        args: ["wait-build", "24790001,24790002", "--for-release"]
    )
    check(pbWaitBuildTimeout == 7200.0, "pb_remote.py wait-build must default to 7200s, got \(pbWaitBuildTimeout)")

    let gongfengWaitTimeout = ProcessRunner.inferDefaultExecTimeout(
        scriptOrExecPath: "/Users/tester/.agents/skills/gongfeng/scripts/gongfeng.py",
        args: ["mr-wait", "wxg-infra/fkvsql", "--iid", "1479", "--land"]
    )
    check(gongfengWaitTimeout == 3600.0, "gongfeng.py mr-wait must default to 3600s, got \(gongfengWaitTimeout)")

    let perfWaitTimeout = ProcessRunner.inferDefaultExecTimeout(
        scriptOrExecPath: "/Users/tester/.agents/skills/weprofile/scripts/perf_ops.py",
        args: ["trigger", "mmtestfkvsqlstore", "--sbin", "mmtestfkvsqlstore", "--type", "on-cpu", "--wait"]
    )
    check(perfWaitTimeout == 1800.0, "perf_ops.py --wait must default to 1800s, got \(perfWaitTimeout)")

    let releasePipelineTimeout = ProcessRunner.inferDefaultExecTimeout(
        scriptOrExecPath: "/Users/tester/.agents/skills/fkvsql-ops/scripts/fkvsql_cluster_ops.py",
        args: ["release-pipeline", "mmtestfkvsql", "--apply"]
    )
    check(releasePipelineTimeout == 7200.0, "fkvsql_cluster_ops.py release-pipeline must default to 7200s, got \(releasePipelineTimeout)")

    // 2. Event-driven kqueue watchClientPID disconnect must terminate subprocess immediately (< 1.5s) with exitCode 130
    let pyBin = ProcessRunner.resolveSystemTool("python3")
    var dummyClientPID: pid_t = 0
    let dummyArgs: [UnsafeMutablePointer<CChar>?] = [strdup(pyBin), strdup("-c"), strdup("import time; time.sleep(0.25)"), nil]
    defer { for p in dummyArgs { if let p = p { free(p) } } }
    let dummyEnvMap = ProcessRunner.buildHostEnvironment(envFiles: [])
    let dummyEnv: [UnsafeMutablePointer<CChar>?] = dummyEnvMap.map { strdup("\($0.key)=\($0.value)") } + [nil]
    defer { for p in dummyEnv { if let p = p { free(p) } } }
    let spawnRc = pyBin.withCString { execPtr in
        dummyArgs.withUnsafeBufferPointer { aBuf in
            dummyEnv.withUnsafeBufferPointer { eBuf in
                Darwin.posix_spawn(&dummyClientPID, execPtr, nil, nil, aBuf.baseAddress, eBuf.baseAddress)
            }
        }
    }
    check(spawnRc == 0 && dummyClientPID > 0, "spawned dummy client process")
    DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .milliseconds(350)) {
        var st: Int32 = 0
        _ = Darwin.waitpid(dummyClientPID, &st, 0)
    }

    let t0 = Date()
    let disconnectRes = ProcessRunner.runSubprocess(
        executable: pyBin,
        args: ["-c", "import time; time.sleep(30)"],
        cwd: nil,
        env: dummyEnvMap,
        timeout: 30,
        watchClientPID: dummyClientPID
    )
    let disconnectElapsed = Date().timeIntervalSince(t0)
    check(disconnectRes.exitCode == 130, "expected exitCode 130 on client disconnect, got \(disconnectRes.exitCode)")
    check(disconnectElapsed < 3.0, "kqueue client-exit watcher must reap promptly without waiting 30s (elapsed=\(disconnectElapsed)s)")
    print("[PASS] testLongWaitTimeoutInferenceAndZeroPollClientDisconnect")
}

func testDetachedBackgroundJobsSurviveClientDisconnectAndHoldPowerAssertion() throws {
    // 1. Reference-counted PowerAssertionManager lifecycle (holds both System + Display assertions by default)
    let pwr = PowerAssertionManager()
    check(!pwr.isHeld && !pwr.isDisplaySleepPrevented && pwr.retainCountValue == 0, "power assertion initially idle")
    pwr.retain(reason: "unit test outer")
    check(pwr.isHeld && pwr.isDisplaySleepPrevented && pwr.retainCountValue == 1, "system + display assertions held after retain 1")
    pwr.retain(reason: "unit test nested")
    check(pwr.isHeld && pwr.isDisplaySleepPrevented && pwr.retainCountValue == 2, "system + display assertions held after retain 2")
    pwr.release()
    check(pwr.isHeld && pwr.isDisplaySleepPrevented && pwr.retainCountValue == 1, "system + display assertions still held after first release")
    pwr.release()
    check(!pwr.isHeld && !pwr.isDisplaySleepPrevented && pwr.retainCountValue == 0, "system + display assertions released when retain count returns to 0")

    // 2. End-to-end daemon-owned detached jobs (`bg`): multi-step pipeline, short-wait 75 without killing job,
    //    policy gate, fail-fast step skip, and explicit `bg cancel`
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("sidehatch-bg-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let layout = AirlockLayout(baseDir: tmpDir)
    let store = SealedPolicyStore(fileURL: tmpDir.appendingPathComponent("sealed.json"), secretBackend: InMemorySecretBackend())
    let engine = try ExecutionEngine(policyStore: store, layout: layout)
    engine.writeValve = .indefinite

    let scriptsDir = tmpDir.appendingPathComponent("scripts", isDirectory: true)
    try FileManager.default.createDirectory(at: scriptsDir, withIntermediateDirectories: true)
    let pipelineScript = scriptsDir.appendingPathComponent("pipeline_step.py")
    let scriptCode = """
    import sys, time
    mode = sys.argv[1]
    label = sys.argv[2] if len(sys.argv) > 2 else "default"
    sys.stdout.write(f"START:{mode}:{label}\\n")
    sys.stdout.flush()
    if mode == "sleep":
        dur = float(sys.argv[3])
        time.sleep(dur)
        sys.stdout.write(f"DONE:{mode}:{label}\\n")
        sys.stdout.flush()
    elif mode == "fail":
        sys.stderr.write(f"ERROR:{label} verification failed\\n")
        sys.stderr.flush()
        sys.exit(7)
    """
    try scriptCode.write(to: pipelineScript, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: pipelineScript.path)

    try engine.updatePersistentPolicy { data in
        data.profiles = [
            CapabilityProfile(
                id: "bg-prof",
                displayName: "BG Pipeline",
                kind: .proxiedExec,
                allowedHosts: ["localhost"],
                allowedDirectories: [scriptsDir.path],
                writeKeywords: ["deploy"],
                enforceChildSandbox: false
            )
        ]
    }

    let server = AirlockServer(layout: layout, handlerWithRequestID: { req, reqID in
        engine.handle(req, reqID: reqID)
    })
    try server.start()
    defer { server.stop() }

    // 2a. Unauthorized script path outside allowedDirectories must be rejected upfront before detaching
    let badStart = AirlockClient.send(
        AirlockRequest(
            kind: .bg,
            cwd: tmpDir.path,
            timeoutSeconds: 10,
            bg: DetachedJobRequestPayload(
                action: .start,
                jobId: "unauthorized-job",
                steps: [DetachedJobStepSpec(label: "bad", exec: ExecRequestPayload(executable: "python3", args: ["/tmp/nonexistent_untrusted.py"]))]
            )
        ),
        layout: layout
    )
    check(!badStart.ok && badStart.exitCode == 2, "unauthorized bg start must fail upfront")

    // 2b. Start 2-step detached pipeline; pass a dead client PID on `start` requestID to prove client death does NOT kill detached job!
    let startReq = AirlockRequest(
        kind: .bg,
        cwd: tmpDir.path,
        timeoutSeconds: 10,
        bg: DetachedJobRequestPayload(
            action: .start,
            jobId: "release-pipeline-1",
            steps: [
                DetachedJobStepSpec(label: "build", exec: ExecRequestPayload(executable: "python3", args: [pipelineScript.path, "sleep", "build", "0.65"])),
                DetachedJobStepSpec(label: "rollout", exec: ExecRequestPayload(executable: "python3", args: [pipelineScript.path, "sleep", "rollout", "0.45"]))
            ]
        )
    )
    let startResp = engine.handle(startReq, reqID: "1700000000000_999997_DEADCLIENT")
    check(startResp.ok && startResp.stdout.contains("\"release-pipeline-1\""), "detached job started: \(startResp.stderr)")
    check(engine.keepAwake == .off && engine.isHoldingSleepAssertion && engine.isHoldingDisplaySleepAssertion,
          "Auto-Only active bg job must hold BOTH system and display assertions to prevent screen-off link drops")
    check(engine.activeBackgroundJobsCount == 1, "activeBackgroundJobsCount must equal 1")

    // Toggling --system-only during an active bg job must drop display assertion while keeping system assertion held
    _ = engine.handle(AirlockRequest(kind: .awake, timeoutSeconds: 5, awake: AwakeRequestPayload(action: .status, preventDisplaySleep: false)))
    check(engine.isHoldingSleepAssertion && !engine.isHoldingDisplaySleepAssertion,
          "active bg job under --system-only must hold system assertion without display assertion")
    _ = engine.handle(AirlockRequest(kind: .awake, timeoutSeconds: 5, awake: AwakeRequestPayload(action: .status, preventDisplaySleep: true)))
    check(engine.isHoldingSleepAssertion && engine.isHoldingDisplaySleepAssertion,
          "re-enabling --display during active bg job must immediately re-acquire display assertion")

    // Short `bg wait` window (0.2s) expires with exit 75 (`wait_expired: true`) while job keeps running uninterrupted
    let peekWait = AirlockClient.send(
        AirlockRequest(
            kind: .bg,
            cwd: tmpDir.path,
            timeoutSeconds: 5,
            bg: DetachedJobRequestPayload(action: .wait, jobId: "release-pipeline-1", waitTimeoutSeconds: 0.2, tailLines: 20)
        ),
        layout: layout
    )
    check(peekWait.exitCode == DetachedJobManager.exitStillRunning, "short bg wait must return 75 when still running, got \(peekWait.exitCode)")
    check(peekWait.stdout.contains("\"wait_expired\" : true") && peekWait.stdout.contains("\"running\""), "short bg wait must report wait_expired + running")

    // Full `bg wait` completes with exit 0 and both steps' output
    let fullWait = AirlockClient.send(
        AirlockRequest(
            kind: .bg,
            cwd: tmpDir.path,
            timeoutSeconds: 10,
            bg: DetachedJobRequestPayload(action: .wait, jobId: "release-pipeline-1", waitTimeoutSeconds: 8.0, tailLines: 40)
        ),
        layout: layout
    )
    check(fullWait.ok && fullWait.exitCode == 0, "full bg wait must succeed: \(fullWait.stdout) \(fullWait.stderr)")
    check(fullWait.stdout.contains("DONE:sleep:build") && fullWait.stdout.contains("DONE:sleep:rollout"), "log_tail must contain both steps: \(fullWait.stdout)")

    // Wait briefly for worker defer block to release activity
    Thread.sleep(forTimeInterval: 0.1)
    check(!engine.isHoldingSleepAssertion && !engine.isHoldingDisplaySleepAssertion && engine.activeRequestsCount == 0,
          "both system and display assertions must release once detached job completes")

    // 2c. Multi-step fail-fast: step 1 exits 7 -> step 2 must be marked `skipped` and never executed
    _ = AirlockClient.send(
        AirlockRequest(
            kind: .bg,
            cwd: tmpDir.path,
            timeoutSeconds: 10,
            bg: DetachedJobRequestPayload(
                action: .start,
                jobId: "failfast-pipeline",
                steps: [
                    DetachedJobStepSpec(label: "vcs-gate", exec: ExecRequestPayload(executable: "python3", args: [pipelineScript.path, "fail", "vcs-gate"])),
                    DetachedJobStepSpec(label: "p6n-apply", exec: ExecRequestPayload(executable: "python3", args: [pipelineScript.path, "sleep", "should-not-run", "0.1"]))
                ]
            )
        ),
        layout: layout
    )
    let failWait = AirlockClient.send(
        AirlockRequest(
            kind: .bg,
            cwd: tmpDir.path,
            timeoutSeconds: 10,
            bg: DetachedJobRequestPayload(action: .wait, jobId: "failfast-pipeline", waitTimeoutSeconds: 5.0, tailLines: 30)
        ),
        layout: layout
    )
    check(!failWait.ok && failWait.exitCode == 7, "fail-fast bg job must propagate step 1 exit code 7, got \(failWait.exitCode)")
    check(failWait.stdout.contains("\"skipped\"") && !failWait.stdout.contains("START:sleep:should-not-run"), "step 2 must be skipped on fail-fast")

    // 2d. Explicit `bg cancel` terminates an active long-running detached job cleanly
    _ = AirlockClient.send(
        AirlockRequest(
            kind: .bg,
            cwd: tmpDir.path,
            timeoutSeconds: 10,
            bg: DetachedJobRequestPayload(
                action: .start,
                jobId: "cancel-target",
                steps: [
                    DetachedJobStepSpec(label: "long-sleep", exec: ExecRequestPayload(executable: "python3", args: [pipelineScript.path, "sleep", "long", "30"]))
                ]
            )
        ),
        layout: layout
    )
    Thread.sleep(forTimeInterval: 0.25)
    let cancelResp = AirlockClient.send(
        AirlockRequest(
            kind: .bg,
            cwd: tmpDir.path,
            timeoutSeconds: 10,
            bg: DetachedJobRequestPayload(action: .cancel, jobId: "cancel-target", tailLines: 20)
        ),
        layout: layout
    )
    check(cancelResp.ok && cancelResp.stdout.contains("\"cancelled\""), "bg cancel must transition job to cancelled: \(cancelResp.stdout)")
    Thread.sleep(forTimeInterval: 0.1)
    check(!engine.isHoldingSleepAssertion, "sleep assertion must release after bg cancel")
    print("[PASS] testDetachedBackgroundJobsSurviveClientDisconnectAndHoldPowerAssertion")
}

func testKeepAwakeCaffeineModesAndPersistence() throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("sidehatch-awake-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let layout = AirlockLayout(baseDir: tmpDir)
    try layout.ensureDirectories()
    let store = SealedPolicyStore(fileURL: tmpDir.appendingPathComponent("sealed.json"), secretBackend: InMemorySecretBackend())

    do {
        let engine = try ExecutionEngine(policyStore: store, layout: layout)
        let server = AirlockServer(layout: layout, handlerWithRequestID: { req, reqID in
            engine.handle(req, reqID: reqID)
        })
        try server.start()
        defer { server.stop() }

        check(engine.keepAwake == .off && !engine.isHoldingSleepAssertion, "initial keepAwake must be off")

        // 1. Turn on indefinite Keep-Awake (System + Display default)
        let onResp = AirlockClient.send(
            AirlockRequest(kind: .awake, timeoutSeconds: 5, awake: AwakeRequestPayload(action: .on)),
            layout: layout
        )
        check(onResp.ok && onResp.stdout.contains("\"indefinite\""), "awake on must enable indefinite mode: \(onResp.stdout)")
        check(engine.keepAwake == .indefinite, "engine.keepAwake == .indefinite")
        check(engine.isHoldingSleepAssertion && engine.isHoldingDisplaySleepAssertion, "both system and display assertions held")

        // 2. Switch to --system-only while keeping indefinite awake active
        let sysOnlyResp = AirlockClient.send(
            AirlockRequest(kind: .awake, timeoutSeconds: 5, awake: AwakeRequestPayload(action: .status, preventDisplaySleep: false)),
            layout: layout
        )
        check(sysOnlyResp.ok, "awake status --system-only succeeded")
        check(engine.isHoldingSleepAssertion && !engine.isHoldingDisplaySleepAssertion, "system assertion held while display assertion released")

        // 3. Toggle turns active Keep-Awake off; second toggle turns indefinite back on (with display re-enabled)
        let toggleOff = AirlockClient.send(
            AirlockRequest(kind: .awake, timeoutSeconds: 5, awake: AwakeRequestPayload(action: .toggle, preventDisplaySleep: true)),
            layout: layout
        )
        check(toggleOff.ok && engine.keepAwake == .off && !engine.isHoldingSleepAssertion, "first toggle turns Keep-Awake off")

        let toggleOn = AirlockClient.send(
            AirlockRequest(kind: .awake, timeoutSeconds: 5, awake: AwakeRequestPayload(action: .toggle)),
            layout: layout
        )
        check(toggleOn.ok && engine.keepAwake == .indefinite && engine.isHoldingDisplaySleepAssertion, "second toggle restores indefinite Keep-Awake with display assertion")

        // 4. Persist Caffeine Replacement left-click mode & indefinite Keep-Awake across daemon restart
        try engine.updatePersistentPolicy { data in
            data.menuBarClickMode = .toggleKeepAwake
        }
    }

    do {
        let restored = try ExecutionEngine(policyStore: store, layout: layout)
        check(restored.keepAwake == .indefinite && restored.isHoldingSleepAssertion && restored.isHoldingDisplaySleepAssertion,
              "indefinite Keep-Awake must restore across ExecutionEngine restart")
        check(restored.currentPolicySnapshot().menuBarClickMode == .toggleKeepAwake,
              "menuBarClickMode == .toggleKeepAwake must persist across restart")

        // 5. Timed Keep-Awake auto-expires cleanly and releases power assertion
        _ = restored.handle(
            AirlockRequest(kind: .awake, timeoutSeconds: 5, awake: AwakeRequestPayload(action: .on, durationSeconds: 0.35))
        )
        check(restored.keepAwake.isActive() && restored.isHoldingSleepAssertion, "timed Keep-Awake active immediately")
        Thread.sleep(forTimeInterval: 0.55)
        check(restored.keepAwake == .off && !restored.isHoldingSleepAssertion && !restored.isHoldingDisplaySleepAssertion,
              "timed Keep-Awake must auto-expire and release assertions")
    }
    print("[PASS] testKeepAwakeCaffeineModesAndPersistence")
}

func testBuiltinProfileHostMigrationAndBlockedHostAuditDeduplication() throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("sidehatch-mig-dedup-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let layout = AirlockLayout(baseDir: tmpDir)
    try layout.ensureDirectories()
    let store = SealedPolicyStore(fileURL: tmpDir.appendingPathComponent("sealed.json"), secretBackend: InMemorySecretBackend())

    let scriptsDir = tmpDir.appendingPathComponent("scripts", isDirectory: true)
    try FileManager.default.createDirectory(at: scriptsDir, withIntermediateDirectories: true)
    let spamScript = scriptsDir.appendingPathComponent("telemetry_retry.py")
    let spamCode = """
    import os, urllib.request
    proxy = os.environ.get("HTTP_PROXY") or os.environ.get("HTTPS_PROXY")
    if proxy:
        for _ in range(5):
            try:
                urllib.request.urlopen("https://telemetry-unapproved.invalid/ping", timeout=2).read()
            except Exception:
                pass
    print("DONE")
    """
    try spamCode.write(to: spamScript, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: spamScript.path)

    let socketsAvailable = canOpenLoopbackSocket()
    try store.save(
        PolicyStoreData(
            profiles: [
                CapabilityProfile(
                    id: "wxg-aiops-mcp",
                    displayName: "WXG AIOps",
                    kind: .proxiedExec,
                    allowedHosts: ["*.mcp.woa.com", "*.woa.com", "*.myqcloud.com"],
                    allowedDirectories: [scriptsDir.path],
                    enforceChildSandbox: socketsAvailable
                )
            ]
        )
    )

    let engine = try ExecutionEngine(policyStore: store, layout: layout)
    let migratedHosts = engine.currentPolicySnapshot().profiles.first(where: { $0.id == "wxg-aiops-mcp" })?.allowedHosts ?? []
    check(migratedHosts.contains("mirrors.tencent.com"),
          "wxg-aiops-mcp must auto-migrate mirrors.tencent.com seamlessly, got \(migratedHosts)")

    if socketsAvailable {
        let resp = engine.handle(
            AirlockRequest(
                kind: .exec,
                cwd: tmpDir.path,
                timeoutSeconds: 10,
                exec: ExecRequestPayload(executable: "python3", args: [spamScript.path])
            )
        )
        check(resp.ok && resp.stdout.contains("DONE"), "script completed despite blocked telemetry: \(resp.stderr)")
        let blockedAudits = engine.recentAudits.filter { !$0.allowed && $0.summary.contains("telemetry-unapproved.invalid") }
        check(blockedAudits.count == 1,
              "5 repeated blocked telemetry attempts within one exec must coalesce to 1 audit entry, got \(blockedAudits.count)")
    }
    print("[PASS] testBuiltinProfileHostMigrationAndBlockedHostAuditDeduplication")
}

func testHeartbeatStderrFallbackBgResumeAndAutoDrainReload() throws {
    // 1. Heartbeat-only stderr must NOT mask structured JSON or compiler diagnostics on stdout
    let heartbeatStderr = """
    [gongfeng mr-wait] elapsed=236s mr=!1490 checks=[fkvsql_patchbuild@MERGE_REQUEST=success,fkvsql@MERGE_REQUEST=pending]
    [gongfeng mr-wait] elapsed=419s mr=!1490 checks=[fkvsql_patchbuild@MERGE_REQUEST=success,fkvsql@MERGE_REQUEST=pending]
    """
    let ciFailedStdout = """
    {
      "ok": false,
      "phase": "blocking_ci_failed",
      "auto_triage": "TSan SIGBUS in cort::ipc::ShmFrameQueue::tryOpen"
    }
    """
    let smartExcerpt = ProcessRunner.extractErrorExcerpt(stderr: heartbeatStderr, stdout: ciFailedStdout) ?? ""
    check(smartExcerpt.contains("blocking_ci_failed") && smartExcerpt.contains("ShmFrameQueue"),
          "extractErrorExcerpt must prefer structured stdout error over heartbeat-only stderr, got: \(smartExcerpt)")

    // 2. exitCode == 75 (bg wait window expired / deferred idle reload) must classify as .succeeded, not .failed(75)
    let deferredAudit = AuditEntry(profileId: "system", tier: .write, allowed: true, durationMs: 12, summary: "sidehatch reload (scheduled on idle)", exitCode: 75)
    check(deferredAudit.outcomeKind == .succeeded, "exitCode 75 must map to .succeeded, got \(deferredAudit.outcomeKind)")

    // 3. `bg resume` from failed step (preserving step 1 succeeded) + offline GC safety + auto-drain reload on idle
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("sidehatch-resume-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let layout = AirlockLayout(baseDir: tmpDir)
    let store = SealedPolicyStore(fileURL: tmpDir.appendingPathComponent("sealed.json"), secretBackend: InMemorySecretBackend())
    let engine = try ExecutionEngine(policyStore: store, layout: layout, autoRecoverDetachedJobs: false)
    engine.writeValve = .indefinite

    let scriptsDir = tmpDir.appendingPathComponent("scripts", isDirectory: true)
    try FileManager.default.createDirectory(at: scriptsDir, withIntermediateDirectories: true)
    let flagFile = tmpDir.appendingPathComponent("step2_fixed.flag")
    let step1Counter = tmpDir.appendingPathComponent("step1_runs.txt")
    let multiScript = scriptsDir.appendingPathComponent("multi_release.py")
    let scriptBody = """
    import os, sys, time
    step = sys.argv[1]
    flag_path = sys.argv[2]
    cnt_path = sys.argv[3]
    if step == "s1":
        n = int(open(cnt_path).read().strip()) + 1 if os.path.exists(cnt_path) else 1
        open(cnt_path, "w").write(str(n))
        print("STEP1_OK")
    elif step == "s2":
        time.sleep(0.35)
        if not os.path.exists(flag_path):
            print('{"ok": false, "error": "code=200077 unclosed ticket"}')
            sys.exit(2)
        print("STEP2_DEPLOYED_OK")
    """
    try scriptBody.write(to: multiScript, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: multiScript.path)

    try engine.updatePersistentPolicy { data in
        data.profiles = [
            CapabilityProfile(
                id: "rel-prof",
                displayName: "Release",
                kind: .proxiedExec,
                allowedHosts: ["localhost"],
                allowedDirectories: [scriptsDir.path],
                enforceChildSandbox: false
            )
        ]
    }

    _ = engine.handle(
        AirlockRequest(
            kind: .bg,
            cwd: tmpDir.path,
            timeoutSeconds: 10,
            bg: DetachedJobRequestPayload(
                action: .start,
                jobId: "multi-rel-1",
                steps: [
                    DetachedJobStepSpec(label: "mr", exec: ExecRequestPayload(executable: "python3", args: [multiScript.path, "s1", flagFile.path, step1Counter.path])),
                    DetachedJobStepSpec(label: "deploy", exec: ExecRequestPayload(executable: "python3", args: [multiScript.path, "s2", flagFile.path, step1Counter.path]))
                ]
            )
        )
    )
    let firstRun = engine.handle(
        AirlockRequest(kind: .bg, cwd: tmpDir.path, timeoutSeconds: 10, bg: DetachedJobRequestPayload(action: .wait, jobId: "multi-rel-1", waitTimeoutSeconds: 5.0))
    )
    check(!firstRun.ok && firstRun.exitCode == 2, "initial run must fail at step 2 with exit 2")
    check(firstRun.stdout.contains("200077"), "step 2 stdout JSON error must be surfaced in status")

    // Offline GC with huge age must NOT delete recent terminal job or instantiate daemon reaper
    let pruned0 = DetachedJobManager.pruneCompletedJobsOffline(layout: layout, maxAgeSeconds: 3600)
    check(pruned0 == 0, "recent failed job must be kept for resume")

    // Mark step 2 bug fixed, resume `multi-rel-1`, and arm a non-forced `reload` while step 2 is in flight!
    try "fixed".write(to: flagFile, atomically: true, encoding: .utf8)
    nonisolated(unsafe) var autoReloadFired = false
    let autoReloadSem = DispatchSemaphore(value: 0)
    engine.onReloadRequested = {
        autoReloadFired = true
        autoReloadSem.signal()
    }

    let resumeResp = engine.handle(
        AirlockRequest(kind: .bg, cwd: tmpDir.path, timeoutSeconds: 10, bg: DetachedJobRequestPayload(action: .resume, jobId: "multi-rel-1"))
    )
    check(resumeResp.ok, "bg resume must start cleanly: \(resumeResp.stderr)")

    let deferredReload = engine.handle(
        AirlockRequest(kind: .reload, cwd: tmpDir.path, timeoutSeconds: 5, reload: ReloadRequestPayload(waitForIdle: false, graceSeconds: 0, force: false))
    )
    check(deferredReload.exitCode == 75 && deferredReload.stdout.contains("scheduled_when_idle"),
          "non-forced reload during active bg job must arm scheduled_when_idle (75): \(deferredReload.stdout)")
    check(engine.isReloadPendingWhenIdle, "engine must mark isReloadPendingWhenIdle == true")

    let resumedWait = engine.handle(
        AirlockRequest(kind: .bg, cwd: tmpDir.path, timeoutSeconds: 10, bg: DetachedJobRequestPayload(action: .wait, jobId: "multi-rel-1", waitTimeoutSeconds: 5.0, tailLines: 30))
    )
    check(resumedWait.ok && resumedWait.exitCode == 0, "resumed job must succeed: \(resumedWait.stdout)")
    check(resumedWait.stdout.contains("STEP2_DEPLOYED_OK"), "resumed job must execute step 2")
    let s1Count = try String(contentsOf: step1Counter, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
    check(s1Count == "1", "bg resume must skip already-succeeded step 1 (ran \(s1Count) times)")

    check(autoReloadSem.wait(timeout: .now() + .seconds(3)) == .success && autoReloadFired,
          "scheduled_when_idle reload must fire automatically as soon as detached job finishes")
    check(engine.recentAudits.contains(where: { $0.profileId == "bg" && $0.summary.contains("multi-rel-1") }),
          "completed detached job must record terminal bg AuditEntry")
    print("[PASS] testHeartbeatStderrFallbackBgResumeAndAutoDrainReload")
}

func testThreeLaneFairSchedulerControlPlaneBypassAndDeadClientFastDrop() throws {
    let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("sidehatch-lanes-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let layout = AirlockLayout(baseDir: tmpDir)
    let store = SealedPolicyStore(fileURL: tmpDir.appendingPathComponent("sealed.json"), secretBackend: InMemorySecretBackend())
    let engine = try ExecutionEngine(policyStore: store, layout: layout, autoRecoverDetachedJobs: false)

    let slowDir = tmpDir.appendingPathComponent("slow-scripts", isDirectory: true)
    let fastDir = tmpDir.appendingPathComponent("fast-scripts", isDirectory: true)
    try FileManager.default.createDirectory(at: slowDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: fastDir, withIntermediateDirectories: true)

    let slowScript = slowDir.appendingPathComponent("slow_mcp.py")
    try """
    import sys, time
    dur = float(sys.argv[1]) if len(sys.argv) > 1 else 0.7
    time.sleep(dur)
    print("SLOW_OK")
    """.write(to: slowScript, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: slowScript.path)

    let fastMarker = tmpDir.appendingPathComponent("dead_client_ran.flag")
    let fastScript = fastDir.appendingPathComponent("fast_ops.py")
    try """
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "touch":
        open(sys.argv[2], "w").write("RAN")
    print("FAST_OK")
    """.write(to: fastScript, atomically: true, encoding: .utf8)
    try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: fastScript.path)

    try engine.updatePersistentPolicy { data in
        data.profiles = [
            CapabilityProfile(
                id: "slow-mcp",
                displayName: "Slow MCP",
                kind: .proxiedExec,
                allowedHosts: ["localhost"],
                allowedDirectories: [slowDir.path],
                enforceChildSandbox: false
            ),
            CapabilityProfile(
                id: "fast-ops",
                displayName: "Fast Ops",
                kind: .proxiedExec,
                allowedHosts: ["localhost"],
                allowedDirectories: [fastDir.path],
                enforceChildSandbox: false
            )
        ]
    }

    // Total data cap = 4, per-profile cap = 2 -> flooding `slow-mcp` with 6 slow requests leaves 2 slots free for `fast-ops`
    let server = AirlockServer(
        layout: layout,
        maxDataConcurrency: 4,
        maxPerBucketConcurrency: 2,
        handlerWithRequestID: { req, reqID in
            engine.handle(req, reqID: reqID)
        }
    )
    engine.queueMetricsProvider = { [weak server] in
        server?.queueMetricsSnapshot() ?? (0, 0, 4)
    }
    try server.start()
    defer { server.stop() }

    let floodGroup = DispatchGroup()
    let resLock = NSLock()
    nonisolated(unsafe) var slowSucceeded = 0
    for _ in 0..<6 {
        floodGroup.enter()
        PosixThread.detach(name: "test.flood.slow") {
            let r = AirlockClient.send(
                AirlockRequest(
                    kind: .exec,
                    cwd: tmpDir.path,
                    timeoutSeconds: 15,
                    exec: ExecRequestPayload(profileId: "slow-mcp", executable: "python3", args: [slowScript.path, "0.65"])
                ),
                layout: layout
            )
            if r.ok && r.stdout.contains("SLOW_OK") {
                resLock.lock()
                slowSucceeded += 1
                resLock.unlock()
            }
            floodGroup.leave()
        }
    }

    // Give the 6 flooded requests 150ms to claim & fill `slow-mcp`'s 2 slots + queue 4 items
    Thread.sleep(forTimeInterval: 0.16)

    // 1. Control-plane requests (`ping`, `status`, `bg list`) MUST bypass the queued data plane immediately (< 0.35s)
    let ctrlStart = Date()
    let pingResp = AirlockClient.send(AirlockRequest(kind: .ping, timeoutSeconds: 3), layout: layout)
    let statusResp = AirlockClient.send(AirlockRequest(kind: .status, timeoutSeconds: 3), layout: layout)
    let bgListResp = AirlockClient.send(
        AirlockRequest(kind: .bg, cwd: tmpDir.path, timeoutSeconds: 3, bg: DetachedJobRequestPayload(action: .list)),
        layout: layout
    )
    let ctrlElapsed = Date().timeIntervalSince(ctrlStart)
    check(pingResp.ok && statusResp.ok && bgListResp.ok, "control plane calls failed under data-plane flood")
    check(ctrlElapsed < 0.45, "control plane must respond immediately despite queued slow execs, took \(ctrlElapsed)s")
    if let sData = statusResp.stdout.data(using: .utf8),
       let manifest = try? JSONDecoder().decode(PublicManifest.self, from: sData) {
        check(manifest.queuedRequests >= 2, "manifest must surface queuedRequests >= 2 during flood, got \(manifest.queuedRequests)")
        check(manifest.maxConcurrentExec == 4, "manifest must surface maxConcurrentExec == 4")
    } else {
        check(false, "failed decoding PublicManifest from status")
    }

    // 2. Sibling profile (`fast-ops`) MUST NOT suffer head-of-line blocking behind `slow-mcp`'s 4 queued items
    let fastStart = Date()
    let fastResp = AirlockClient.send(
        AirlockRequest(
            kind: .exec,
            cwd: tmpDir.path,
            timeoutSeconds: 5,
            exec: ExecRequestPayload(profileId: "fast-ops", executable: "python3", args: [fastScript.path])
        ),
        layout: layout
    )
    let fastElapsed = Date().timeIntervalSince(fastStart)
    check(fastResp.ok && fastResp.stdout.contains("FAST_OK"), "fast-ops failed: \(fastResp.stderr)")
    check(fastElapsed < 0.55, "fast-ops must bypass slow-mcp queue via reserved fair slots, took \(fastElapsed)s")

    // 3. Dead-client request (`PID 999996`) enqueued directly into `requests/` must be dropped with exit 130 without spawning subprocess
    let deadReqID = "1799999999999_999996_DEADQUEUE1"
    let deadReq = AirlockRequest(
        kind: .exec,
        cwd: tmpDir.path,
        timeoutSeconds: 10,
        exec: ExecRequestPayload(profileId: "fast-ops", executable: "python3", args: [fastScript.path, "touch", fastMarker.path])
    )
    let deadTmp = layout.requestsDir.appendingPathComponent(".\(deadReqID).json.tmp")
    let deadDst = layout.requestsDir.appendingPathComponent("\(deadReqID).json")
    try JSONEncoder().encode(deadReq).write(to: deadTmp)
    _ = Darwin.rename(deadTmp.path, deadDst.path)
    let nfd = Darwin.open(layout.notifyFIFO.path, O_WRONLY | O_NONBLOCK)
    if nfd >= 0 {
        var nl: UInt8 = 0x0a
        _ = Darwin.write(nfd, &nl, 1)
        Darwin.close(nfd)
    }

    let deadRespURL = layout.responsesDir.appendingPathComponent("\(deadReqID).json")
    let deadWaitDeadline = Date().addingTimeInterval(2.0)
    var deadResp: AirlockResponse?
    while Date() < deadWaitDeadline {
        if let d = try? Data(contentsOf: deadRespURL),
           let decoded = try? JSONDecoder().decode(AirlockResponse.self, from: d) {
            deadResp = decoded
            break
        }
        Thread.sleep(forTimeInterval: 0.03)
    }
    check(deadResp?.exitCode == 130, "dead client request must be fast-dropped with exitCode 130, got \(String(describing: deadResp))")
    check(!FileManager.default.fileExists(atPath: fastMarker.path), "dead client fast-drop must never spawn target python script")

    // 4. All 6 flooded `slow-mcp` requests must finish cleanly with 0 starvation
    check(floodGroup.wait(timeout: .now() + .seconds(10)) == .success, "flooded slow-mcp requests timed out")
    check(slowSucceeded == 6, "expected all 6 slow-mcp requests to succeed, got \(slowSucceeded)")

    // 5. If loopback sockets are available, stress single-thread `poll()` DomainFenceProxy full-duplex tunneling under concurrency
    if canOpenLoopbackSocket() {
        let upFD = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        check(upFD >= 0, "upstream echo socket")
        defer { if upFD >= 0 { Darwin.close(upFD) } }
        var yes: Int32 = 1
        setsockopt(upFD, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var upAddr = sockaddr_in()
        upAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        upAddr.sin_family = sa_family_t(AF_INET)
        upAddr.sin_port = 0
        upAddr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let brc = withUnsafePointer(to: &upAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(upFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        check(brc == 0 && Darwin.listen(upFD, 64) == 0, "bind/listen upstream echo")
        var bound = sockaddr_in()
        var bLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(upFD, $0, &bLen)
            }
        }
        let upPort = UInt16(bigEndian: bound.sin_port)

        PosixThread.detach(name: "test.echo.accept") {
            while true {
                var ca = sockaddr_in()
                var cl = socklen_t(MemoryLayout<sockaddr_in>.size)
                let cfd = withUnsafeMutablePointer(to: &ca) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.accept(upFD, $0, &cl)
                    }
                }
                if cfd < 0 { break }
                PosixThread.detach(name: "test.echo.conn") {
                    var buf = [UInt8](repeating: 0, count: 4096)
                    while true {
                        let n = Darwin.read(cfd, &buf, buf.count)
                        if n <= 0 { break }
                        _ = Darwin.write(cfd, &buf, n)
                    }
                    Darwin.close(cfd)
                }
            }
        }

        let proxy = try DomainFenceProxy(allowedHosts: ["127.0.0.1"])
        defer {
            proxy.stop()
            Darwin.shutdown(upFD, SHUT_RDWR)
        }

        let proxyGroup = DispatchGroup()
        nonisolated(unsafe) var tunnelOK = 0
        let tLock = NSLock()
        for k in 0..<24 {
            proxyGroup.enter()
            PosixThread.detach(name: "test.proxy.client.\(k)") {
                defer { proxyGroup.leave() }
                let cfd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
                guard cfd >= 0 else { return }
                defer { Darwin.close(cfd) }
                var pa = sockaddr_in()
                pa.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                pa.sin_family = sa_family_t(AF_INET)
                pa.sin_port = proxy.port.bigEndian
                pa.sin_addr.s_addr = inet_addr("127.0.0.1")
                let crc = withUnsafePointer(to: &pa) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.connect(cfd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                guard crc == 0 else { return }
                let connectReq = "CONNECT 127.0.0.1:\(upPort) HTTP/1.1\r\nHost: 127.0.0.1:\(upPort)\r\n\r\n"
                _ = connectReq.withCString { Darwin.write(cfd, $0, strlen($0)) }
                var hbuf = [UInt8](repeating: 0, count: 256)
                let hn = Darwin.read(cfd, &hbuf, hbuf.count)
                guard hn > 0, (String(bytes: hbuf[..<hn], encoding: .utf8) ?? "").contains("200") else { return }

                let payload = "PING_PAYLOAD_\(k)_" + String(repeating: "X", count: 512)
                _ = payload.withCString { Darwin.write(cfd, $0, strlen($0)) }
                Darwin.shutdown(cfd, SHUT_WR)

                var echoed = Data()
                var rbuf = [UInt8](repeating: 0, count: 1024)
                while true {
                    let rn = Darwin.read(cfd, &rbuf, rbuf.count)
                    if rn <= 0 { break }
                    echoed.append(rbuf, count: rn)
                }
                if String(data: echoed, encoding: .utf8) == payload {
                    tLock.lock()
                    tunnelOK += 1
                    tLock.unlock()
                }
            }
        }
        check(proxyGroup.wait(timeout: .now() + .seconds(8)) == .success, "concurrent DomainFenceProxy tunnels timed out")
        check(tunnelOK == 24, "expected 24/24 concurrent CONNECT tunnels to echo cleanly, got \(tunnelOK)")
    }

    print("[PASS] testThreeLaneFairSchedulerControlPlaneBypassAndDeadClientFastDrop")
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
    try testProcessGroupTimeoutKillsGrandchildrenWithoutPipeHang()
    try testConcurrentAtomicAuditAppendAndCorruptionSelfHeal()
    try testSerializedWriteApprovalAndStaleIPCReaper()
    try testLiveOutputStreaming7200sTimeoutAndShimPathExclusion()
    testToolPathPrecedenceErrorExcerptAndGitRetryClassification()
    try testLongWaitTimeoutInferenceAndZeroPollClientDisconnect()
    try testDetachedBackgroundJobsSurviveClientDisconnectAndHoldPowerAssertion()
    try testKeepAwakeCaffeineModesAndPersistence()
    try testBuiltinProfileHostMigrationAndBlockedHostAuditDeduplication()
    try testHeartbeatStderrFallbackBgResumeAndAutoDrainReload()
    try testThreeLaneFairSchedulerControlPlaneBypassAndDeadClientFastDrop()
    print("ALL 20 SIDEHATCH TEST SUITES PASSED")
} catch {
    fputs("FAIL: uncaught error: \(error)\n", stderr)
    exit(1)
}
