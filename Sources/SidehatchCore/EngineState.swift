import Foundation

public enum WriteApprovalDecision: Sendable {
    case deny
    case allowOnce
    case unlock15Minutes
}

public enum ProposalApprovalDecision: Sendable {
    case deny
    case allowOnce
    case approveReadOnly(savedSecrets: [String: String])
    case approveAndSave(savedSecrets: [String: String])
}

public protocol ApprovalDelegate: AnyObject, Sendable {
    func requestWriteApproval(profile: CapabilityProfile, summary: String, cwd: String?) -> WriteApprovalDecision
    func requestPolicyApproval(proposal: PolicyProposal, existingSecretNames: Set<String>) -> ProposalApprovalDecision
}

public final class ExecutionEngine: @unchecked Sendable {
    static let allowedGitReadSubcommands: Set<String> = ["fetch", "pull", "ls-remote"]
    static let allowedGitWriteSubcommands: Set<String> = ["push", "clone"]
    private static let maxInMemoryAudits = 300

    public let policyStore: SealedPolicyStore
    public let layout: AirlockLayout
    public weak var approvalDelegate: ApprovalDelegate?
    public var onStateChanged: (@Sendable () -> Void)?
    public var cliBinaryPathForShims: String?

    let stateLock = NSLock()
    var policyData: PolicyStoreData
    var ephemeralProfiles: [CapabilityProfile] = []
    var _masterActive: Bool
    var _writeValve: WriteValveState
    var _activeRequestsCount: Int = 0
    var _recentAudits: [AuditEntry] = []

    public init(
        policyStore: SealedPolicyStore = SealedPolicyStore(),
        layout: AirlockLayout = AirlockLayout(),
        initialMasterActive: Bool? = nil
    ) throws {
        self.policyStore = policyStore
        self.layout = layout
        let loaded = (try? policyStore.load()) ?? PolicyStoreData()
        self.policyData = loaded

        if let explicitMaster = initialMasterActive {
            self._masterActive = explicitMaster
        } else {
            self._masterActive = loaded.persistedMasterActive
        }

        if loaded.rememberWriteModeAcrossRestarts {
            self._writeValve = WriteValveState.fromPersisted(
                mode: loaded.persistedWriteMode,
                until: loaded.persistedWriteUntil
            )
        } else {
            self._writeValve = .locked
        }

        self._recentAudits = Self.loadHistoricalAudits(from: layout.auditLogURL, limit: Self.maxInMemoryAudits)
        Self.hydratePreviouslyApprovedHintsIfNeeded(policyStore: policyStore, layout: layout)
    }

    private static func hydratePreviouslyApprovedHintsIfNeeded(policyStore: SealedPolicyStore, layout: AirlockLayout) {
        let importedURL = layout.baseDir.appendingPathComponent("bootstrap-proposal.imported.json")
        guard let data = try? Data(contentsOf: importedURL),
              let proposal = try? JSONDecoder().decode(PolicyProposal.self, from: data) else {
            return
        }
        let existing = Set((try? policyStore.secretBackend.listAccounts(service: SecretVaultConstants.secretsService)) ?? [])
        for spec in proposal.requestedSecrets where !existing.contains(spec.secretName) {
            if let hint = spec.hostImportHint,
               let resolved = HostCredentialImporter.resolveHint(hint),
               !resolved.isEmpty {
                try? policyStore.setStringSecret(resolved, name: spec.secretName)
            }
        }
    }

    private static func loadHistoricalAudits(from url: URL, limit: Int) -> [AuditEntry] {
        guard let content = try? String(contentsOf: url, encoding: .utf8) else { return [] }
        let lines = content.components(separatedBy: .newlines).filter { !$0.isEmpty }
        let slice = lines.suffix(limit)
        let decoder = JSONDecoder()
        var entries: [AuditEntry] = []
        for line in slice {
            if let data = line.data(using: .utf8),
               let entry = try? decoder.decode(AuditEntry.self, from: data) {
                entries.append(entry)
            }
        }
        return entries.reversed()
    }

    public static func defaultSearchDirectories() -> [URL] {
        ProcessRunner.defaultSearchDirectories()
    }

    public static func resolveSystemTool(_ name: String) -> String {
        ProcessRunner.resolveSystemTool(name)
    }

    public static func extractPythonScriptPath(args: [String], cwd: String) -> String? {
        ProcessRunner.extractPythonScriptPath(args: args, cwd: cwd)
    }

    public static func classifyExecTier(fileName: String, args: [String], writeKeywords: [String]) -> AccessTier {
        ProcessRunner.classifyExecTier(fileName: fileName, args: args, writeKeywords: writeKeywords)
    }

    public static func parseAndValidateGitFlags(subcmd: String, subArgs: [String]) -> (positionals: [String]?, error: String?) {
        ProcessRunner.parseAndValidateGitFlags(subcmd: subcmd, subArgs: subArgs)
    }

    public var masterActive: Bool {
        get { stateLock.lock(); defer { stateLock.unlock() }; return _masterActive }
        set {
            stateLock.lock()
            _masterActive = newValue
            policyData.persistedMasterActive = newValue
            try? policyStore.save(policyData)
            stateLock.unlock()
            publishManifestAndNotify()
        }
    }

    public var writeValve: WriteValveState {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            if case .timed(let until) = _writeValve, Date() >= until {
                _writeValve = .locked
                policyData.persistedWriteMode = "locked"
                policyData.persistedWriteUntil = nil
                try? policyStore.save(policyData)
            }
            return _writeValve
        }
        set {
            stateLock.lock()
            _writeValve = newValue
            let rep = newValue.persistedRepresentation()
            policyData.persistedWriteMode = rep.mode
            policyData.persistedWriteUntil = rep.until
            try? policyStore.save(policyData)
            stateLock.unlock()
            publishManifestAndNotify()
        }
    }

    public var activeRequestsCount: Int {
        stateLock.lock(); defer { stateLock.unlock() }; return _activeRequestsCount
    }

    public var recentAudits: [AuditEntry] {
        stateLock.lock(); defer { stateLock.unlock() }; return _recentAudits
    }

    public func clearAudits() {
        stateLock.lock()
        _recentAudits.removeAll()
        try? "".write(to: layout.auditLogURL, atomically: true, encoding: .utf8)
        stateLock.unlock()
        onStateChanged?()
    }

    public func currentPolicySnapshot() -> PolicyStoreData {
        stateLock.lock()
        defer { stateLock.unlock() }
        var copy = policyData
        for ep in ephemeralProfiles where !copy.profiles.contains(where: { $0.id == ep.id }) {
            copy.profiles.append(ep)
        }
        return copy
    }

    public func updatePersistentPolicy(_ transform: (inout PolicyStoreData) -> Void) throws {
        stateLock.lock()
        var updated = policyData
        transform(&updated)
        try policyStore.save(updated)
        policyData = updated
        stateLock.unlock()
        publishManifestAndNotify()
    }

    public func publishManifestAndNotify() {
        let snapshot = currentPolicySnapshot()
        try? ShimManager.syncManifestAndShims(
            policy: snapshot,
            masterActive: masterActive,
            writeValve: writeValve,
            layout: layout,
            cliBinarySourcePath: cliBinaryPathForShims
        )
        onStateChanged?()
    }

    func beginActivity() {
        stateLock.lock()
        _activeRequestsCount += 1
        stateLock.unlock()
        onStateChanged?()
    }

    func endActivity() {
        stateLock.lock()
        _activeRequestsCount = max(0, _activeRequestsCount - 1)
        stateLock.unlock()
        onStateChanged?()
    }

    func recordAudit(_ entry: AuditEntry) {
        stateLock.lock()
        _recentAudits.insert(entry, at: 0)
        if _recentAudits.count > Self.maxInMemoryAudits {
            _recentAudits.removeLast(_recentAudits.count - Self.maxInMemoryAudits)
        }
        stateLock.unlock()

        if let data = try? JSONEncoder().encode(entry),
           var line = String(data: data, encoding: .utf8) {
            line += "\n"
            if let lineData = line.data(using: .utf8) {
                if FileManager.default.fileExists(atPath: layout.auditLogURL.path),
                   let fh = try? FileHandle(forWritingTo: layout.auditLogURL) {
                    _ = try? fh.seekToEnd()
                    try? fh.write(contentsOf: lineData)
                    try? fh.close()
                } else {
                    try? lineData.write(to: layout.auditLogURL)
                }
            }
        }
        onStateChanged?()
    }

    public func handle(_ request: AirlockRequest) -> AirlockResponse {
        switch request.kind {
        case .ping:
            let payload: [String: Any] = [
                "status": "ok",
                "pid": ProcessInfo.processInfo.processIdentifier,
                "masterActive": masterActive,
                "writeValve": writeValve.manifestLabel()
            ]
            let data = (try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])) ?? Data()
            return AirlockResponse(ok: true, exitCode: 0, stdout: (String(data: data, encoding: .utf8) ?? "{}") + "\n")

        case .status:
            let snap = currentPolicySnapshot()
            let summaries = snap.profiles.map { PublicProfileSummary(from: $0, homeDir: PathUtils.realUserHome()) }
            let manifest = PublicManifest(
                daemonPID: ProcessInfo.processInfo.processIdentifier,
                masterActive: masterActive,
                writeValve: writeValve.manifestLabel(),
                shimsDirectory: layout.shimsDir.path,
                binDirectory: layout.binDir.path,
                envScriptPath: layout.envScriptURL.path,
                profiles: summaries
            )
            let enc = JSONEncoder()
            enc.outputFormatting = [.prettyPrinted, .sortedKeys]
            let out = (try? enc.encode(manifest)).flatMap { String(data: $0, encoding: .utf8) } ?? "{}"
            return AirlockResponse(ok: true, exitCode: 0, stdout: out + "\n")

        case .propose:
            guard let proposal = request.proposal else {
                return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch: missing proposal payload.\n")
            }
            return handleProposal(proposal)

        case .git, .http, .exec:
            break
        }

        guard masterActive else {
            recordAudit(AuditEntry(profileId: "system", tier: .read, allowed: false, durationMs: 0, summary: request.kind.rawValue, reason: "Sidehatch is paused"))
            return AirlockResponse(
                ok: false,
                exitCode: 77,
                stderr: "Sidehatch is currently Paused in the macOS menu bar. Click the Sidehatch icon to resume.\n"
            )
        }

        beginActivity()
        defer { endActivity() }

        switch request.kind {
        case .git:
            return handleGit(args: request.gitArgs ?? [], cwd: request.cwd, timeout: request.timeoutSeconds)
        case .http:
            guard let httpReq = request.http else {
                return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch: missing http payload.\n")
            }
            return handleHTTP(httpReq, timeout: request.timeoutSeconds)
        case .exec:
            guard let execReq = request.exec else {
                return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch: missing exec payload.\n")
            }
            return handleProxiedExec(execReq, cwd: request.cwd, timeout: request.timeoutSeconds)
        default:
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch: unsupported request.\n")
        }
    }

    func authorizeWriteIfNeeded(tier: AccessTier, profile: CapabilityProfile, summary: String, cwd: String?) -> (ok: Bool, error: String?) {
        guard tier == .write else { return (true, nil) }

        guard profile.allowWrites else {
            return (false, "Profile '\(profile.id)' is configured as Read-Only (`allowWrites = false`).")
        }

        if writeValve.isUnlocked() {
            return (true, nil)
        }

        let snapshot = currentPolicySnapshot()
        if snapshot.promptOnLockedWrite, let delegate = approvalDelegate {
            let decision = delegate.requestWriteApproval(profile: profile, summary: summary, cwd: cwd)
            switch decision {
            case .allowOnce:
                return (true, nil)
            case .unlock15Minutes:
                self.writeValve = .timed(until: Date().addingTimeInterval(15 * 60))
                return (true, nil)
            case .deny:
                return (false, "Write operation denied by user while Write Access is Locked.")
            }
        }

        return (false, "Sidehatch Write Access is Locked (Read-Only). Unlock writes in the menu bar to run '\(summary)'.")
    }

    public func handleProposal(_ proposal: PolicyProposal) -> AirlockResponse {
        let started = Date()
        guard let delegate = approvalDelegate else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch approval UI is unavailable.\n")
        }

        for prof in proposal.profiles {
            if prof.allowedHosts.isEmpty || prof.allowedHosts.contains("*") {
                return AirlockResponse(
                    ok: false,
                    exitCode: 2,
                    stderr: "Sidehatch rejected proposal '\(prof.id)': allowedHosts must specify concrete domains (bare '*' is prohibited).\n"
                )
            }
        }

        let existingSecrets = Set((try? policyStore.secretBackend.listAccounts(service: KeychainSecretBackend.secretsService)) ?? [])
        let decision = delegate.requestPolicyApproval(proposal: proposal, existingSecretNames: existingSecrets)
        let elapsed = Int(Date().timeIntervalSince(started) * 1000)
        let ids = proposal.profiles.map(\.id).joined(separator: ",")

        switch decision {
        case .deny:
            recordAudit(AuditEntry(profileId: ids, tier: .write, allowed: false, durationMs: elapsed, summary: "proposal: \(proposal.reason)", reason: "Denied by user"))
            return AirlockResponse(ok: false, exitCode: 1, stderr: "Policy proposal was denied by the user.\n")

        case .allowOnce:
            stateLock.lock()
            for p in proposal.profiles {
                ephemeralProfiles.removeAll { $0.id == p.id }
                ephemeralProfiles.append(p)
            }
            stateLock.unlock()
            publishManifestAndNotify()
            recordAudit(AuditEntry(profileId: ids, tier: .write, allowed: true, durationMs: elapsed, summary: "proposal (once): \(proposal.reason)"))
            return AirlockResponse(ok: true, exitCode: 0, stdout: "{\"status\":\"approved_ephemeral\"}\n")

        case .approveReadOnly(let secrets):
            do {
                for (name, val) in secrets where !val.isEmpty {
                    try policyStore.setStringSecret(val, name: name)
                }
                try updatePersistentPolicy { store in
                    for var p in proposal.profiles {
                        p.allowWrites = false
                        store.profiles.removeAll { $0.id == p.id }
                        store.profiles.append(p)
                    }
                }
                recordAudit(AuditEntry(profileId: ids, tier: .write, allowed: true, durationMs: elapsed, summary: "proposal (read-only): \(proposal.reason)"))
                return AirlockResponse(ok: true, exitCode: 0, stdout: "{\"status\":\"approved_read_only\"}\n")
            } catch {
                return AirlockResponse(ok: false, exitCode: 1, stderr: "Failed to save policy: \(error)\n")
            }

        case .approveAndSave(let secrets):
            do {
                for (name, val) in secrets where !val.isEmpty {
                    try policyStore.setStringSecret(val, name: name)
                }
                try updatePersistentPolicy { store in
                    for p in proposal.profiles {
                        store.profiles.removeAll { $0.id == p.id }
                        store.profiles.append(p)
                    }
                }
                recordAudit(AuditEntry(profileId: ids, tier: .write, allowed: true, durationMs: elapsed, summary: "proposal (saved): \(proposal.reason)"))
                return AirlockResponse(ok: true, exitCode: 0, stdout: "{\"status\":\"approved\"}\n")
            } catch {
                return AirlockResponse(ok: false, exitCode: 1, stderr: "Failed to save policy: \(error)\n")
            }
        }
    }
}
