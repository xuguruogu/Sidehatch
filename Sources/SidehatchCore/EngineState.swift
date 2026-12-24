import Darwin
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
    private static let maxAuditLogBytes = 10 * 1024 * 1024

    public let policyStore: SealedPolicyStore
    public let layout: AirlockLayout
    public let powerAssertion = PowerAssertionManager()
    public let detachedJobs: DetachedJobManager
    public weak var approvalDelegate: ApprovalDelegate?
    public var onStateChanged: (@Sendable () -> Void)?
    public var onReloadRequested: (@Sendable () -> Void)?
    public var queueMetricsProvider: (@Sendable () -> (activeData: Int, queuedData: Int, maxConcurrency: Int))?
    public var cliBinaryPathForShims: String?
    public var bundlePathForVerification: String?

    let stateLock = NSLock()
    private let auditFileLock = NSLock()
    private let approvalLock = NSLock()
    var policyData: PolicyStoreData
    var ephemeralProfiles: [CapabilityProfile] = []
    var _masterActive: Bool
    var _writeValve: WriteValveState
    var _keepAwake: KeepAwakeState
    var _keepAwakeExpiryWorkItem: DispatchWorkItem?
    var _activeRequestsCount: Int = 0
    var _reloadScheduled: Bool = false
    var _reloadPendingWhenIdle: Bool = false
    var _recentAudits: [AuditEntry] = []

    public init(
        policyStore: SealedPolicyStore = SealedPolicyStore(),
        layout: AirlockLayout = AirlockLayout(),
        initialMasterActive: Bool? = nil,
        autoRecoverDetachedJobs: Bool = true
    ) throws {
        self.policyStore = policyStore
        self.layout = layout
        self.detachedJobs = DetachedJobManager(layout: layout, isDaemon: true)
        var loaded = (try? policyStore.load()) ?? PolicyStoreData()
        if Self.migrateBuiltinProfileHostsIfNeeded(&loaded) {
            try? policyStore.save(loaded)
        }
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

        self._keepAwake = KeepAwakeState.fromPersisted(
            mode: loaded.persistedKeepAwakeMode,
            until: loaded.persistedKeepAwakeUntil
        )

        Self.sanitizeAuditLogFileIfNeeded(at: layout.auditLogURL)
        self._recentAudits = Self.loadHistoricalAudits(from: layout.auditLogURL, limit: Self.maxInMemoryAudits)
        Self.hydratePreviouslyApprovedHintsIfNeeded(policyStore: policyStore, layout: layout)

        self.syncPowerAssertionFromCurrentState()
        self.scheduleKeepAwakeExpiryIfNeeded()

        if autoRecoverDetachedJobs && self._masterActive {
            PosixThread.detach(name: "sh.bg.recover") { [weak self] in
                guard let self = self else { return }
                self.detachedJobs.recoverInterruptedJobsOnStartup(engine: self)
            }
        }
    }

    /// Backfills `mirrors.tencent.com` and UniBuild fallback IP `9.134.199.166` onto already-approved `wxg-aiops-mcp` profiles
    /// (which execute `p6n_ops.py` & `fkvsql_cluster_ops.py` -> `pb_remote.py` alongside `*.woa.com` + `*.myqcloud.com`).
    @discardableResult
    public static func migrateBuiltinProfileHostsIfNeeded(_ data: inout PolicyStoreData) -> Bool {
        var changed = false
        let unibuildFallbackIP = ["9", "134", "199", "166"].joined(separator: ".")
        for idx in data.profiles.indices where data.profiles[idx].id == "wxg-aiops-mcp" {
            let hosts = data.profiles[idx].allowedHosts
            var lowerSet = Set(hosts.map { $0.lowercased() })
            if lowerSet.contains("*.woa.com"), lowerSet.contains("*.myqcloud.com") {
                for requiredHost in ["mirrors.tencent.com", unibuildFallbackIP] where !lowerSet.contains(requiredHost) {
                    data.profiles[idx].allowedHosts.append(requiredHost)
                    lowerSet.insert(requiredHost)
                    changed = true
                }
            }
        }
        return changed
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

    /// Repairs torn JSONL lines caused by legacy unserialized writes while preserving all valid historical entries.
    public static func sanitizeAuditLogFileIfNeeded(at url: URL) {
        guard FileManager.default.fileExists(atPath: url.path),
              let content = try? String(contentsOf: url, encoding: .utf8) else {
            return
        }
        let rawLines = content.components(separatedBy: .newlines).filter { !$0.isEmpty }
        guard !rawLines.isEmpty else { return }

        let decoder = JSONDecoder()
        var validLines: [String] = []
        var foundCorrupt = false
        for line in rawLines {
            if let data = line.data(using: .utf8),
               (try? decoder.decode(AuditEntry.self, from: data)) != nil {
                validLines.append(line)
            } else {
                foundCorrupt = true
            }
        }
        guard foundCorrupt else { return }

        let repaired = validLines.isEmpty ? "" : (validLines.joined(separator: "\n") + "\n")
        let tmp = url.deletingLastPathComponent().appendingPathComponent(".audit.jsonl.repair.\(ProcessInfo.processInfo.processIdentifier)")
        if let data = repaired.data(using: .utf8) {
            try? data.write(to: tmp, options: .atomic)
            chmod(tmp.path, 0o600)
            _ = Darwin.rename(tmp.path, url.path)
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

    public var keepAwake: KeepAwakeState {
        get {
            var didExpire = false
            stateLock.lock()
            if case .timed(let until) = _keepAwake, Date() >= until {
                _keepAwake = .off
                policyData.persistedKeepAwakeMode = "off"
                policyData.persistedKeepAwakeUntil = nil
                try? policyStore.save(policyData)
                didExpire = true
            }
            let cur = _keepAwake
            stateLock.unlock()
            if didExpire {
                syncPowerAssertionFromCurrentState()
            }
            return cur
        }
        set {
            stateLock.lock()
            _keepAwake = newValue
            let rep = newValue.persistedRepresentation()
            policyData.persistedKeepAwakeMode = rep.mode
            policyData.persistedKeepAwakeUntil = rep.until
            try? policyStore.save(policyData)
            stateLock.unlock()
            syncPowerAssertionFromCurrentState()
            scheduleKeepAwakeExpiryIfNeeded()
            publishManifestAndNotify()
        }
    }

    public func toggleKeepAwakeIndefinite() {
        if keepAwake.isActive() {
            keepAwake = .off
        } else {
            keepAwake = .indefinite
        }
    }

    private func syncPowerAssertionFromCurrentState() {
        stateLock.lock()
        if case .timed(let until) = _keepAwake, Date() >= until {
            _keepAwake = .off
            policyData.persistedKeepAwakeMode = "off"
            policyData.persistedKeepAwakeUntil = nil
            try? policyStore.save(policyData)
        }
        let awakeActive = _keepAwake.isActive()
        let preventDisplay = policyData.keepAwakePreventDisplaySleep
        let preventTasks = policyData.preventSleepDuringTasks
        stateLock.unlock()

        powerAssertion.configureKeepAwake(
            manualAwake: awakeActive,
            preventDisplaySleep: preventDisplay,
            preventDuringTasks: preventTasks
        )
    }

    private func scheduleKeepAwakeExpiryIfNeeded() {
        stateLock.lock()
        _keepAwakeExpiryWorkItem?.cancel()
        _keepAwakeExpiryWorkItem = nil
        guard case .timed(let until) = _keepAwake else {
            stateLock.unlock()
            return
        }
        let delay = max(0.05, until.timeIntervalSinceNow + 0.05)
        let item = DispatchWorkItem { [weak self] in
            guard let self = self else { return }
            _ = self.keepAwake
            self.publishManifestAndNotify()
        }
        _keepAwakeExpiryWorkItem = item
        stateLock.unlock()
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + delay, execute: item)
    }

    public var activeRequestsCount: Int {
        stateLock.lock(); defer { stateLock.unlock() }; return _activeRequestsCount
    }

    public var queuedRequestsCount: Int {
        queueMetricsProvider?().queuedData ?? 0
    }

    public var maxConcurrentExecCount: Int {
        queueMetricsProvider?().maxConcurrency ?? AirlockServer.defaultMaxDataConcurrency
    }

    public var isReloadPendingWhenIdle: Bool {
        stateLock.lock(); defer { stateLock.unlock() }; return _reloadPendingWhenIdle
    }

    public var activeBackgroundJobsCount: Int {
        detachedJobs.activeJobsCount
    }

    public var isHoldingSleepAssertion: Bool {
        _ = keepAwake
        return powerAssertion.isHeld
    }

    public var isHoldingDisplaySleepAssertion: Bool {
        _ = keepAwake
        return powerAssertion.isDisplaySleepPrevented
    }

    public var recentAudits: [AuditEntry] {
        stateLock.lock(); defer { stateLock.unlock() }; return _recentAudits
    }

    public func clearAudits() {
        stateLock.lock()
        _recentAudits.removeAll()
        stateLock.unlock()

        auditFileLock.lock()
        try? "".write(to: layout.auditLogURL, atomically: true, encoding: .utf8)
        chmod(layout.auditLogURL.path, 0o600)
        auditFileLock.unlock()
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
        let prevClassic = policyData.classicCaffeineClick
        let prevMode = policyData.menuBarClickMode
        var updated = policyData
        transform(&updated)
        if updated.menuBarClickMode != prevMode {
            updated.classicCaffeineClick = (updated.menuBarClickMode == .toggleAirlock)
        } else if updated.classicCaffeineClick != prevClassic {
            updated.menuBarClickMode = updated.classicCaffeineClick ? .toggleAirlock : .standardMenu
        }
        try policyStore.save(updated)
        policyData = updated
        stateLock.unlock()
        syncPowerAssertionFromCurrentState()
        publishManifestAndNotify()
    }

    public func publishManifestAndNotify() {
        let snapshot = currentPolicySnapshot()
        let curAwake = keepAwake
        let qMetrics = queueMetricsProvider?() ?? (activeData: activeRequestsCount, queuedData: 0, maxConcurrency: AirlockServer.defaultMaxDataConcurrency)
        try? ShimManager.syncManifestAndShims(
            policy: snapshot,
            masterActive: masterActive,
            writeValve: writeValve,
            keepAwake: curAwake,
            activeRequests: activeRequestsCount,
            queuedRequests: qMetrics.queuedData,
            maxConcurrentExec: qMetrics.maxConcurrency,
            activeBackgroundJobs: detachedJobs.activeJobsCount,
            sleepAssertionActive: powerAssertion.isHeld,
            displaySleepAssertionActive: powerAssertion.isDisplaySleepPrevented,
            layout: layout,
            cliBinarySourcePath: cliBinaryPathForShims
        )
        onStateChanged?()
    }

    func beginActivity() {
        stateLock.lock()
        _activeRequestsCount += 1
        stateLock.unlock()
        powerAssertion.retain(reason: "Sidehatch active build or release task")
        onStateChanged?()
    }

    func endActivity() {
        var didDecrement = false
        var shouldFireDeferredReload = false
        stateLock.lock()
        if _activeRequestsCount > 0 {
            _activeRequestsCount -= 1
            didDecrement = true
        }
        if _activeRequestsCount == 0 && _reloadPendingWhenIdle && !_reloadScheduled {
            _reloadPendingWhenIdle = false
            _reloadScheduled = true
            shouldFireDeferredReload = true
        }
        stateLock.unlock()
        if didDecrement {
            powerAssertion.release()
        }
        onStateChanged?()

        if shouldFireDeferredReload, let reloadCallback = onReloadRequested {
            let oldPID = ProcessInfo.processInfo.processIdentifier
            if let bundlePath = bundlePathForVerification, !bundlePath.isEmpty {
                if let promoteErr = layout.promoteStagedBundleIfPresent(to: bundlePath) {
                    recordAudit(
                        AuditEntry(
                            profileId: "system",
                            tier: .write,
                            allowed: true,
                            durationMs: 0,
                            summary: "sidehatch reload (auto-drain failed)",
                            exitCode: 2,
                            errorExcerpt: promoteErr
                        )
                    )
                    stateLock.lock()
                    _reloadScheduled = false
                    stateLock.unlock()
                    return
                }
            }
            recordAudit(
                AuditEntry(
                    profileId: "system",
                    tier: .write,
                    allowed: true,
                    durationMs: 0,
                    summary: "sidehatch reload (auto-drained pid \(oldPID))",
                    exitCode: 0
                )
            )
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + .milliseconds(100)) {
                reloadCallback()
            }
        }
    }

    /// Appends a single JSONL line atomically under `auditFileLock` with `O_APPEND` and rotates at 10 MiB.
    public func recordAudit(_ entry: AuditEntry) {
        stateLock.lock()
        _recentAudits.insert(entry, at: 0)
        if _recentAudits.count > Self.maxInMemoryAudits {
            _recentAudits.removeLast(_recentAudits.count - Self.maxInMemoryAudits)
        }
        stateLock.unlock()

        if let data = try? JSONEncoder().encode(entry),
           var line = String(data: data, encoding: .utf8) {
            line += "\n"
            let utf8 = Array(line.utf8)
            auditFileLock.lock()
            defer { auditFileLock.unlock() }

            let logPath = layout.auditLogURL.path
            var st = stat()
            if stat(logPath, &st) == 0 && Int(st.st_size) + utf8.count > Self.maxAuditLogBytes {
                let rotated = layout.auditLogURL.deletingLastPathComponent().appendingPathComponent("audit.jsonl.1").path
                _ = Darwin.rename(logPath, rotated)
            }

            let fd = Darwin.open(logPath, O_WRONLY | O_CREAT | O_APPEND, 0o600)
            if fd >= 0 {
                utf8.withUnsafeBytes { raw in
                    guard let base = raw.baseAddress else { return }
                    var offset = 0
                    while offset < raw.count {
                        let written = Darwin.write(fd, base.advanced(by: offset), raw.count - offset)
                        if written < 0 {
                            if errno == EINTR { continue }
                            break
                        }
                        if written == 0 { break }
                        offset += written
                    }
                }
                Darwin.close(fd)
            }
        }
        onStateChanged?()
    }

    private func makeLiveStreamConfig(for request: AirlockRequest, reqID: String?) -> ProcessRunner.LiveStreamConfig? {
        guard request.streamOutput, let id = reqID, !id.isEmpty else { return nil }
        try? FileManager.default.createDirectory(at: layout.streamsDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        return ProcessRunner.LiveStreamConfig(
            stdoutPath: layout.streamsDir.appendingPathComponent("\(id).out").path,
            stderrPath: layout.streamsDir.appendingPathComponent("\(id).err").path,
            nudgeFIFOPath: layout.runDir.appendingPathComponent("resp_\(id).fifo").path
        )
    }

    private func handleAwake(_ payload: AwakeRequestPayload) -> AirlockResponse {
        if payload.preventDisplaySleep != nil || payload.preventSleepDuringTasks != nil {
            try? updatePersistentPolicy { store in
                if let disp = payload.preventDisplaySleep {
                    store.keepAwakePreventDisplaySleep = disp
                }
                if let duringTasks = payload.preventSleepDuringTasks {
                    store.preventSleepDuringTasks = duringTasks
                }
            }
        }

        switch payload.action {
        case .status:
            break
        case .on:
            if let dur = payload.durationSeconds, dur > 0 {
                keepAwake = .timed(until: Date().addingTimeInterval(dur))
            } else {
                keepAwake = .indefinite
            }
        case .off:
            keepAwake = .off
        case .toggle:
            toggleKeepAwakeIndefinite()
        }

        let cur = keepAwake
        let snap = currentPolicySnapshot()
        var respObj: [String: Any] = [
            "ok": true,
            "keep_awake": cur.manifestLabel(),
            "is_manual_awake": cur.isActive(),
            "prevent_display_sleep": snap.keepAwakePreventDisplaySleep,
            "prevent_sleep_during_tasks": snap.preventSleepDuringTasks,
            "system_sleep_assertion_held": isHoldingSleepAssertion,
            "display_sleep_assertion_held": isHoldingDisplaySleepAssertion,
            "active_requests": activeRequestsCount,
            "active_background_jobs": detachedJobs.activeJobsCount
        ]
        if case .timed(let until) = cur {
            respObj["remaining_seconds"] = max(0, Int(until.timeIntervalSinceNow))
        }
        let data = (try? JSONSerialization.data(withJSONObject: respObj, options: [.prettyPrinted, .sortedKeys])) ?? Data()
        return AirlockResponse(ok: true, exitCode: 0, stdout: (String(data: data, encoding: .utf8) ?? "{}") + "\n")
    }

    public func handle(_ request: AirlockRequest, reqID: String? = nil) -> AirlockResponse {
        let clientPID: pid_t? = {
            guard let id = reqID else { return nil }
            let parts = id.split(separator: "_")
            guard parts.count >= 3, let raw = Int32(parts[1]), raw > 1 else { return nil }
            return raw
        }()

        switch request.kind {
        case .ping:
            let curAwake = keepAwake
            let qMetrics = queueMetricsProvider?() ?? (activeData: activeRequestsCount, queuedData: 0, maxConcurrency: AirlockServer.defaultMaxDataConcurrency)
            let payload: [String: Any] = [
                "status": "ok",
                "pid": ProcessInfo.processInfo.processIdentifier,
                "masterActive": masterActive,
                "writeValve": writeValve.manifestLabel(),
                "keepAwake": curAwake.manifestLabel(),
                "activeRequests": activeRequestsCount,
                "queuedRequests": qMetrics.queuedData,
                "maxConcurrentExec": qMetrics.maxConcurrency,
                "activeBackgroundJobs": detachedJobs.activeJobsCount,
                "reloadPendingWhenIdle": isReloadPendingWhenIdle,
                "sleepAssertionActive": powerAssertion.isHeld,
                "displaySleepAssertionActive": powerAssertion.isDisplaySleepPrevented
            ]
            let data = (try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])) ?? Data()
            return AirlockResponse(ok: true, exitCode: 0, stdout: (String(data: data, encoding: .utf8) ?? "{}") + "\n")

        case .status:
            let snap = currentPolicySnapshot()
            let curAwake = keepAwake
            let qMetrics = queueMetricsProvider?() ?? (activeData: activeRequestsCount, queuedData: 0, maxConcurrency: AirlockServer.defaultMaxDataConcurrency)
            let summaries = snap.profiles.map { PublicProfileSummary(from: $0, homeDir: PathUtils.realUserHome()) }
            let manifest = PublicManifest(
                daemonPID: ProcessInfo.processInfo.processIdentifier,
                masterActive: masterActive,
                writeValve: writeValve.manifestLabel(),
                keepAwake: curAwake.manifestLabel(),
                keepAwakePreventDisplaySleep: snap.keepAwakePreventDisplaySleep,
                preventSleepDuringTasks: snap.preventSleepDuringTasks,
                activeRequests: activeRequestsCount,
                queuedRequests: qMetrics.queuedData,
                maxConcurrentExec: qMetrics.maxConcurrency,
                activeBackgroundJobs: detachedJobs.activeJobsCount,
                sleepAssertionActive: powerAssertion.isHeld,
                displaySleepAssertionActive: powerAssertion.isDisplaySleepPrevented,
                shimsDirectory: layout.shimsDir.path,
                binDirectory: layout.binDir.path,
                envScriptPath: layout.envScriptURL.path,
                profiles: summaries
            )
            let enc = JSONEncoder()
            enc.outputFormatting = [.prettyPrinted, .sortedKeys]
            let out = (try? enc.encode(manifest)).flatMap { String(data: $0, encoding: .utf8) } ?? "{}"
            return AirlockResponse(ok: true, exitCode: 0, stdout: out + "\n")

        case .awake:
            return handleAwake(request.awake ?? AwakeRequestPayload(action: .status))

        case .propose:
            guard let proposal = request.proposal else {
                return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch: missing proposal payload.\n")
            }
            return handleProposal(proposal)

        case .reload:
            return handleReload(request.reload ?? ReloadRequestPayload(), cwd: request.cwd)

        case .bg:
            guard let bgPayload = request.bg else {
                return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch: missing bg payload.\n")
            }
            if (bgPayload.action == .start || bgPayload.action == .resume) && !masterActive {
                recordAudit(AuditEntry(profileId: "system", tier: .read, allowed: false, durationMs: 0, summary: "bg \(bgPayload.action.rawValue)", reason: "Sidehatch is paused"))
                return AirlockResponse(
                    ok: false,
                    exitCode: 77,
                    stderr: "Sidehatch is currently Paused in the macOS menu bar. Click the Sidehatch icon to resume.\n"
                )
            }
            return detachedJobs.handleRequest(bgPayload, cwd: request.cwd, engine: self, watchClientPID: clientPID)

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

        let liveStream = makeLiveStreamConfig(for: request, reqID: reqID)

        switch request.kind {
        case .git:
            return handleGit(args: request.gitArgs ?? [], cwd: request.cwd, timeout: request.timeoutSeconds, liveStream: liveStream)
        case .http:
            guard let httpReq = request.http else {
                return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch: missing http payload.\n")
            }
            return handleHTTP(httpReq, timeout: request.timeoutSeconds)
        case .exec:
            guard let execReq = request.exec else {
                return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch: missing exec payload.\n")
            }
            return handleProxiedExec(execReq, cwd: request.cwd, timeout: request.timeoutSeconds, liveStream: liveStream, watchClientPID: clientPID)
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

        approvalLock.lock()
        defer { approvalLock.unlock() }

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

    public static func verifyInstalledBundleIntegrity(bundlePath: String) -> String? {
        let appURL = URL(fileURLWithPath: bundlePath, isDirectory: true)
        let daemonBin = appURL.appendingPathComponent("Contents/MacOS/SidehatchApp").path
        let cliBin = appURL.appendingPathComponent("Contents/MacOS/sidehatch").path

        for binPath in [daemonBin, cliBin] {
            if !FileManager.default.isExecutableFile(atPath: binPath) {
                return "missing or non-executable binary: \(binPath)"
            }
            if let permErr = ProcessRunner.verifyOwnerAndPermissions(path: binPath) {
                return permErr
            }
        }

        let codesignBin = "/usr/bin/codesign"
        if FileManager.default.isExecutableFile(atPath: codesignBin) {
            let verifyRes = ProcessRunner.runSubprocess(
                executable: codesignBin,
                args: ["--verify", "--deep", "--strict", bundlePath],
                cwd: nil,
                env: ProcessRunner.buildHostEnvironment(envFiles: []),
                timeout: 10
            )
            if verifyRes.exitCode != 0 {
                let detail = verifyRes.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                return "codesign verification failed for \(bundlePath): \(detail)"
            }
        }
        return nil
    }

    private func handleReload(_ payload: ReloadRequestPayload, cwd: String?) -> AirlockResponse {
        let started = Date()
        let systemProfile = CapabilityProfile(
            id: "system",
            displayName: "Sidehatch Daemon",
            enabled: true,
            allowWrites: true,
            kind: .proxiedExec,
            allowedHosts: ["localhost"]
        )
        let summary = "sidehatch reload"
        let writeAuth = authorizeWriteIfNeeded(tier: .write, profile: systemProfile, summary: summary, cwd: cwd)
        if !writeAuth.ok {
            recordAudit(AuditEntry(profileId: "system", tier: .write, allowed: false, durationMs: 0, summary: summary, reason: writeAuth.error))
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch: \(writeAuth.error ?? "write locked")\n")
        }

        guard let reloadCallback = onReloadRequested else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch reload handler is unavailable in this mode.\n")
        }

        let hasStagedBundle = FileManager.default.fileExists(
            atPath: layout.stagedAppBundleURL.appendingPathComponent("Contents").path
        )
        if hasStagedBundle {
            if let stagedErr = Self.verifyInstalledBundleIntegrity(bundlePath: layout.stagedAppBundleURL.path) {
                let elapsed = Int(Date().timeIntervalSince(started) * 1000)
                recordAudit(
                    AuditEntry(
                        profileId: "system",
                        tier: .write,
                        allowed: true,
                        durationMs: elapsed,
                        summary: summary,
                        exitCode: 2,
                        errorExcerpt: stagedErr
                    )
                )
                return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch reload aborted (staged bundle integrity check failed): \(stagedErr)\n")
            }
        } else if let bundlePath = bundlePathForVerification, !bundlePath.isEmpty {
            if let verifyErr = Self.verifyInstalledBundleIntegrity(bundlePath: bundlePath) {
                let elapsed = Int(Date().timeIntervalSince(started) * 1000)
                recordAudit(
                    AuditEntry(
                        profileId: "system",
                        tier: .write,
                        allowed: true,
                        durationMs: elapsed,
                        summary: summary,
                        exitCode: 2,
                        errorExcerpt: verifyErr
                    )
                )
                return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch reload aborted (bundle integrity check failed): \(verifyErr)\n")
            }
        }

        if payload.waitForIdle {
            let deadline = Date().addingTimeInterval(max(0.0, min(300.0, payload.graceSeconds)))
            while activeRequestsCount > 0 && Date() < deadline {
                Thread.sleep(forTimeInterval: 0.1)
            }
        }

        let remaining = activeRequestsCount
        if remaining > 0 && !payload.force {
            stateLock.lock()
            _reloadPendingWhenIdle = true
            stateLock.unlock()

            let elapsed = Int(Date().timeIntervalSince(started) * 1000)
            let msg = "Sidehatch reload scheduled for idle drain: \(remaining) request(s)/background job(s) still in flight after \(Int(payload.graceSeconds))s. Daemon will auto-promote staged bundle and hot-reload automatically as soon as active tasks finish."
            recordAudit(
                AuditEntry(
                    profileId: "system",
                    tier: .write,
                    allowed: true,
                    durationMs: elapsed,
                    summary: "sidehatch reload (scheduled on idle)",
                    exitCode: 75
                )
            )
            let body = "{\"status\":\"scheduled_when_idle\",\"inFlight\":\(remaining)}\n"
            return AirlockResponse(ok: false, exitCode: 75, stdout: body, stderr: msg + "\n")
        }

        if let bundlePath = bundlePathForVerification, !bundlePath.isEmpty {
            if let promoteErr = layout.promoteStagedBundleIfPresent(to: bundlePath) {
                let elapsed = Int(Date().timeIntervalSince(started) * 1000)
                recordAudit(
                    AuditEntry(
                        profileId: "system",
                        tier: .write,
                        allowed: true,
                        durationMs: elapsed,
                        summary: summary,
                        exitCode: 2,
                        errorExcerpt: promoteErr
                    )
                )
                return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch reload aborted: \(promoteErr)\n")
            }
        }

        stateLock.lock()
        let alreadyScheduled = _reloadScheduled
        _reloadPendingWhenIdle = false
        _reloadScheduled = true
        stateLock.unlock()

        let oldPID = ProcessInfo.processInfo.processIdentifier
        let elapsed = Int(Date().timeIntervalSince(started) * 1000)
        recordAudit(
            AuditEntry(
                profileId: "system",
                tier: .write,
                allowed: true,
                durationMs: elapsed,
                summary: "sidehatch reload (pid \(oldPID))",
                exitCode: 0
            )
        )

        if !alreadyScheduled {
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + .milliseconds(150)) {
                reloadCallback()
            }
        }

        let out = "{\"status\":\"reloading\",\"oldPID\":\(oldPID)}\n"
        return AirlockResponse(ok: true, exitCode: 0, stdout: out)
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
        approvalLock.lock()
        let decision = delegate.requestPolicyApproval(proposal: proposal, existingSecretNames: existingSecrets)
        approvalLock.unlock()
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
            recordAudit(AuditEntry(profileId: ids, tier: .write, allowed: true, durationMs: elapsed, summary: "proposal (once): \(proposal.reason)", exitCode: 0))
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
                recordAudit(AuditEntry(profileId: ids, tier: .write, allowed: true, durationMs: elapsed, summary: "proposal (read-only): \(proposal.reason)", exitCode: 0))
                return AirlockResponse(ok: true, exitCode: 0, stdout: "{\"status\":\"approved_read_only\"}\n")
            } catch {
                return AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch: Failed to save policy: \(error)\n")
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
                recordAudit(AuditEntry(profileId: ids, tier: .write, allowed: true, durationMs: elapsed, summary: "proposal (saved): \(proposal.reason)", exitCode: 0))
                return AirlockResponse(ok: true, exitCode: 0, stdout: "{\"status\":\"approved\"}\n")
            } catch {
                return AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch: Failed to save policy: \(error)\n")
            }
        }
    }
}
