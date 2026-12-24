import Darwin
import Foundation
import IOKit.pwr_mgt

/// Native macOS Caffeine / Keep-Awake & Active-Task power assertion manager (`IOKit.pwr_mgt` + `ProcessInfo`).
/// Replaces standalone `Caffeine.app`: prevents both idle system sleep and (by default) idle display sleep during
/// manual/timed Keep-Awake as well as active Sidehatch foreground/background tasks, preventing screen-off link drops.
public final class PowerAssertionManager: @unchecked Sendable {
    private let lock = NSLock()
    private var taskRetainCount: Int = 0
    private var manualSystemAwake: Bool = false
    private var preventDisplaySleepFlag: Bool = true
    private var autoPreventOnTasks: Bool = true

    private var systemAssertionID: IOPMAssertionID = IOPMAssertionID(0)
    private var hasSystemAssertion: Bool = false
    private var displayAssertionID: IOPMAssertionID = IOPMAssertionID(0)
    private var hasDisplayAssertion: Bool = false
    private var activityToken: NSObjectProtocol?

    public init() {}

    deinit {
        lock.lock()
        releaseAllLocked()
        lock.unlock()
    }

    public var isHeld: Bool {
        lock.lock()
        defer { lock.unlock() }
        let wantsSys = manualSystemAwake || (autoPreventOnTasks && taskRetainCount > 0)
        return wantsSys && (hasSystemAssertion || activityToken != nil)
    }

    public var isDisplaySleepPrevented: Bool {
        lock.lock()
        defer { lock.unlock() }
        let wantsSys = manualSystemAwake || (autoPreventOnTasks && taskRetainCount > 0)
        let wantsDisp = wantsSys && preventDisplaySleepFlag
        return wantsDisp && (hasDisplayAssertion || activityToken != nil)
    }

    public var retainCountValue: Int {
        lock.lock()
        defer { lock.unlock() }
        return taskRetainCount
    }

    public func retain(reason: String = "Sidehatch active build/release task") {
        lock.lock()
        defer { lock.unlock() }
        taskRetainCount += 1
        reconcileAssertionsLocked(reason: reason)
    }

    public func release() {
        lock.lock()
        defer { lock.unlock() }
        if taskRetainCount > 0 {
            taskRetainCount -= 1
        }
        reconcileAssertionsLocked(reason: "Sidehatch Keep-Awake")
    }

    public func configureKeepAwake(
        manualAwake: Bool,
        preventDisplaySleep: Bool,
        preventDuringTasks: Bool,
        reason: String = "Sidehatch Keep-Awake (Caffeine)"
    ) {
        lock.lock()
        defer { lock.unlock() }
        manualSystemAwake = manualAwake
        preventDisplaySleepFlag = preventDisplaySleep
        autoPreventOnTasks = preventDuringTasks
        reconcileAssertionsLocked(reason: reason)
    }

    private func reconcileAssertionsLocked(reason: String) {
        let wantSystem = manualSystemAwake || (autoPreventOnTasks && taskRetainCount > 0)
        let wantDisplay = wantSystem && preventDisplaySleepFlag

        if wantSystem && !hasSystemAssertion {
            var aid = IOPMAssertionID(0)
            let kr = IOPMAssertionCreateWithName(
                kIOPMAssertionTypePreventUserIdleSystemSleep as CFString,
                IOPMAssertionLevel(kIOPMAssertionLevelOn),
                reason as CFString,
                &aid
            )
            if kr == kIOReturnSuccess {
                systemAssertionID = aid
                hasSystemAssertion = true
            }
        } else if !wantSystem && hasSystemAssertion {
            IOPMAssertionRelease(systemAssertionID)
            systemAssertionID = IOPMAssertionID(0)
            hasSystemAssertion = false
        }

        if wantDisplay && !hasDisplayAssertion {
            var did = IOPMAssertionID(0)
            let kr = IOPMAssertionCreateWithName(
                kIOPMAssertionTypePreventUserIdleDisplaySleep as CFString,
                IOPMAssertionLevel(kIOPMAssertionLevelOn),
                reason as CFString,
                &did
            )
            if kr == kIOReturnSuccess {
                displayAssertionID = did
                hasDisplayAssertion = true
            }
        } else if !wantDisplay && hasDisplayAssertion {
            IOPMAssertionRelease(displayAssertionID)
            displayAssertionID = IOPMAssertionID(0)
            hasDisplayAssertion = false
        }

        if (wantSystem || wantDisplay) && activityToken == nil {
            activityToken = ProcessInfo.processInfo.beginActivity(
                options: [.suddenTerminationDisabled, .userInitiated],
                reason: reason
            )
        } else if !wantSystem && !wantDisplay, let token = activityToken {
            ProcessInfo.processInfo.endActivity(token)
            activityToken = nil
        }
    }

    private func releaseAllLocked() {
        if hasDisplayAssertion {
            IOPMAssertionRelease(displayAssertionID)
            displayAssertionID = IOPMAssertionID(0)
            hasDisplayAssertion = false
        }
        if hasSystemAssertion {
            IOPMAssertionRelease(systemAssertionID)
            systemAssertionID = IOPMAssertionID(0)
            hasSystemAssertion = false
        }
        if let token = activityToken {
            ProcessInfo.processInfo.endActivity(token)
            activityToken = nil
        }
    }
}

public struct DetachedJobSavedSpec: Codable, Equatable, Sendable {
    public var jobId: String
    public var cwd: String
    public var steps: [DetachedJobStepSpec]
    public var autoResumeOnRestart: Bool

    public init(jobId: String, cwd: String, steps: [DetachedJobStepSpec], autoResumeOnRestart: Bool = true) {
        self.jobId = jobId
        self.cwd = cwd
        self.steps = steps
        self.autoResumeOnRestart = autoResumeOnRestart
    }
}

public struct DetachedJobStepStatus: Codable, Equatable, Sendable {
    public var index: Int
    public var label: String
    public var profileId: String
    public var summary: String
    public var timeoutSeconds: Double
    public var state: String
    public var exitCode: Int32?
    public var startedAt: TimeInterval?
    public var finishedAt: TimeInterval?
    public var durationSeconds: Double?
    public var errorExcerpt: String?
}

public struct DetachedJobStatusRecord: Codable, Equatable, Sendable {
    public var jobId: String
    public var state: String // "running" | "succeeded" | "failed" | "timed_out" | "cancelled"
    public var cwd: String
    public var createdAt: TimeInterval
    public var startedAt: TimeInterval
    public var finishedAt: TimeInterval?
    public var currentStepIndex: Int
    public var totalSteps: Int
    public var activePID: Int32?
    public var exitCode: Int32?
    public var errorExcerpt: String?
    public var logPath: String
    public var statusPath: String
    public var steps: [DetachedJobStepStatus]

    public var isTerminal: Bool {
        state != "running"
    }
}

private final class ActiveDetachedJobContext: @unchecked Sendable {
    let jobId: String
    let lock = NSLock()
    var record: DetachedJobStatusRecord
    var activeChildPID: pid_t = 0
    var cancelRequested: Bool = false
    var waiters: [UUID: DispatchSemaphore] = [:]

    init(record: DetachedJobStatusRecord) {
        self.jobId = record.jobId
        self.record = record
    }

    func notifyAllWaitersLocked() {
        let sems = Array(waiters.values)
        waiters.removeAll()
        for s in sems {
            s.signal()
        }
    }
}

/// Daemon-owned detached background job supervisor (`sidehatch bg`).
/// Runs 1..N pre-authorized `CapabilityProfile` steps inside `Sidehatch.app` with `watchClientPID: nil`
/// so AI agent single-turn step-limit cutoffs or Mac client reconnects never kill long CI / PatchBuild / P6N pipelines.
public final class DetachedJobManager: @unchecked Sendable {
    public static let exitStillRunning: Int32 = 75

    private let layout: AirlockLayout
    private let lock = NSLock()
    private var activeContexts: [String: ActiveDetachedJobContext] = [:]
    private var interruptedJobIDsOnStartup: [String] = []

    public init(layout: AirlockLayout, isDaemon: Bool = true) {
        self.layout = layout
        if isDaemon {
            self.reconcileOrphanedJobsOnStartup()
        }
    }

    public var activeJobsCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return activeContexts.count
    }

    public static func sanitizeJobID(_ raw: String?) -> String {
        if let r = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !r.isEmpty {
            let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-_."))
            let cleaned = String(r.unicodeScalars.map { allowed.contains($0) ? Character($0) : "_" }.prefix(80))
            if !cleaned.isEmpty && cleaned != "." && cleaned != ".." {
                return cleaned
            }
        }
        let ts = Int64(Date().timeIntervalSince1970)
        let short = UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(8).lowercased()
        return "bg-\(ts)-\(short)"
    }

    private func jobDirectory(for jobId: String) -> URL {
        layout.jobsDir.appendingPathComponent(jobId, isDirectory: true)
    }

    private func statusFileURL(for jobId: String) -> URL {
        jobDirectory(for: jobId).appendingPathComponent("status.json")
    }

    private func specFileURL(for jobId: String) -> URL {
        jobDirectory(for: jobId).appendingPathComponent("spec.json")
    }

    private func logFileURL(for jobId: String) -> URL {
        jobDirectory(for: jobId).appendingPathComponent("output.log")
    }

    private func persistSpec(_ spec: DetachedJobSavedSpec) {
        let dir = jobDirectory(for: spec.jobId)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? enc.encode(spec) else { return }
        let dst = specFileURL(for: spec.jobId)
        let tmp = dir.appendingPathComponent(".spec.json.tmp.\(UUID().uuidString.prefix(8))")
        if (try? data.write(to: tmp)) != nil {
            chmod(tmp.path, 0o600)
            _ = Darwin.rename(tmp.path, dst.path)
        }
    }

    private func loadPersistedSpec(jobId: String) -> DetachedJobSavedSpec? {
        let url = specFileURL(for: jobId)
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(DetachedJobSavedSpec.self, from: data)
    }

    private func persistStatus(_ record: DetachedJobStatusRecord) {
        let dir = jobDirectory(for: record.jobId)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? enc.encode(record) else { return }
        let dst = statusFileURL(for: record.jobId)
        let tmp = dir.appendingPathComponent(".status.json.tmp.\(UUID().uuidString.prefix(8))")
        if (try? data.write(to: tmp)) != nil {
            chmod(tmp.path, 0o600)
            _ = Darwin.rename(tmp.path, dst.path)
        }
    }

    private func loadPersistedStatus(jobId: String) -> DetachedJobStatusRecord? {
        let url = statusFileURL(for: jobId)
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(DetachedJobStatusRecord.self, from: data)
    }

    public func reconcileOrphanedJobsOnStartup() {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(at: layout.jobsDir, includingPropertiesForKeys: nil) else {
            return
        }
        let now = Date().timeIntervalSince1970
        var interrupted: [String] = []
        for dir in entries {
            let sfile = dir.appendingPathComponent("status.json")
            guard let data = try? Data(contentsOf: sfile),
                  var rec = try? JSONDecoder().decode(DetachedJobStatusRecord.self, from: data),
                  rec.state == "running" else {
                continue
            }
            if let pid = rec.activePID, pid > 1 {
                _ = Darwin.kill(-pid, SIGTERM)
                _ = Darwin.kill(pid, SIGTERM)
            }
            rec.state = "failed"
            rec.activePID = nil
            rec.exitCode = 1
            rec.finishedAt = now
            rec.errorExcerpt = "Sidehatch daemon restarted while detached job was running."
            for idx in rec.steps.indices where rec.steps[idx].state == "running" || rec.steps[idx].state == "pending" {
                rec.steps[idx].state = (rec.steps[idx].state == "running") ? "failed" : "skipped"
                if rec.steps[idx].finishedAt == nil {
                    rec.steps[idx].finishedAt = now
                }
            }
            persistStatus(rec)
            interrupted.append(rec.jobId)
        }
        lock.lock()
        interruptedJobIDsOnStartup = interrupted
        lock.unlock()
    }

    /// Automatically resumes interrupted detached jobs that persisted `spec.json` with `autoResumeOnRestart == true`.
    public func recoverInterruptedJobsOnStartup(engine: ExecutionEngine) {
        lock.lock()
        let pending = interruptedJobIDsOnStartup
        interruptedJobIDsOnStartup.removeAll()
        lock.unlock()

        for jobId in pending {
            guard let spec = loadPersistedSpec(jobId: jobId), spec.autoResumeOnRestart else {
                continue
            }
            _ = resumeJob(
                payload: DetachedJobRequestPayload(action: .resume, jobId: jobId),
                cwd: spec.cwd,
                engine: engine,
                isAutoRecovery: true
            )
        }
    }

    public static func pruneCompletedJobsOffline(layout: AirlockLayout, maxAgeSeconds: TimeInterval) -> Int {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(at: layout.jobsDir, includingPropertiesForKeys: [.contentModificationDateKey]) else {
            return 0
        }
        let now = Date().timeIntervalSince1970
        var removed = 0
        for dir in entries {
            let sfile = dir.appendingPathComponent("status.json")
            if let data = try? Data(contentsOf: sfile),
               let rec = try? JSONDecoder().decode(DetachedJobStatusRecord.self, from: data) {
                if !rec.isTerminal { continue }
                let anchor = rec.finishedAt ?? rec.createdAt
                if (now - anchor) >= maxAgeSeconds {
                    if (try? fm.removeItem(at: dir)) != nil {
                        removed += 1
                    }
                }
            }
        }
        return removed
    }

    public func pruneCompletedJobs(maxAgeSeconds: TimeInterval) -> Int {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(at: layout.jobsDir, includingPropertiesForKeys: [.contentModificationDateKey]) else {
            return 0
        }
        let now = Date().timeIntervalSince1970
        var removed = 0
        for dir in entries {
            let jobId = dir.lastPathComponent
            lock.lock()
            let isLive = activeContexts[jobId] != nil
            lock.unlock()
            if isLive { continue }

            let sfile = dir.appendingPathComponent("status.json")
            if let data = try? Data(contentsOf: sfile),
               let rec = try? JSONDecoder().decode(DetachedJobStatusRecord.self, from: data) {
                if !rec.isTerminal { continue }
                let anchor = rec.finishedAt ?? rec.createdAt
                if (now - anchor) >= maxAgeSeconds {
                    if (try? fm.removeItem(at: dir)) != nil {
                        removed += 1
                    }
                }
            }
        }
        return removed
    }

    private static func readLogTail(path: String, maxLines: Int) -> String {
        guard maxLines > 0, let text = try? String(contentsOfFile: path, encoding: .utf8) else {
            return ""
        }
        let lines = text.components(separatedBy: .newlines)
        let trimmed = (lines.last == "") ? Array(lines.dropLast()) : lines
        if trimmed.count <= maxLines {
            return trimmed.joined(separator: "\n")
        }
        return trimmed.suffix(maxLines).joined(separator: "\n")
    }

    private static func appendBanner(to logPath: String, text: String) {
        let fd = Darwin.open(logPath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return }
        defer { Darwin.close(fd) }
        let bytes = Array(text.utf8)
        bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var off = 0
            while off < raw.count {
                let w = Darwin.write(fd, base.advanced(by: off), raw.count - off)
                if w > 0 { off += w } else if w < 0 && errno == EINTR { continue } else { break }
            }
        }
    }

    private func encodeJSONPayload(_ dict: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: dict, options: [.prettyPrinted, .sortedKeys]),
              let text = String(data: data, encoding: .utf8) else {
            return "{}\n"
        }
        return text + "\n"
    }

    private func serializeJobDict(_ rec: DetachedJobStatusRecord, tailLines: Int, waitExpired: Bool = false) -> [String: Any] {
        let now = Date().timeIntervalSince1970
        let endTs = rec.finishedAt ?? now
        let elapsed = round(max(0.0, endTs - rec.startedAt) * 100.0) / 100.0
        let effectiveTail = (rec.state == "failed" || rec.state == "timed_out") ? max(tailLines, 80) : tailLines

        let stepsArr: [[String: Any]] = rec.steps.map { s in
            var d: [String: Any] = [
                "index": s.index,
                "label": s.label,
                "profile_id": s.profileId,
                "summary": s.summary,
                "timeout_sec": s.timeoutSeconds,
                "state": s.state
            ]
            if let ec = s.exitCode { d["exit_code"] = Int(ec) }
            if let dur = s.durationSeconds { d["duration_sec"] = dur }
            if let err = s.errorExcerpt { d["error_excerpt"] = err }
            return d
        }

        var out: [String: Any] = [
            "ok": rec.state == "succeeded" || rec.state == "running",
            "job_id": rec.jobId,
            "state": rec.state,
            "is_terminal": rec.isTerminal,
            "wait_expired": waitExpired,
            "current_step": rec.currentStepIndex + 1,
            "total_steps": rec.totalSteps,
            "elapsed_sec": elapsed,
            "cwd": rec.cwd,
            "log_file": rec.logPath,
            "status_file": rec.statusPath,
            "has_saved_spec": FileManager.default.fileExists(atPath: specFileURL(for: rec.jobId).path),
            "steps": stepsArr
        ]
        if let pid = rec.activePID { out["active_pid"] = Int(pid) }
        if let ec = rec.exitCode { out["exit_code"] = Int(ec) }
        if let err = rec.errorExcerpt { out["error_excerpt"] = err }
        if effectiveTail > 0 {
            out["log_tail"] = Self.readLogTail(path: rec.logPath, maxLines: effectiveTail)
        }
        return out
    }

    func handleRequest(
        _ payload: DetachedJobRequestPayload,
        cwd: String?,
        engine: ExecutionEngine,
        watchClientPID: pid_t?
    ) -> AirlockResponse {
        switch payload.action {
        case .start:
            return startJob(payload: payload, cwd: cwd, engine: engine)
        case .resume:
            return resumeJob(payload: payload, cwd: cwd, engine: engine, isAutoRecovery: false)
        case .status:
            return queryStatus(jobId: payload.jobId, tailLines: payload.tailLines ?? 40)
        case .wait:
            return waitForJob(
                jobId: payload.jobId,
                waitTimeoutSeconds: payload.waitTimeoutSeconds ?? 3600.0,
                tailLines: payload.tailLines ?? 50,
                watchClientPID: watchClientPID
            )
        case .list:
            return listJobs()
        case .cancel:
            return cancelJob(jobId: payload.jobId, tailLines: payload.tailLines ?? 30)
        }
    }

    private func prepareSteps(
        rawSteps: [DetachedJobStepSpec],
        cwd: String?,
        engine: ExecutionEngine
    ) -> Result<[(label: String, prepared: PreparedAuthorizedExec, timeout: Double)], AirlockResponse> {
        var preparedSteps: [(label: String, prepared: PreparedAuthorizedExec, timeout: Double)] = []
        for (idx, stepSpec) in rawSteps.enumerated() {
            switch engine.prepareAuthorizedExec(stepSpec.exec, cwd: cwd) {
            case .failure(let errResp):
                return .failure(errResp)
            case .success(let prep):
                let stepLabel = (stepSpec.label?.isEmpty == false) ? stepSpec.label! : "step-\(idx + 1)"
                let inferred = ProcessRunner.inferDefaultExecTimeout(
                    scriptOrExecPath: stepSpec.exec.executable,
                    args: stepSpec.exec.args
                )
                let resolvedTimeout = min(
                    ProcessRunner.maxAllowedTimeoutSeconds,
                    max(5.0, stepSpec.timeoutSeconds ?? inferred)
                )
                preparedSteps.append((stepLabel, prep, resolvedTimeout))
            }
        }
        return .success(preparedSteps)
    }

    private func startJob(payload: DetachedJobRequestPayload, cwd: String?, engine: ExecutionEngine) -> AirlockResponse {
        guard let rawSteps = payload.steps, !rawSteps.isEmpty else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch bg start: at least one execution step is required.\n")
        }

        let jobId = Self.sanitizeJobID(payload.jobId)
        lock.lock()
        if activeContexts[jobId] != nil {
            lock.unlock()
            return AirlockResponse(
                ok: false,
                exitCode: 2,
                stderr: "Sidehatch bg start: job '\(jobId)' is already running. Check `sidehatch bg status \(jobId)` or choose a different --id.\n"
            )
        }
        lock.unlock()

        let preparedSteps: [(label: String, prepared: PreparedAuthorizedExec, timeout: Double)]
        switch prepareSteps(rawSteps: rawSteps, cwd: cwd, engine: engine) {
        case .failure(let errResp):
            return errResp
        case .success(let prep):
            preparedSteps = prep
        }

        let dir = jobDirectory(for: jobId)
        try? FileManager.default.removeItem(at: dir)
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        } catch {
            return AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch bg start: failed creating job dir: \(error)\n")
        }

        let effectiveCwd = cwd ?? layout.baseDir.path
        let savedSpec = DetachedJobSavedSpec(
            jobId: jobId,
            cwd: effectiveCwd,
            steps: rawSteps,
            autoResumeOnRestart: payload.autoResumeOnRestart ?? true
        )
        persistSpec(savedSpec)

        let logPath = logFileURL(for: jobId).path
        let statusPath = statusFileURL(for: jobId).path
        _ = FileManager.default.createFile(atPath: logPath, contents: Data(), attributes: [.posixPermissions: 0o600])

        let now = Date().timeIntervalSince1970
        let initialSteps = preparedSteps.enumerated().map { idx, item in
            DetachedJobStepStatus(
                index: idx,
                label: item.label,
                profileId: item.prepared.profile.id,
                summary: item.prepared.summary,
                timeoutSeconds: item.timeout,
                state: idx == 0 ? "running" : "pending"
            )
        }
        let initialRecord = DetachedJobStatusRecord(
            jobId: jobId,
            state: "running",
            cwd: effectiveCwd,
            createdAt: now,
            startedAt: now,
            finishedAt: nil,
            currentStepIndex: 0,
            totalSteps: preparedSteps.count,
            activePID: nil,
            exitCode: nil,
            errorExcerpt: nil,
            logPath: logPath,
            statusPath: statusPath,
            steps: initialSteps
        )

        let ctx = ActiveDetachedJobContext(record: initialRecord)
        lock.lock()
        if activeContexts[jobId] != nil {
            lock.unlock()
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch bg start: job '\(jobId)' is already running.\n")
        }
        activeContexts[jobId] = ctx
        lock.unlock()

        persistStatus(initialRecord)
        engine.beginActivity()

        PosixThread.detach(name: "sh.bg.\(jobId)", stackSize: 512 * 1024) { [weak self, weak engine] in
            guard let self = self else { return }
            defer {
                self.lock.lock()
                self.activeContexts.removeValue(forKey: jobId)
                self.lock.unlock()
                engine?.endActivity()
            }
            self.runDetachedPipeline(ctx: ctx, steps: preparedSteps, startIndex: 0, engine: engine)
        }

        let body = encodeJSONPayload(serializeJobDict(initialRecord, tailLines: 0))
        return AirlockResponse(ok: true, exitCode: 0, stdout: body)
    }

    private func resumeJob(
        payload: DetachedJobRequestPayload,
        cwd: String?,
        engine: ExecutionEngine,
        isAutoRecovery: Bool
    ) -> AirlockResponse {
        guard let rawId = payload.jobId?.trimmingCharacters(in: .whitespacesAndNewlines), !rawId.isEmpty else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch bg resume: job_id is required.\n")
        }
        let jobId = Self.sanitizeJobID(rawId)

        lock.lock()
        if activeContexts[jobId] != nil {
            lock.unlock()
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch bg resume: job '\(jobId)' is already running.\n")
        }
        lock.unlock()

        guard let savedSpec = loadPersistedSpec(jobId: jobId), !savedSpec.steps.isEmpty else {
            return AirlockResponse(
                ok: false,
                exitCode: 2,
                stderr: "Sidehatch bg resume: no saved spec.json found for job '\(jobId)'. Re-submit via `sidehatch bg start --id \(jobId) ...`.\n"
            )
        }

        let existingStatus = loadPersistedStatus(jobId: jobId)
        let effectiveCwd = savedSpec.cwd.isEmpty ? (cwd ?? layout.baseDir.path) : savedSpec.cwd

        let preparedSteps: [(label: String, prepared: PreparedAuthorizedExec, timeout: Double)]
        switch prepareSteps(rawSteps: savedSpec.steps, cwd: effectiveCwd, engine: engine) {
        case .failure(let errResp):
            return errResp
        case .success(let prep):
            preparedSteps = prep
        }

        let startIndex: Int
        if let explicitFrom = payload.fromStep?.trimmingCharacters(in: .whitespacesAndNewlines), !explicitFrom.isEmpty {
            if let oneBased = Int(explicitFrom), oneBased >= 1 && oneBased <= preparedSteps.count {
                startIndex = oneBased - 1
            } else if let byLabel = preparedSteps.firstIndex(where: { $0.label.caseInsensitiveCompare(explicitFrom) == .orderedSame }) {
                startIndex = byLabel
            } else {
                let labels = preparedSteps.enumerated().map { "\($0.offset + 1):\($0.element.label)" }.joined(separator: ", ")
                return AirlockResponse(
                    ok: false,
                    exitCode: 2,
                    stderr: "Sidehatch bg resume: invalid --from-step '\(explicitFrom)' (available steps: \(labels)).\n"
                )
            }
        } else if let prev = existingStatus, prev.steps.count == preparedSteps.count,
                  let firstIncomplete = prev.steps.firstIndex(where: { $0.state != "succeeded" }) {
            startIndex = firstIncomplete
        } else {
            startIndex = 0
        }

        let now = Date().timeIntervalSince1970
        let logPath = logFileURL(for: jobId).path
        let statusPath = statusFileURL(for: jobId).path
        if !FileManager.default.fileExists(atPath: logPath) {
            _ = FileManager.default.createFile(atPath: logPath, contents: Data(), attributes: [.posixPermissions: 0o600])
        }

        let mergedSteps: [DetachedJobStepStatus] = preparedSteps.enumerated().map { idx, item in
            if idx < startIndex, let prevStep = existingStatus?.steps[safe: idx], prevStep.state == "succeeded" {
                return prevStep
            }
            return DetachedJobStepStatus(
                index: idx,
                label: item.label,
                profileId: item.prepared.profile.id,
                summary: item.prepared.summary,
                timeoutSeconds: item.timeout,
                state: idx == startIndex ? "running" : "pending"
            )
        }

        let resumedRecord = DetachedJobStatusRecord(
            jobId: jobId,
            state: "running",
            cwd: effectiveCwd,
            createdAt: existingStatus?.createdAt ?? now,
            startedAt: now,
            finishedAt: nil,
            currentStepIndex: startIndex,
            totalSteps: preparedSteps.count,
            activePID: nil,
            exitCode: nil,
            errorExcerpt: nil,
            logPath: logPath,
            statusPath: statusPath,
            steps: mergedSteps
        )

        let ctx = ActiveDetachedJobContext(record: resumedRecord)
        lock.lock()
        if activeContexts[jobId] != nil {
            lock.unlock()
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch bg resume: job '\(jobId)' is already running.\n")
        }
        activeContexts[jobId] = ctx
        lock.unlock()

        let reasonTag = isAutoRecovery ? "AUTO-RESUMING after daemon restart" : "RESUMING"
        Self.appendBanner(
            to: logPath,
            text: "\n=== [Sidehatch bg \(jobId)] \(reasonTag) from Step \(startIndex + 1)/\(preparedSteps.count) (\(preparedSteps[startIndex].label)) ===\n"
        )
        persistStatus(resumedRecord)
        engine.beginActivity()

        PosixThread.detach(name: "sh.bg.\(jobId)", stackSize: 512 * 1024) { [weak self, weak engine] in
            guard let self = self else { return }
            defer {
                self.lock.lock()
                self.activeContexts.removeValue(forKey: jobId)
                self.lock.unlock()
                engine?.endActivity()
            }
            self.runDetachedPipeline(ctx: ctx, steps: preparedSteps, startIndex: startIndex, engine: engine)
        }

        let body = encodeJSONPayload(serializeJobDict(resumedRecord, tailLines: 0))
        return AirlockResponse(ok: true, exitCode: 0, stdout: body)
    }

    private func recordTerminalJobAudit(
        ctx: ActiveDetachedJobContext,
        steps: [(label: String, prepared: PreparedAuthorizedExec, timeout: Double)],
        engine: ExecutionEngine?
    ) {
        guard let eng = engine else { return }
        ctx.lock.lock()
        let rec = ctx.record
        ctx.lock.unlock()

        let highestTier: AccessTier = steps.contains(where: { $0.prepared.tier == .write }) ? .write : .read
        let okSteps = rec.steps.filter { $0.state == "succeeded" }.count
        let durMs = Int(max(0.0, (rec.finishedAt ?? Date().timeIntervalSince1970) - rec.startedAt) * 1000.0)
        let ec = rec.exitCode ?? (rec.state == "succeeded" ? 0 : 1)
        eng.recordAudit(
            AuditEntry(
                profileId: "bg",
                tier: highestTier,
                allowed: true,
                durationMs: durMs,
                summary: "bg \(rec.jobId) (\(okSteps)/\(rec.totalSteps) steps \(rec.state))",
                exitCode: ec,
                timedOut: ec == 124,
                errorExcerpt: rec.errorExcerpt
            )
        )
    }

    private func runDetachedPipeline(
        ctx: ActiveDetachedJobContext,
        steps: [(label: String, prepared: PreparedAuthorizedExec, timeout: Double)],
        startIndex: Int,
        engine: ExecutionEngine?
    ) {
        let logPath = ctx.record.logPath

        for idx in startIndex..<steps.count {
            let item = steps[idx]
            ctx.lock.lock()
            let wasCancelled = ctx.cancelRequested
            if !wasCancelled {
                ctx.record.currentStepIndex = idx
                ctx.record.steps[idx].state = "running"
                ctx.record.steps[idx].startedAt = Date().timeIntervalSince1970
                persistStatus(ctx.record)
            }
            ctx.lock.unlock()

            if wasCancelled {
                markRemainingStepsSkippedAndFinish(ctx: ctx, fromIndex: idx, finalState: "cancelled", exitCode: 130, excerpt: "Cancelled by user")
                recordTerminalJobAudit(ctx: ctx, steps: steps, engine: engine)
                return
            }

            let stepStart = Date()
            Self.appendBanner(
                to: logPath,
                text: "=== [Sidehatch bg \(ctx.jobId)] Step \(idx + 1)/\(steps.count) (\(item.label)): \(item.prepared.summary) ===\n"
            )

            guard let eng = engine else {
                markRemainingStepsSkippedAndFinish(ctx: ctx, fromIndex: idx, finalState: "failed", exitCode: 1, excerpt: "Engine shut down")
                return
            }

            let streamCfg = ProcessRunner.LiveStreamConfig(stdoutPath: logPath, stderrPath: logPath, nudgeFIFOPath: nil, append: true)
            let res = eng.executePreparedExec(
                item.prepared,
                timeout: item.timeout,
                liveStream: streamCfg,
                watchClientPID: nil,
                onSpawned: { pid in
                    ctx.lock.lock()
                    ctx.activeChildPID = pid
                    ctx.record.activePID = pid
                    let alreadyCancelled = ctx.cancelRequested
                    self.persistStatus(ctx.record)
                    ctx.lock.unlock()
                    if alreadyCancelled && pid > 1 {
                        _ = Darwin.kill(-pid, SIGTERM)
                        _ = Darwin.kill(pid, SIGTERM)
                    }
                }
            )

            let stepEnd = Date()
            let stepDur = round(stepEnd.timeIntervalSince(stepStart) * 100.0) / 100.0
            let excerpt = res.exitCode == 0 ? nil : ProcessRunner.extractErrorExcerpt(stderr: res.stderr, stdout: res.stdout)

            ctx.lock.lock()
            let cancelledNow = ctx.cancelRequested
            ctx.activeChildPID = 0
            ctx.record.activePID = nil
            ctx.record.steps[idx].finishedAt = stepEnd.timeIntervalSince1970
            ctx.record.steps[idx].durationSeconds = stepDur
            ctx.record.steps[idx].exitCode = cancelledNow ? 130 : res.exitCode
            ctx.record.steps[idx].errorExcerpt = cancelledNow ? "Cancelled by user" : excerpt

            if cancelledNow {
                ctx.record.steps[idx].state = "cancelled"
                ctx.lock.unlock()
                Self.appendBanner(to: logPath, text: "=== [Sidehatch bg \(ctx.jobId)] CANCELLED at step \(idx + 1)/\(steps.count) ===\n")
                markRemainingStepsSkippedAndFinish(ctx: ctx, fromIndex: idx + 1, finalState: "cancelled", exitCode: 130, excerpt: "Cancelled by user")
                recordTerminalJobAudit(ctx: ctx, steps: steps, engine: engine)
                return
            }

            if res.exitCode != 0 {
                let failState = (res.exitCode == 124) ? "timed_out" : "failed"
                ctx.record.steps[idx].state = failState
                ctx.lock.unlock()
                Self.appendBanner(
                    to: logPath,
                    text: "=== [Sidehatch bg \(ctx.jobId)] FAILED at step \(idx + 1)/\(steps.count) (exit=\(res.exitCode), \(stepDur)s) ===\n"
                )
                markRemainingStepsSkippedAndFinish(
                    ctx: ctx,
                    fromIndex: idx + 1,
                    finalState: failState,
                    exitCode: res.exitCode,
                    excerpt: excerpt ?? "Step '\(item.label)' exited with code \(res.exitCode)"
                )
                recordTerminalJobAudit(ctx: ctx, steps: steps, engine: engine)
                return
            }

            ctx.record.steps[idx].state = "succeeded"
            persistStatus(ctx.record)
            ctx.lock.unlock()
        }

        let fin = Date().timeIntervalSince1970
        Self.appendBanner(to: logPath, text: "=== [Sidehatch bg \(ctx.jobId)] SUCCEEDED (\(steps.count)/\(steps.count) steps) ===\n")
        ctx.lock.lock()
        ctx.record.state = "succeeded"
        ctx.record.activePID = nil
        ctx.record.exitCode = 0
        ctx.record.errorExcerpt = nil
        ctx.record.finishedAt = fin
        persistStatus(ctx.record)
        ctx.notifyAllWaitersLocked()
        ctx.lock.unlock()
        recordTerminalJobAudit(ctx: ctx, steps: steps, engine: engine)
    }

    private func markRemainingStepsSkippedAndFinish(
        ctx: ActiveDetachedJobContext,
        fromIndex: Int,
        finalState: String,
        exitCode: Int32,
        excerpt: String?
    ) {
        let now = Date().timeIntervalSince1970
        ctx.lock.lock()
        if fromIndex < ctx.record.steps.count {
            for k in fromIndex..<ctx.record.steps.count where ctx.record.steps[k].state == "pending" {
                ctx.record.steps[k].state = "skipped"
            }
        }
        ctx.record.state = finalState
        ctx.record.activePID = nil
        ctx.record.exitCode = exitCode
        ctx.record.errorExcerpt = excerpt
        ctx.record.finishedAt = now
        persistStatus(ctx.record)
        ctx.notifyAllWaitersLocked()
        ctx.lock.unlock()
    }

    private func snapshotRecord(jobId: String) -> DetachedJobStatusRecord? {
        lock.lock()
        let live = activeContexts[jobId]
        lock.unlock()
        if let ctx = live {
            ctx.lock.lock()
            defer { ctx.lock.unlock() }
            return ctx.record
        }
        return loadPersistedStatus(jobId: jobId)
    }

    private func queryStatus(jobId: String?, tailLines: Int) -> AirlockResponse {
        guard let id = jobId?.trimmingCharacters(in: .whitespacesAndNewlines), !id.isEmpty else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch bg status: job_id is required.\n")
        }
        guard let rec = snapshotRecord(jobId: id) else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch bg status: unknown job_id '\(id)'.\n")
        }
        let body = encodeJSONPayload(serializeJobDict(rec, tailLines: tailLines))
        let rc: Int32 = (rec.state == "failed" || rec.state == "timed_out" || rec.state == "cancelled") ? (rec.exitCode ?? 1) : 0
        return AirlockResponse(ok: rc == 0, exitCode: rc, stdout: body)
    }

    private func waitForJob(
        jobId: String?,
        waitTimeoutSeconds: Double,
        tailLines: Int,
        watchClientPID: pid_t?
    ) -> AirlockResponse {
        guard let id = jobId?.trimmingCharacters(in: .whitespacesAndNewlines), !id.isEmpty else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch bg wait: job_id is required.\n")
        }

        lock.lock()
        let liveCtx = activeContexts[id]
        lock.unlock()

        guard let ctx = liveCtx else {
            guard let persisted = loadPersistedStatus(jobId: id) else {
                return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch bg wait: unknown job_id '\(id)'.\n")
            }
            let rc: Int32 = (persisted.state == "succeeded") ? 0 : (persisted.exitCode ?? 1)
            return AirlockResponse(ok: rc == 0, exitCode: rc, stdout: encodeJSONPayload(serializeJobDict(persisted, tailLines: tailLines)))
        }

        let waiterID = UUID()
        let sem = DispatchSemaphore(value: 0)

        ctx.lock.lock()
        if ctx.record.isTerminal {
            let snap = ctx.record
            ctx.lock.unlock()
            let rc: Int32 = (snap.state == "succeeded") ? 0 : (snap.exitCode ?? 1)
            return AirlockResponse(ok: rc == 0, exitCode: rc, stdout: encodeJSONPayload(serializeJobDict(snap, tailLines: tailLines)))
        }
        ctx.waiters[waiterID] = sem
        ctx.lock.unlock()

        let selfPID = Darwin.getpid()
        var clientSource: DispatchSourceProcess?
        let watcherQueue = DispatchQueue(label: "dev.sidehatch.bgwait.\(waiterID.uuidString.prefix(8))")
        if let cpid = watchClientPID, cpid > 1, cpid != selfPID {
            if Darwin.kill(cpid, 0) != 0 && errno == ESRCH {
                sem.signal()
            } else {
                let cs = DispatchSource.makeProcessSource(identifier: cpid, eventMask: .exit, queue: watcherQueue)
                cs.setEventHandler { sem.signal() }
                cs.resume()
                clientSource = cs
                if Darwin.kill(cpid, 0) != 0 && errno == ESRCH {
                    sem.signal()
                }
            }
        }
        defer {
            clientSource?.cancel()
            ctx.lock.lock()
            ctx.waiters.removeValue(forKey: waiterID)
            ctx.lock.unlock()
        }

        let clampedWait = max(0.2, min(ProcessRunner.maxAllowedTimeoutSeconds, waitTimeoutSeconds))
        _ = sem.wait(timeout: .now() + clampedWait)

        let snap = snapshotRecord(jobId: id)
        guard let rec = snap else {
            return AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch bg wait: job '\(id)' state disappeared.\n")
        }
        if !rec.isTerminal {
            let body = encodeJSONPayload(serializeJobDict(rec, tailLines: tailLines, waitExpired: true))
            return AirlockResponse(ok: false, exitCode: Self.exitStillRunning, stdout: body)
        }
        let rc: Int32 = (rec.state == "succeeded") ? 0 : (rec.exitCode ?? 1)
        return AirlockResponse(ok: rc == 0, exitCode: rc, stdout: encodeJSONPayload(serializeJobDict(rec, tailLines: tailLines)))
    }

    private func listJobs() -> AirlockResponse {
        let fm = FileManager.default
        var records: [DetachedJobStatusRecord] = []

        if let dirs = try? fm.contentsOfDirectory(at: layout.jobsDir, includingPropertiesForKeys: nil) {
            for dir in dirs {
                let id = dir.lastPathComponent
                if let rec = snapshotRecord(jobId: id) {
                    records.append(rec)
                }
            }
        }
        records.sort { $0.createdAt > $1.createdAt }
        let items = records.prefix(50).map { serializeJobDict($0, tailLines: 0) }
        let body = encodeJSONPayload([
            "ok": true,
            "active_count": activeJobsCount,
            "total_count": records.count,
            "jobs": Array(items)
        ])
        return AirlockResponse(ok: true, exitCode: 0, stdout: body)
    }

    private func cancelJob(jobId: String?, tailLines: Int) -> AirlockResponse {
        guard let id = jobId?.trimmingCharacters(in: .whitespacesAndNewlines), !id.isEmpty else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch bg cancel: job_id is required.\n")
        }
        lock.lock()
        let liveCtx = activeContexts[id]
        lock.unlock()

        guard let ctx = liveCtx else {
            guard let persisted = loadPersistedStatus(jobId: id) else {
                return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch bg cancel: unknown job_id '\(id)'.\n")
            }
            return AirlockResponse(ok: true, exitCode: 0, stdout: encodeJSONPayload(serializeJobDict(persisted, tailLines: tailLines)))
        }

        let waiterID = UUID()
        let sem = DispatchSemaphore(value: 0)
        ctx.lock.lock()
        ctx.cancelRequested = true
        let pid = ctx.activeChildPID
        if !ctx.record.isTerminal {
            ctx.waiters[waiterID] = sem
        } else {
            sem.signal()
        }
        ctx.lock.unlock()

        if pid > 1 {
            if Darwin.kill(-pid, SIGTERM) != 0 {
                _ = Darwin.kill(pid, SIGTERM)
            }
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .seconds(2)) {
                ctx.lock.lock()
                let stillSamePID = (!ctx.record.isTerminal && ctx.activeChildPID == pid)
                ctx.lock.unlock()
                if stillSamePID {
                    _ = Darwin.kill(-pid, SIGKILL)
                    _ = Darwin.kill(pid, SIGKILL)
                }
            }
        }

        _ = sem.wait(timeout: .now() + .seconds(4))
        ctx.lock.lock()
        ctx.waiters.removeValue(forKey: waiterID)
        ctx.lock.unlock()

        if let rec = snapshotRecord(jobId: id) {
            return AirlockResponse(ok: true, exitCode: 0, stdout: encodeJSONPayload(serializeJobDict(rec, tailLines: tailLines)))
        }
        return AirlockResponse(ok: true, exitCode: 0, stdout: "{\"ok\":true,\"job_id\":\"\(id)\",\"state\":\"cancelled\"}\n")
    }
}

private extension Array {
    subscript(safe index: Int) -> Element? {
        indices.contains(index) ? self[index] : nil
    }
}
