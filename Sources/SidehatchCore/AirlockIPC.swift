import Darwin
import Foundation

public struct AirlockLayout: Sendable {
    public let baseDir: URL
    public let airlockDir: URL
    public let runDir: URL
    public let requestsDir: URL
    public let inflightDir: URL
    public let responsesDir: URL
    public let streamsDir: URL
    public let jobsDir: URL
    public let stagedDir: URL
    public let stagedAppBundleURL: URL
    public let shimsDir: URL
    public let binDir: URL
    public let notifyFIFO: URL
    public let manifestURL: URL
    public let envScriptURL: URL
    public let auditLogURL: URL
    public let bootstrapProposalURL: URL

    public init(baseDir: URL? = nil) {
        let root: URL
        if let baseDir = baseDir {
            root = baseDir
        } else if let envDir = ProcessInfo.processInfo.environment["SIDEHATCH_HOME"], !envDir.isEmpty {
            root = URL(fileURLWithPath: envDir)
        } else {
            root = URL(fileURLWithPath: PathUtils.realUserHome()).appendingPathComponent(".agents/sidehatch", isDirectory: true)
        }
        self.baseDir = root
        self.airlockDir = root.appendingPathComponent("airlock", isDirectory: true)
        self.runDir = airlockDir.appendingPathComponent("run", isDirectory: true)
        self.requestsDir = airlockDir.appendingPathComponent("requests", isDirectory: true)
        self.inflightDir = airlockDir.appendingPathComponent("inflight", isDirectory: true)
        self.responsesDir = airlockDir.appendingPathComponent("responses", isDirectory: true)
        self.streamsDir = airlockDir.appendingPathComponent("streams", isDirectory: true)
        self.jobsDir = airlockDir.appendingPathComponent("jobs", isDirectory: true)
        self.stagedDir = root.appendingPathComponent("staged", isDirectory: true)
        self.stagedAppBundleURL = stagedDir.appendingPathComponent("Sidehatch.app", isDirectory: true)
        self.shimsDir = root.appendingPathComponent("shims", isDirectory: true)
        self.binDir = root.appendingPathComponent("bin", isDirectory: true)
        self.notifyFIFO = runDir.appendingPathComponent("notify.fifo")
        self.manifestURL = root.appendingPathComponent("manifest.json")
        self.envScriptURL = root.appendingPathComponent("env.sh")
        self.auditLogURL = root.appendingPathComponent("audit.jsonl")
        self.bootstrapProposalURL = root.appendingPathComponent("bootstrap-proposal.json")
    }

    public func ensureDirectories() throws {
        let fm = FileManager.default
        for dir in [baseDir, shimsDir, binDir] {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
        }
        for privateDir in [airlockDir, runDir, requestsDir, inflightDir, responsesDir, streamsDir, jobsDir, stagedDir] {
            try fm.createDirectory(at: privateDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: privateDir.path)
        }
        Self.ensureFIFO(at: notifyFIFO.path)
    }

    /// Promotes a pre-staged `staged/Sidehatch.app` bundle into `installedBundlePath` ONLY right at reload/idle boundary
    /// so running Mach-O binaries are never overwritten mid-flight while `SidehatchApp` is executing active jobs.
    public func promoteStagedBundleIfPresent(to installedBundlePath: String) -> String? {
        let fm = FileManager.default
        let stagedContents = stagedAppBundleURL.appendingPathComponent("Contents", isDirectory: true)
        guard fm.fileExists(atPath: stagedContents.path) else {
            return nil
        }
        if let verifyErr = ExecutionEngine.verifyInstalledBundleIntegrity(bundlePath: stagedAppBundleURL.path) {
            return "staged bundle integrity check failed: \(verifyErr)"
        }

        let targetApp = URL(fileURLWithPath: installedBundlePath, isDirectory: true)
        let targetContents = targetApp.appendingPathComponent("Contents", isDirectory: true)
        let tmpStaging = targetApp.appendingPathComponent(".Contents.promoting.\(ProcessInfo.processInfo.processIdentifier)", isDirectory: true)
        let tmpOld = targetApp.appendingPathComponent(".Contents.old.\(ProcessInfo.processInfo.processIdentifier)", isDirectory: true)

        do {
            try fm.createDirectory(at: targetApp, withIntermediateDirectories: true)
            try? fm.removeItem(at: tmpStaging)
            try? fm.removeItem(at: tmpOld)
            try fm.copyItem(at: stagedContents, to: tmpStaging)
            if fm.fileExists(atPath: targetContents.path) {
                try fm.moveItem(at: targetContents, to: tmpOld)
            }
            try fm.moveItem(at: tmpStaging, to: targetContents)
            try? fm.removeItem(at: tmpOld)

            if fm.isExecutableFile(atPath: "/usr/bin/codesign") {
                let signRes = ProcessRunner.runSubprocess(
                    executable: "/usr/bin/codesign",
                    args: ["--force", "--deep", "-s", "-", targetApp.path],
                    cwd: nil,
                    env: ProcessRunner.buildHostEnvironment(envFiles: []),
                    timeout: 15
                )
                if signRes.exitCode != 0 {
                    return "codesign failed after staged bundle promotion: \(signRes.stderr)"
                }
            }

            let promotedCLI = targetContents.appendingPathComponent("MacOS/sidehatch")
            if fm.isExecutableFile(atPath: promotedCLI.path) {
                let dstCLI = binDir.appendingPathComponent("sidehatch")
                let tmpCLI = binDir.appendingPathComponent(".sidehatch.promoted.\(ProcessInfo.processInfo.processIdentifier)")
                try? fm.removeItem(at: tmpCLI)
                try fm.copyItem(at: promotedCLI, to: tmpCLI)
                try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tmpCLI.path)
                if fm.fileExists(atPath: dstCLI.path) {
                    _ = try fm.replaceItemAt(dstCLI, withItemAt: tmpCLI)
                } else {
                    try fm.moveItem(at: tmpCLI, to: dstCLI)
                }
            }
            try? fm.removeItem(at: stagedAppBundleURL)
            return nil
        } catch {
            return "failed promoting staged Sidehatch.app: \(error.localizedDescription)"
        }
    }

    public static func ensureFIFO(at path: String) {
        var st = stat()
        if lstat(path, &st) == 0 {
            if (st.st_mode & S_IFMT) != S_IFIFO {
                unlink(path)
            } else {
                chmod(path, 0o600)
                return
            }
        }
        mkfifo(path, 0o600)
        chmod(path, 0o600)
    }
}

private struct ClaimedAirlockTask: Sendable {
    let reqID: String
    let inflightURL: URL
    let request: AirlockRequest
    let enqueuedAt: Date
    let bucketKey: String
}

/// Three-lane POSIX-thread request dispatcher completely decoupled from macOS `libdispatch` 64-thread workqueues:
/// 1. **Control Lane** (dedicated fast POSIX workers): `.ping`, `.status`, `.awake`, `.reload`, and non-blocking `.bg`
///    (`start`, `resume`, `status`, `list`, `cancel`) — never blocked by slow subprocesses.
/// 2. **Waiter Lane** (dedicated POSIX threads): long-waiting `.bg wait` and interactive `.propose` prompts.
/// 3. **Fair Bounded Data-Plane Pool** (`maxDataConcurrency` POSIX workers, `maxPerBucketConcurrency` per-profile cap,
///    round-robin fair queuing across profiles, and pre-execution dead-client `ESRCH` fast-drop).
public final class AirlockServer: @unchecked Sendable {
    public static let defaultMaxDataConcurrency = 32
    public static let defaultMaxPerBucketConcurrency = 20
    public static let defaultMaxControlWorkers = 4

    public let layout: AirlockLayout
    public let maxDataConcurrency: Int
    public let maxPerBucketConcurrency: Int
    public let maxControlWorkers: Int

    private let handlerWithID: @Sendable (AirlockRequest, String) -> AirlockResponse
    private let controlQueue = DispatchQueue(label: "dev.sidehatch.airlock.control")
    private var fifoFD: Int32 = -1
    private var reqDirFD: Int32 = -1
    private var readSource: DispatchSourceRead?
    private var dirSource: DispatchSourceFileSystemObject?
    private var sweepTimer: DispatchSourceTimer?
    private var running = false

    // Lane 0: Fast Control Plane state
    private let ctrlCond = NSCondition()
    private var ctrlPending: [ClaimedAirlockTask] = []
    private var ctrlActiveWorkers = 0
    private var ctrlSpawnedWorkers = 0

    // Lane 2: Fair Bounded Data-Plane state
    private let dataCond = NSCondition()
    private var dataBuckets: [String: [ClaimedAirlockTask]] = [:]
    private var dataBucketOrder: [String] = []
    private var dataRRCursor: Int = 0
    private var dataQueuedCount: Int = 0
    private var dataActiveTotal: Int = 0
    private var dataActiveByBucket: [String: Int] = [:]
    private var dataSpawnedWorkers: Int = 0
    private var schedulerStopped = false

    public convenience init(
        layout: AirlockLayout = AirlockLayout(),
        maxDataConcurrency: Int = AirlockServer.defaultMaxDataConcurrency,
        maxPerBucketConcurrency: Int = AirlockServer.defaultMaxPerBucketConcurrency,
        handler: @escaping @Sendable (AirlockRequest) -> AirlockResponse
    ) {
        self.init(
            layout: layout,
            maxDataConcurrency: maxDataConcurrency,
            maxPerBucketConcurrency: maxPerBucketConcurrency,
            handlerWithRequestID: { req, _ in handler(req) }
        )
    }

    public init(
        layout: AirlockLayout = AirlockLayout(),
        maxDataConcurrency: Int = AirlockServer.defaultMaxDataConcurrency,
        maxPerBucketConcurrency: Int = AirlockServer.defaultMaxPerBucketConcurrency,
        maxControlWorkers: Int = AirlockServer.defaultMaxControlWorkers,
        handlerWithRequestID: @escaping @Sendable (AirlockRequest, String) -> AirlockResponse
    ) {
        self.layout = layout
        let clampedTotal = max(1, maxDataConcurrency)
        self.maxDataConcurrency = clampedTotal
        self.maxPerBucketConcurrency = max(1, min(clampedTotal, maxPerBucketConcurrency))
        self.maxControlWorkers = max(1, maxControlWorkers)
        self.handlerWithID = handlerWithRequestID
    }

    deinit {
        stop()
    }

    public func queueMetricsSnapshot() -> (activeData: Int, queuedData: Int, maxConcurrency: Int) {
        dataCond.lock()
        let active = dataActiveTotal
        let queued = dataQueuedCount
        dataCond.unlock()
        return (active, queued, maxDataConcurrency)
    }

    public func start() throws {
        try layout.ensureDirectories()
        cleanupOrphanedInflight()
        reapStaleIPCArtifacts()

        ctrlCond.lock()
        ctrlPending.removeAll()
        ctrlCond.unlock()

        dataCond.lock()
        schedulerStopped = false
        dataCond.unlock()

        let fd = Darwin.open(layout.notifyFIFO.path, O_RDWR | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        self.fifoFD = fd
        self.running = true

        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: controlQueue)
        source.setEventHandler { [weak self] in
            guard let self = self else { return }
            var buf = [UInt8](repeating: 0, count: 4096)
            while Darwin.read(fd, &buf, buf.count) > 0 {}
            self.claimPendingRequests()
        }
        source.resume()
        self.readSource = source

        // Kernel EVFILT_VNODE directory watcher catches atomic request renames immediately even if a FIFO nudge races
        let dfd = Darwin.open(layout.requestsDir.path, O_EVTONLY | O_CLOEXEC)
        if dfd >= 0 {
            self.reqDirFD = dfd
            let dsrc = DispatchSource.makeFileSystemObjectSource(fileDescriptor: dfd, eventMask: [.write, .extend], queue: controlQueue)
            dsrc.setEventHandler { [weak self] in
                self?.claimPendingRequests()
            }
            dsrc.resume()
            self.dirSource = dsrc
        }

        // Low-frequency coalesced housekeeping sweep (30s + 5s leeway) for App Nap efficiency
        let timer = DispatchSource.makeTimerSource(queue: controlQueue)
        timer.schedule(deadline: .now() + .seconds(30), repeating: .seconds(30), leeway: .seconds(5))
        timer.setEventHandler { [weak self] in
            guard let self = self else { return }
            self.claimPendingRequests()
            self.reapStaleIPCArtifacts()
        }
        timer.resume()
        self.sweepTimer = timer

        controlQueue.async { [weak self] in
            self?.claimPendingRequests()
        }
    }

    public func stop() {
        controlQueue.sync {
            guard running else { return }
            running = false
            sweepTimer?.cancel()
            sweepTimer = nil
            dirSource?.cancel()
            dirSource = nil
            readSource?.cancel()
            readSource = nil
            if reqDirFD >= 0 {
                Darwin.close(reqDirFD)
                reqDirFD = -1
            }
            if fifoFD >= 0 {
                Darwin.close(fifoFD)
                fifoFD = -1
            }
        }

        ctrlCond.lock()
        ctrlCond.broadcast()
        ctrlCond.unlock()

        dataCond.lock()
        schedulerStopped = true
        dataCond.broadcast()
        dataCond.unlock()
    }

    private static func extractClientPID(from reqID: String) -> pid_t? {
        let parts = reqID.split(separator: "_")
        guard parts.count >= 3, let raw = Int32(parts[1]), raw > 1 else { return nil }
        return raw
    }

    private static func isClientProcessDead(reqID: String) -> Bool {
        guard let pid = extractClientPID(from: reqID) else { return false }
        if pid == Darwin.getpid() { return false }
        if Darwin.kill(pid, 0) == 0 { return false }
        return errno == ESRCH
    }

    private func cleanupOrphanedInflight() {
        guard let items = try? FileManager.default.contentsOfDirectory(at: layout.inflightDir, includingPropertiesForKeys: nil) else {
            return
        }
        for url in items where url.pathExtension == "json" {
            let reqID = url.deletingPathExtension().lastPathComponent
            writeResponse(
                reqID: reqID,
                response: AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch restarted while request was in flight.\n")
            )
            try? FileManager.default.removeItem(at: url)
        }
    }

    /// Reaps orphaned `responses/<reqID>.json`, `streams/<reqID>.*`, and `run/resp_<reqID>.fifo` left behind
    /// when a client CLI was terminated externally (e.g. `SIGKILL`) or timed out before completion.
    public func reapStaleIPCArtifacts(
        now: Date = Date(),
        deadClientGraceSeconds: TimeInterval = 20.0,
        maxResponseAgeSeconds: TimeInterval = 600.0,
        maxFIFOAgeSeconds: TimeInterval = 7500.0
    ) {
        let fm = FileManager.default

        if let respEntries = try? fm.contentsOfDirectory(at: layout.responsesDir, includingPropertiesForKeys: [.contentModificationDateKey]) {
            for url in respEntries {
                let name = url.lastPathComponent
                let attrs = try? fm.attributesOfItem(atPath: url.path)
                let mtime = (attrs?[.modificationDate] as? Date) ?? Date.distantPast
                let age = now.timeIntervalSince(mtime)
                let baseID = name.hasPrefix(".")
                    ? String(name.dropFirst()).replacingOccurrences(of: ".json.tmp", with: "")
                    : url.deletingPathExtension().lastPathComponent
                let clientDead = Self.isClientProcessDead(reqID: baseID)

                if age >= maxResponseAgeSeconds || (clientDead && age >= deadClientGraceSeconds) {
                    try? fm.removeItem(at: url)
                }
            }
        }

        if let streamEntries = try? fm.contentsOfDirectory(at: layout.streamsDir, includingPropertiesForKeys: [.contentModificationDateKey]) {
            for url in streamEntries {
                let reqID = url.deletingPathExtension().lastPathComponent
                if fm.fileExists(atPath: layout.inflightDir.appendingPathComponent("\(reqID).json").path) {
                    continue
                }
                let attrs = try? fm.attributesOfItem(atPath: url.path)
                let mtime = (attrs?[.modificationDate] as? Date) ?? Date.distantPast
                let age = now.timeIntervalSince(mtime)
                let clientDead = Self.isClientProcessDead(reqID: reqID)
                if age >= maxResponseAgeSeconds || (clientDead && age >= deadClientGraceSeconds) {
                    try? fm.removeItem(at: url)
                }
            }
        }

        if let runEntries = try? fm.contentsOfDirectory(at: layout.runDir, includingPropertiesForKeys: [.contentModificationDateKey]) {
            for url in runEntries {
                let name = url.lastPathComponent
                guard name.hasPrefix("resp_") && name.hasSuffix(".fifo") else { continue }
                let reqID = String(name.dropFirst("resp_".count).dropLast(".fifo".count))
                let inflightExists = fm.fileExists(atPath: layout.inflightDir.appendingPathComponent("\(reqID).json").path)
                if inflightExists { continue }

                var st = stat()
                let age: TimeInterval
                if lstat(url.path, &st) == 0 {
                    let modDate = Date(timeIntervalSince1970: TimeInterval(st.st_mtimespec.tv_sec))
                    age = now.timeIntervalSince(modDate)
                } else {
                    age = maxFIFOAgeSeconds
                }
                let clientDead = Self.isClientProcessDead(reqID: reqID)
                if age >= maxFIFOAgeSeconds || (clientDead && age >= deadClientGraceSeconds) {
                    unlink(url.path)
                }
            }
        }
    }

    private enum RequestLane {
        case control
        case waiter
        case data(bucketKey: String)
    }

    private static func classifyLane(for request: AirlockRequest) -> RequestLane {
        switch request.kind {
        case .ping, .status, .awake, .reload:
            return .control
        case .bg:
            if request.bg?.action == .wait {
                return .waiter
            }
            return .control
        case .propose:
            return .waiter
        case .git:
            return .data(bucketKey: "git")
        case .http:
            let pid = request.http?.profileId ?? "default"
            return .data(bucketKey: "http:\(pid)")
        case .exec:
            if let pid = request.exec?.profileId, !pid.isEmpty {
                return .data(bucketKey: "exec:\(pid)")
            }
            if let execReq = request.exec {
                let cwd = request.cwd ?? PathUtils.realUserHome()
                if (execReq.executable == "python3" || execReq.executable == "python"),
                   let script = ProcessRunner.extractPythonScriptPath(args: execReq.args, cwd: cwd) {
                    let parent = URL(fileURLWithPath: script).deletingLastPathComponent().path
                    return .data(bucketKey: "dir:\(parent)")
                }
                return .data(bucketKey: "bin:\(execReq.executable)")
            }
            return .data(bucketKey: "exec:default")
        }
    }

    private func claimPendingRequests() {
        guard running else { return }
        guard let entries = try? FileManager.default.contentsOfDirectory(at: layout.requestsDir, includingPropertiesForKeys: nil) else {
            return
        }
        let sorted = entries
            .filter { $0.pathExtension == "json" && !$0.lastPathComponent.hasPrefix(".") }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }

        for reqFile in sorted {
            let dest = layout.inflightDir.appendingPathComponent(reqFile.lastPathComponent)
            guard Darwin.rename(reqFile.path, dest.path) == 0 else {
                continue
            }
            let reqID = dest.deletingPathExtension().lastPathComponent

            let request: AirlockRequest
            do {
                let data = try Data(contentsOf: dest)
                request = try JSONDecoder().decode(AirlockRequest.self, from: data)
            } catch {
                try? FileManager.default.removeItem(at: dest)
                writeResponse(
                    reqID: reqID,
                    response: AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch invalid request payload: \(error)\n")
                )
                continue
            }

            switch Self.classifyLane(for: request) {
            case .control:
                let task = ClaimedAirlockTask(reqID: reqID, inflightURL: dest, request: request, enqueuedAt: Date(), bucketKey: "control")
                enqueueControlTask(task)

            case .waiter:
                let task = ClaimedAirlockTask(reqID: reqID, inflightURL: dest, request: request, enqueuedAt: Date(), bucketKey: "waiter")
                PosixThread.detach(name: "sh.waiter", stackSize: 512 * 1024) { [weak self] in
                    self?.executeTaskAndRespond(task)
                }

            case .data(let bucketKey):
                if Self.isClientProcessDead(reqID: reqID) {
                    try? FileManager.default.removeItem(at: dest)
                    writeResponse(
                        reqID: reqID,
                        response: AirlockResponse(ok: false, exitCode: 130, stderr: "Sidehatch: client disconnected before execution.\n")
                    )
                    continue
                }
                let task = ClaimedAirlockTask(reqID: reqID, inflightURL: dest, request: request, enqueuedAt: Date(), bucketKey: bucketKey)
                enqueueDataTask(task)
            }
        }
    }

    // MARK: - Lane 0: Fast Control Plane

    private func enqueueControlTask(_ task: ClaimedAirlockTask) {
        var shouldSpawn = false
        var workerIdx = 0

        ctrlCond.lock()
        ctrlPending.append(task)
        let idleWorkers = ctrlSpawnedWorkers - ctrlActiveWorkers
        if idleWorkers <= 0 && ctrlSpawnedWorkers < maxControlWorkers {
            ctrlSpawnedWorkers += 1
            workerIdx = ctrlSpawnedWorkers
            shouldSpawn = true
        } else {
            ctrlCond.signal()
        }
        ctrlCond.unlock()

        if shouldSpawn {
            PosixThread.detach(name: "sh.ctrl.\(workerIdx)", stackSize: 512 * 1024) { [weak self] in
                self?.controlWorkerLoop()
            }
        }
    }

    private func controlWorkerLoop() {
        while true {
            ctrlCond.lock()
            while ctrlPending.isEmpty && running {
                if !ctrlCond.wait(until: Date().addingTimeInterval(30.0)) && ctrlPending.isEmpty {
                    ctrlSpawnedWorkers -= 1
                    ctrlCond.unlock()
                    return
                }
            }
            if ctrlPending.isEmpty && !running {
                ctrlSpawnedWorkers -= 1
                ctrlCond.unlock()
                return
            }
            let task = ctrlPending.removeFirst()
            ctrlActiveWorkers += 1
            ctrlCond.unlock()

            executeTaskAndRespond(task)

            ctrlCond.lock()
            ctrlActiveWorkers -= 1
            ctrlCond.unlock()
        }
    }

    // MARK: - Lane 2: Fair Bounded Data-Plane Pool

    private func enqueueDataTask(_ task: ClaimedAirlockTask) {
        var shouldSpawn = false
        var workerIdx = 0

        dataCond.lock()
        if dataBuckets[task.bucketKey] == nil || dataBuckets[task.bucketKey]?.isEmpty == true {
            dataBuckets[task.bucketKey] = [task]
            if !dataBucketOrder.contains(task.bucketKey) {
                dataBucketOrder.append(task.bucketKey)
            }
        } else {
            dataBuckets[task.bucketKey]?.append(task)
        }
        dataQueuedCount += 1

        let effectiveRunnableSlots = maxDataConcurrency - dataActiveTotal
        let idleWorkers = dataSpawnedWorkers - dataActiveTotal
        if effectiveRunnableSlots > 0 && idleWorkers <= 0 && dataSpawnedWorkers < maxDataConcurrency {
            dataSpawnedWorkers += 1
            workerIdx = dataSpawnedWorkers
            shouldSpawn = true
        } else {
            dataCond.signal()
        }
        dataCond.unlock()

        if shouldSpawn {
            PosixThread.detach(name: "sh.data.\(workerIdx)", stackSize: 512 * 1024) { [weak self] in
                self?.dataWorkerLoop()
            }
        }
    }

    private func hasRunnableDataTaskLocked() -> Bool {
        guard dataActiveTotal < maxDataConcurrency, !dataBucketOrder.isEmpty else {
            return false
        }
        for key in dataBucketOrder {
            if let q = dataBuckets[key], !q.isEmpty,
               dataActiveByBucket[key, default: 0] < maxPerBucketConcurrency {
                return true
            }
        }
        return false
    }

    /// Selects the next runnable data-plane task in round-robin order across distinct `bucketKey`s
    /// while enforcing `maxPerBucketConcurrency` so a single flooded profile cannot starve other profiles.
    private func popNextRunnableDataTaskLocked() -> ClaimedAirlockTask? {
        guard dataActiveTotal < maxDataConcurrency, !dataBucketOrder.isEmpty else {
            return nil
        }
        let count = dataBucketOrder.count
        let startIdx = dataRRCursor % count
        for offset in 0..<count {
            let idx = (startIdx + offset) % count
            let key = dataBucketOrder[idx]
            guard var queue = dataBuckets[key], !queue.isEmpty else {
                continue
            }
            guard dataActiveByBucket[key, default: 0] < maxPerBucketConcurrency else {
                continue
            }

            let picked = queue.removeFirst()
            dataQueuedCount = max(0, dataQueuedCount - 1)
            if queue.isEmpty {
                dataBuckets.removeValue(forKey: key)
                dataBucketOrder.remove(at: idx)
                if dataBucketOrder.isEmpty {
                    dataRRCursor = 0
                } else {
                    dataRRCursor = idx % dataBucketOrder.count
                }
            } else {
                dataBuckets[key] = queue
                dataRRCursor = (idx + 1) % dataBucketOrder.count
            }

            dataActiveTotal += 1
            dataActiveByBucket[key, default: 0] += 1
            return picked
        }
        return nil
    }

    private func releaseDataSlot(for bucketKey: String) {
        var shouldSpawn = false
        var workerIdx = 0

        dataCond.lock()
        if dataActiveTotal > 0 {
            dataActiveTotal -= 1
        }
        if let cur = dataActiveByBucket[bucketKey] {
            if cur <= 1 {
                dataActiveByBucket.removeValue(forKey: bucketKey)
            } else {
                dataActiveByBucket[bucketKey] = cur - 1
            }
        }
        if hasRunnableDataTaskLocked() {
            let idleWorkers = dataSpawnedWorkers - dataActiveTotal
            if idleWorkers <= 0 && dataSpawnedWorkers < maxDataConcurrency {
                dataSpawnedWorkers += 1
                workerIdx = dataSpawnedWorkers
                shouldSpawn = true
            } else {
                dataCond.signal()
            }
        }
        dataCond.unlock()

        if shouldSpawn {
            PosixThread.detach(name: "sh.data.\(workerIdx)", stackSize: 512 * 1024) { [weak self] in
                self?.dataWorkerLoop()
            }
        }
    }

    private func dataWorkerLoop() {
        while true {
            var nextTask: ClaimedAirlockTask?

            dataCond.lock()
            while !schedulerStopped {
                if let picked = popNextRunnableDataTaskLocked() {
                    nextTask = picked
                    break
                }
                if !dataCond.wait(until: Date().addingTimeInterval(30.0)) {
                    if let picked = popNextRunnableDataTaskLocked() {
                        nextTask = picked
                        break
                    }
                    // Retire idle worker thread after 30s of inactivity
                    dataSpawnedWorkers -= 1
                    dataCond.unlock()
                    return
                }
            }
            if nextTask == nil && schedulerStopped {
                dataSpawnedWorkers -= 1
                dataCond.unlock()
                return
            }
            dataCond.unlock()

            guard let task = nextTask else { continue }

            // Fast-drop queued requests whose caller already timed out or disconnected while waiting for a slot
            let waitedSeconds = Date().timeIntervalSince(task.enqueuedAt)
            let clientExpired = waitedSeconds >= (max(5.0, task.request.timeoutSeconds) + 15.0)
            if Self.isClientProcessDead(reqID: task.reqID) || clientExpired {
                try? FileManager.default.removeItem(at: task.inflightURL)
                let reason = clientExpired
                    ? "Sidehatch: request expired after waiting \(Int(waitedSeconds))s in queue.\n"
                    : "Sidehatch: client disconnected while request was queued.\n"
                writeResponse(
                    reqID: task.reqID,
                    response: AirlockResponse(ok: false, exitCode: clientExpired ? 124 : 130, stderr: reason)
                )
                releaseDataSlot(for: task.bucketKey)
                continue
            }

            executeTaskAndRespond(task)
            releaseDataSlot(for: task.bucketKey)
        }
    }

    private func executeTaskAndRespond(_ task: ClaimedAirlockTask) {
        defer {
            try? FileManager.default.removeItem(at: task.inflightURL)
        }
        let response = handlerWithID(task.request, task.reqID)
        writeResponse(reqID: task.reqID, response: response)
    }

    private func writeResponse(reqID: String, response: AirlockResponse) {
        let tmp = layout.responsesDir.appendingPathComponent(".\(reqID).json.tmp")
        let dst = layout.responsesDir.appendingPathComponent("\(reqID).json")
        if let data = try? JSONEncoder().encode(response) {
            try? data.write(to: tmp)
            _ = Darwin.rename(tmp.path, dst.path)
        }
        let respFIFO = layout.runDir.appendingPathComponent("resp_\(reqID).fifo")
        let fd = Darwin.open(respFIFO.path, O_WRONLY | O_NONBLOCK | O_CLOEXEC)
        if fd >= 0 {
            var byte: UInt8 = 0x31
            _ = Darwin.write(fd, &byte, 1)
            Darwin.close(fd)
        }
    }
}

public enum AirlockClient {
    public static let exitDaemonUnavailable: Int32 = 77

    private static func readNewStreamChunk(at path: String, offset: inout UInt64, sawFile: inout Bool) -> Data {
        let fd = Darwin.open(path, O_RDONLY | O_CLOEXEC)
        guard fd >= 0 else { return Data() }
        defer { Darwin.close(fd) }
        sawFile = true

        if Darwin.lseek(fd, off_t(offset), SEEK_SET) < 0 {
            return Data()
        }
        var out = Data()
        var buf = [UInt8](repeating: 0, count: 32768)
        while true {
            let n = Darwin.read(fd, &buf, buf.count)
            if n > 0 {
                out.append(buf, count: n)
                offset += UInt64(n)
            } else if n < 0 && errno == EINTR {
                continue
            } else {
                break
            }
        }
        return out
    }

    public static func send(
        _ request: AirlockRequest,
        layout: AirlockLayout = AirlockLayout(),
        claimTimeoutSeconds: Double = 3.0,
        onLiveOutput: ((_ stdoutChunk: Data, _ stderrChunk: Data) -> Void)? = nil
    ) -> AirlockResponse {
        let fm = FileManager.default
        guard fm.fileExists(atPath: layout.requestsDir.path),
              fm.fileExists(atPath: layout.responsesDir.path) else {
            return AirlockResponse(
                ok: false,
                exitCode: exitDaemonUnavailable,
                stderr: "Sidehatch airlock is not initialized. Launch Sidehatch.app from your Applications folder or menu bar.\n"
            )
        }

        let ms = Int64(Date().timeIntervalSince1970 * 1000)
        let pid = ProcessInfo.processInfo.processIdentifier
        let suffix = UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(10)
        let reqID = "\(ms)_\(pid)_\(suffix)"

        let respFIFO = layout.runDir.appendingPathComponent("resp_\(reqID).fifo")
        let reqTmp = layout.requestsDir.appendingPathComponent(".\(reqID).json.tmp")
        let reqFile = layout.requestsDir.appendingPathComponent("\(reqID).json")
        let inflightFile = layout.inflightDir.appendingPathComponent("\(reqID).json")
        let respFile = layout.responsesDir.appendingPathComponent("\(reqID).json")
        let streamOutFile = layout.streamsDir.appendingPathComponent("\(reqID).out")
        let streamErrFile = layout.streamsDir.appendingPathComponent("\(reqID).err")

        var fifoFD: Int32 = -1
        if mkfifo(respFIFO.path, 0o600) == 0 {
            chmod(respFIFO.path, 0o600)
            fifoFD = Darwin.open(respFIFO.path, O_RDWR | O_NONBLOCK | O_CLOEXEC)
        }
        defer {
            if fifoFD >= 0 { Darwin.close(fifoFD) }
            unlink(respFIFO.path)
            unlink(reqTmp.path)
            unlink(streamOutFile.path)
            unlink(streamErrFile.path)
        }

        var outgoing = request
        if onLiveOutput != nil {
            outgoing.streamOutput = true
        }

        do {
            let encoded = try JSONEncoder().encode(outgoing)
            try encoded.write(to: reqTmp)
            guard Darwin.rename(reqTmp.path, reqFile.path) == 0 else {
                return AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch failed to enqueue request.\n")
            }
        } catch {
            return AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch serialization failed: \(error)\n")
        }

        nudgeDaemon(reqID: reqID, notifyFIFO: layout.notifyFIFO.path)

        let start = Date()
        let claimDeadline = start.addingTimeInterval(claimTimeoutSeconds)
        let totalDeadline = start.addingTimeInterval(max(5.0, outgoing.timeoutSeconds) + 15.0)
        var claimed = false
        var outOffset: UInt64 = 0
        var errOffset: UInt64 = 0
        var sawLiveStreamFile = false

        func drainStreamsIfNeeded() {
            guard let callback = onLiveOutput else { return }
            let outChunk = readNewStreamChunk(at: streamOutFile.path, offset: &outOffset, sawFile: &sawLiveStreamFile)
            let errChunk = readNewStreamChunk(at: streamErrFile.path, offset: &errOffset, sawFile: &sawLiveStreamFile)
            if !outChunk.isEmpty || !errChunk.isEmpty {
                callback(outChunk, errChunk)
            }
        }

        while true {
            drainStreamsIfNeeded()

            if fm.fileExists(atPath: respFile.path),
               let data = try? Data(contentsOf: respFile),
               var response = try? JSONDecoder().decode(AirlockResponse.self, from: data) {
                drainStreamsIfNeeded()
                try? fm.removeItem(at: respFile)
                if sawLiveStreamFile {
                    response.streamedLive = true
                }
                return response
            }

            let now = Date()
            if !claimed {
                if !fm.fileExists(atPath: reqFile.path) || fm.fileExists(atPath: inflightFile.path) {
                    claimed = true
                } else if now >= claimDeadline {
                    try? fm.removeItem(at: reqFile)
                    return AirlockResponse(
                        ok: false,
                        exitCode: exitDaemonUnavailable,
                        stderr: "Sidehatch.app is not running in the macOS menu bar. Open Sidehatch.app to process whitelisted requests.\n"
                    )
                }
            }

            if now >= totalDeadline {
                drainStreamsIfNeeded()
                return AirlockResponse(
                    ok: false,
                    exitCode: 124,
                    stderr: "Sidehatch client timed out after \(Int(outgoing.timeoutSeconds))s waiting for response.\n",
                    streamedLive: sawLiveStreamFile
                )
            }

            // Both live stream chunks (`0x32`) and final responses (`0x31`) nudge `resp_<reqID>.fifo` directly,
            // so once claimed we can sleep in `poll()` for seconds at a time with 0ms wake latency on actual events.
            let waitMs: Int32 = !claimed ? 120 : (fifoFD >= 0 ? (onLiveOutput != nil ? 1500 : 5000) : 400)
            if fifoFD >= 0 {
                var pfd = pollfd(fd: fifoFD, events: Int16(POLLIN), revents: 0)
                let ready = Darwin.poll(&pfd, 1, waitMs)
                if ready > 0 {
                    var drain = [UInt8](repeating: 0, count: 256)
                    while Darwin.read(fifoFD, &drain, drain.count) > 0 {}
                }
            } else {
                Thread.sleep(forTimeInterval: Double(waitMs) / 1000.0)
            }
        }
    }

    private static func nudgeDaemon(reqID: String, notifyFIFO: String) {
        let fd = Darwin.open(notifyFIFO, O_WRONLY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return }
        defer { Darwin.close(fd) }
        let msg = Array((reqID + "\n").utf8)
        msg.withUnsafeBytes { raw in
            if let base = raw.baseAddress {
                _ = Darwin.write(fd, base, raw.count)
            }
        }
    }
}

public enum ShimManager {
    public static func syncManifestAndShims(
        policy: PolicyStoreData,
        masterActive: Bool,
        writeValve: WriteValveState,
        keepAwake: KeepAwakeState = .off,
        activeRequests: Int = 0,
        queuedRequests: Int = 0,
        maxConcurrentExec: Int = AirlockServer.defaultMaxDataConcurrency,
        activeBackgroundJobs: Int = 0,
        sleepAssertionActive: Bool = false,
        displaySleepAssertionActive: Bool = false,
        layout: AirlockLayout = AirlockLayout(),
        cliBinarySourcePath: String? = nil
    ) throws {
        try layout.ensureDirectories()
        let fm = FileManager.default
        let home = PathUtils.realUserHome()

        let installedCLI = layout.binDir.appendingPathComponent("sidehatch")
        if let src = cliBinarySourcePath, fm.isExecutableFile(atPath: src) {
            let srcCanonical = PathUtils.canonicalPath(src, homeDir: home)
            let dstCanonical = PathUtils.canonicalPath(installedCLI.path, homeDir: home)
            if srcCanonical != dstCanonical {
                let tmpCLI = layout.binDir.appendingPathComponent(".sidehatch.tmp.\(ProcessInfo.processInfo.processIdentifier)")
                try? fm.removeItem(at: tmpCLI)
                try fm.copyItem(atPath: src, toPath: tmpCLI.path)
                try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tmpCLI.path)
                if fm.fileExists(atPath: installedCLI.path) {
                    _ = try fm.replaceItemAt(installedCLI, withItemAt: tmpCLI)
                } else {
                    try fm.moveItem(at: tmpCLI, to: installedCLI)
                }
            }
        }

        let envContent = """
        # Generated by Sidehatch.app - prepends transparent sandbox shims and sidehatch CLI
        export PATH="\(layout.shimsDir.path):\(layout.binDir.path):$PATH"
        """ + "\n"
        try envContent.write(to: layout.envScriptURL, atomically: true, encoding: .utf8)
        try? fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: layout.envScriptURL.path)

        var desiredShims: Set<String> = []
        if policy.profiles.contains(where: { $0.enabled && $0.kind == .git }) {
            desiredShims.insert("git")
        }
        if policy.profiles.contains(where: { $0.enabled && $0.kind == .proxiedExec && !$0.allowedDirectories.isEmpty }) {
            desiredShims.insert("python3")
        }
        for profile in policy.profiles where profile.enabled && profile.kind == .proxiedExec {
            for execPath in profile.allowedExecutables {
                let name = URL(fileURLWithPath: execPath).lastPathComponent
                if !name.isEmpty && name != "sidehatch" {
                    desiredShims.insert(name)
                }
            }
        }

        if let existing = try? fm.contentsOfDirectory(at: layout.shimsDir, includingPropertiesForKeys: nil) {
            for item in existing where !desiredShims.contains(item.lastPathComponent) {
                try? fm.removeItem(at: item)
            }
        }
        if fm.fileExists(atPath: installedCLI.path) {
            for shimName in desiredShims {
                let linkURL = layout.shimsDir.appendingPathComponent(shimName)
                if !fm.fileExists(atPath: linkURL.path) {
                    try? fm.removeItem(at: linkURL)
                    try? fm.createSymbolicLink(atPath: linkURL.path, withDestinationPath: "../bin/sidehatch")
                }
            }
        }

        let summaries = policy.profiles.map { PublicProfileSummary(from: $0, homeDir: home) }
        let manifest = PublicManifest(
            daemonPID: ProcessInfo.processInfo.processIdentifier,
            masterActive: masterActive,
            writeValve: writeValve.manifestLabel(),
            keepAwake: keepAwake.manifestLabel(),
            keepAwakePreventDisplaySleep: policy.keepAwakePreventDisplaySleep,
            preventSleepDuringTasks: policy.preventSleepDuringTasks,
            activeRequests: activeRequests,
            queuedRequests: queuedRequests,
            maxConcurrentExec: maxConcurrentExec,
            activeBackgroundJobs: activeBackgroundJobs,
            sleepAssertionActive: sleepAssertionActive,
            displaySleepAssertionActive: displaySleepAssertionActive,
            shimsDirectory: layout.shimsDir.path,
            binDirectory: layout.binDir.path,
            envScriptPath: layout.envScriptURL.path,
            profiles: summaries
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(manifest)
        let tmpManifest = layout.baseDir.appendingPathComponent(".manifest.json.tmp")
        try data.write(to: tmpManifest)
        _ = Darwin.rename(tmpManifest.path, layout.manifestURL.path)
    }
}
