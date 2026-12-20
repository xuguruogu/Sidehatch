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

public final class AirlockServer: @unchecked Sendable {
    public let layout: AirlockLayout
    private let handlerWithID: @Sendable (AirlockRequest, String) -> AirlockResponse
    private let controlQueue = DispatchQueue(label: "dev.sidehatch.airlock.control")
    private let workerQueue = DispatchQueue(label: "dev.sidehatch.airlock.workers", qos: .userInitiated, attributes: .concurrent)
    private var fifoFD: Int32 = -1
    private var reqDirFD: Int32 = -1
    private var readSource: DispatchSourceRead?
    private var dirSource: DispatchSourceFileSystemObject?
    private var sweepTimer: DispatchSourceTimer?
    private var running = false

    public convenience init(layout: AirlockLayout = AirlockLayout(), handler: @escaping @Sendable (AirlockRequest) -> AirlockResponse) {
        self.init(layout: layout, handlerWithRequestID: { req, _ in handler(req) })
    }

    public init(layout: AirlockLayout = AirlockLayout(), handlerWithRequestID: @escaping @Sendable (AirlockRequest, String) -> AirlockResponse) {
        self.layout = layout
        self.handlerWithID = handlerWithRequestID
    }

    deinit {
        stop()
    }

    public func start() throws {
        try layout.ensureDirectories()
        cleanupOrphanedInflight()
        reapStaleIPCArtifacts()

        let fd = Darwin.open(layout.notifyFIFO.path, O_RDWR | O_NONBLOCK)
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
        let dfd = Darwin.open(layout.requestsDir.path, O_EVTONLY)
        if dfd >= 0 {
            self.reqDirFD = dfd
            let dsrc = DispatchSource.makeFileSystemObjectSource(fileDescriptor: dfd, eventMask: [.write, .extend], queue: controlQueue)
            dsrc.setEventHandler { [weak self] in
                self?.claimPendingRequests()
            }
            dsrc.resume()
            self.dirSource = dsrc
        }

        // Low-frequency coalesced housekeeping sweep (30s + 5s leeway instead of 1.5s polling) for App Nap efficiency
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

        func extractClientPID(from reqID: String) -> pid_t? {
            let parts = reqID.split(separator: "_")
            guard parts.count >= 3, let raw = Int32(parts[1]), raw > 1 else { return nil }
            return raw
        }

        func isProcessDead(_ pid: pid_t) -> Bool {
            if Darwin.kill(pid, 0) == 0 { return false }
            return errno == ESRCH
        }

        if let respEntries = try? fm.contentsOfDirectory(at: layout.responsesDir, includingPropertiesForKeys: [.contentModificationDateKey]) {
            for url in respEntries {
                let name = url.lastPathComponent
                let attrs = try? fm.attributesOfItem(atPath: url.path)
                let mtime = (attrs?[.modificationDate] as? Date) ?? Date.distantPast
                let age = now.timeIntervalSince(mtime)
                let baseID = name.hasPrefix(".")
                    ? String(name.dropFirst()).replacingOccurrences(of: ".json.tmp", with: "")
                    : url.deletingPathExtension().lastPathComponent
                let clientDead = extractClientPID(from: baseID).map(isProcessDead) ?? false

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
                let clientDead = extractClientPID(from: reqID).map(isProcessDead) ?? false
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
                let clientDead = extractClientPID(from: reqID).map(isProcessDead) ?? false
                if age >= maxFIFOAgeSeconds || (clientDead && age >= deadClientGraceSeconds) {
                    unlink(url.path)
                }
            }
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
            if Darwin.rename(reqFile.path, dest.path) == 0 {
                workerQueue.async { [weak self] in
                    self?.processClaimedFile(dest)
                }
            }
        }
    }

    private func processClaimedFile(_ inflightURL: URL) {
        let reqID = inflightURL.deletingPathExtension().lastPathComponent
        defer {
            try? FileManager.default.removeItem(at: inflightURL)
        }

        let request: AirlockRequest
        do {
            let data = try Data(contentsOf: inflightURL)
            request = try JSONDecoder().decode(AirlockRequest.self, from: data)
        } catch {
            writeResponse(
                reqID: reqID,
                response: AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch invalid request payload: \(error)\n")
            )
            return
        }

        let response = handlerWithID(request, reqID)
        writeResponse(reqID: reqID, response: response)
    }

    private func writeResponse(reqID: String, response: AirlockResponse) {
        let tmp = layout.responsesDir.appendingPathComponent(".\(reqID).json.tmp")
        let dst = layout.responsesDir.appendingPathComponent("\(reqID).json")
        if let data = try? JSONEncoder().encode(response) {
            try? data.write(to: tmp)
            _ = Darwin.rename(tmp.path, dst.path)
        }
        let respFIFO = layout.runDir.appendingPathComponent("resp_\(reqID).fifo")
        let fd = Darwin.open(respFIFO.path, O_WRONLY | O_NONBLOCK)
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
            fifoFD = Darwin.open(respFIFO.path, O_RDWR | O_NONBLOCK)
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
        let fd = Darwin.open(notifyFIFO, O_WRONLY | O_NONBLOCK)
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
        activeBackgroundJobs: Int = 0,
        sleepAssertionActive: Bool = false,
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
            activeBackgroundJobs: activeBackgroundJobs,
            sleepAssertionActive: sleepAssertionActive,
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
