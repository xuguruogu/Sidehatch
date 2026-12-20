import Darwin
import Foundation

public enum ProcessRunner {
    public static let maxAllowedTimeoutSeconds: Double = 7200.0
    private static let maxOutputCharacters = 4 * 1024 * 1024
    private static let maxOutputBytes = 12 * 1024 * 1024

    private static let longRunningDockerSubcommands: Set<String> = [
        "build", "test", "pull", "up", "verify", "debug", "migrate-ccache", "tune-vm"
    ]

    private static func extractExplicitTimeoutFlag(_ names: Set<String>, in args: [String]) -> Double? {
        var found: Double?
        var idx = 0
        while idx < args.count {
            let tok = args[idx]
            if names.contains(tok), idx + 1 < args.count, let v = Double(args[idx + 1]), v > 0 {
                found = v
                idx += 2
                continue
            }
            if let eq = tok.firstIndex(of: "=") {
                let flag = String(tok[..<eq])
                let rawVal = String(tok[tok.index(after: eq)...])
                if names.contains(flag), let v = Double(rawVal), v > 0 {
                    found = v
                }
            }
            idx += 1
        }
        return found
    }

    /// Infers generous outer-loop execution timeouts (up to `7200s`) for long-blocking build, release,
    /// CI, profiling, and bare-metal handoff watchers so transparent `python3` shim invocations never
    /// prematurely abort at `300s` and force callers into frequent external polling loops.
    public static func inferDefaultExecTimeout(scriptOrExecPath: String, args: [String]) -> Double {
        let joined = ([scriptOrExecPath] + args).joined(separator: " ")
        let explicitWaitTimeout = extractExplicitTimeoutFlag(["--wait-timeout", "--timeout-seconds"], in: args)
        let explicitGenericTimeout = extractExplicitTimeoutFlag(["--timeout"], in: args)

        func clamp(_ seconds: Double) -> Double {
            min(maxAllowedTimeoutSeconds, max(60.0, seconds))
        }

        // 1. Bare-metal Linux DevCloud fleet & tmux/agy handoff watchers (`--timeout` on build-test/fanout is per-CTest timeout!)
        if scriptOrExecPath.hasSuffix("/devcloud_fleet.py") || args.contains(where: { $0.hasSuffix("devcloud_fleet.py") }) {
            let waitSubcmds: Set<String> = ["handoff-wait", "bg-wait"]
            if args.contains(where: { waitSubcmds.contains($0) }) || args.contains("--wait") {
                if let explicit = explicitWaitTimeout ?? explicitGenericTimeout {
                    return clamp(max(1800.0, explicit + 120.0))
                }
                return 7200.0
            }
            let heavyFleetSubcmds: Set<String> = ["build-test", "fanout", "exec", "handoff"]
            if args.contains(where: { heavyFleetSubcmds.contains($0) }) {
                if let explicit = explicitWaitTimeout {
                    return clamp(max(3600.0, explicit + 120.0))
                }
                return 7200.0
            }
            return 300.0
        }

        // 2. BK-CI quiet long poller
        if scriptOrExecPath.hasSuffix("/poll_ci.py") || args.contains(where: { $0.hasSuffix("poll_ci.py") }) {
            if let inner = explicitWaitTimeout ?? explicitGenericTimeout {
                return clamp(max(720.0, inner + 120.0))
            }
            for (idx, tok) in args.enumerated() {
                if (tok == "--preset" && idx + 1 < args.count && args[idx + 1] == "fkvsql")
                    || tok == "--preset=fkvsql" {
                    return 2100.0
                }
            }
            return 1500.0
        }

        // 3. Gongfeng MR long-wait / auto-land watcher
        if scriptOrExecPath.hasSuffix("/gongfeng.py") || args.contains(where: { $0.hasSuffix("gongfeng.py") }) {
            if args.contains("mr-wait") || args.contains("--wait") {
                if let inner = explicitWaitTimeout ?? explicitGenericTimeout {
                    return clamp(max(1800.0, inner + 120.0))
                }
                return 3600.0
            }
            return 300.0
        }

        // 4. P6N dual-track release & FKVSQL 4-stage cluster rollout / end-to-end release-pipeline watchers
        if scriptOrExecPath.hasSuffix("/p6n_ops.py")
            || scriptOrExecPath.hasSuffix("/fkvsql_cluster_ops.py")
            || args.contains(where: { $0.hasSuffix("p6n_ops.py") || $0.hasSuffix("fkvsql_cluster_ops.py") }) {
            if args.contains("release-pipeline") {
                if let inner = explicitWaitTimeout ?? explicitGenericTimeout {
                    return clamp(max(3600.0, inner + 120.0))
                }
                return 7200.0
            }
            let longP6NSubcmds: Set<String> = ["wait", "poll-bin", "poll-cntr", "cntr-rollout", "bin-rollout", "rollout-stage"]
            if args.contains(where: { longP6NSubcmds.contains($0) }) || args.contains("--poll") || args.contains("--wait") {
                if let inner = explicitWaitTimeout ?? explicitGenericTimeout {
                    return clamp(max(1800.0, inner + 120.0))
                }
                return 3600.0
            }
            return 300.0
        }

        // 5. PatchBuild remote UniBuild & multi-build quiet watcher
        if joined.contains("pb_local.py") || joined.contains("pb_remote.py") {
            if args.contains("wait-build") || args.contains("dual-build") {
                if let inner = explicitWaitTimeout ?? explicitGenericTimeout {
                    return clamp(max(3600.0, inner + 120.0))
                }
                return 7200.0
            }
            if let inner = explicitWaitTimeout ?? explicitGenericTimeout {
                return clamp(max(3600.0, inner + 120.0))
            }
            return 3600.0
        }

        // 6. WeProfile online sampling + WePass approval watcher
        if scriptOrExecPath.hasSuffix("/perf_ops.py") || args.contains(where: { $0.hasSuffix("perf_ops.py") }) {
            if args.contains("wait") || args.contains("--wait") {
                if let inner = explicitWaitTimeout ?? explicitGenericTimeout {
                    return clamp(max(900.0, inner + 120.0))
                }
                return 1800.0
            }
            return 300.0
        }

        // 7. CI Docker & Cort-Sim orchestrators
        if scriptOrExecPath.hasSuffix("/ci_docker.py") || args.contains(where: { $0.hasSuffix("ci_docker.py") }) {
            if args.contains(where: { longRunningDockerSubcommands.contains($0) }) {
                return 3600.0
            }
            return 300.0
        }
        if scriptOrExecPath.hasSuffix("/sim_ops.py") || args.contains(where: { $0.hasSuffix("sim_ops.py") }) {
            return 3600.0
        }

        // 8. FKVSQL Web build & OA Pages atomic publish
        if scriptOrExecPath.hasSuffix("/web_ops.py") || args.contains(where: { $0.hasSuffix("web_ops.py") }) {
            if args.contains("build") || args.contains("publish") {
                return 900.0
            }
        }

        // 9. Generic `--wait` / `--poll` / explicit long timeout flags on any whitelisted script
        if let inner = explicitWaitTimeout {
            return clamp(max(300.0, inner + 120.0))
        }
        if args.contains("--wait") || args.contains("--poll") {
            if let inner = explicitGenericTimeout {
                return clamp(max(600.0, inner + 120.0))
            }
            return 1800.0
        }
        if let inner = explicitGenericTimeout, inner > 300.0 {
            return clamp(inner + 120.0)
        }
        return 300.0
    }

    public struct LiveStreamConfig: Sendable {
        public let stdoutPath: String
        public let stderrPath: String
        public let nudgeFIFOPath: String?
        public let append: Bool

        public init(stdoutPath: String, stderrPath: String, nudgeFIFOPath: String? = nil, append: Bool = false) {
            self.stdoutPath = stdoutPath
            self.stderrPath = stderrPath
            self.nudgeFIFOPath = nudgeFIFOPath
            self.append = append
        }
    }

    private static let allowedGitBoolFlags: Set<String> = [
        "-q", "--quiet", "-v", "--verbose", "-p", "--prune", "--prune-tags",
        "-t", "--tags", "--no-tags", "--all", "--multiple", "--dry-run", "-n",
        "-f", "--force", "--force-with-lease", "--force-if-includes",
        "--rebase", "--no-rebase", "--ff", "--ff-only", "--no-ff",
        "--autostash", "--no-autostash", "--set-upstream", "--delete", "-d",
        "--atomic", "--follow-tags", "--heads", "--refs", "--symref", "--exit-code",
        "--init", "--recursive", "--remote", "--checkout", "--merge",
        "--single-branch", "--no-single-branch", "--recurse-submodules", "--shallow-submodules"
    ]

    private static let allowedGitValueFlags: Set<String> = [
        "--depth", "--deepen", "--shallow-since", "--shallow-exclude",
        "-j", "--jobs", "-o", "--push-option", "-b", "--branch", "--origin"
    ]

    public static func defaultSearchDirectories() -> [URL] {
        let home = PathUtils.realUserHome()
        let sidehatchRoot: String = {
            if let envDir = ProcessInfo.processInfo.environment["SIDEHATCH_HOME"], !envDir.isEmpty {
                return PathUtils.standardizedWithoutTouchingDisk(envDir)
            }
            return PathUtils.standardizedWithoutTouchingDisk("\(home)/.agents/sidehatch")
        }()
        let excludedShims = "\(sidehatchRoot)/shims"
        let excludedBin = "\(sidehatchRoot)/bin"

        func isExcludedShimPath(_ raw: String) -> Bool {
            let norm = PathUtils.standardizedWithoutTouchingDisk(raw)
            return norm == excludedShims
                || norm == excludedBin
                || norm.hasSuffix("/.agents/sidehatch/shims")
                || norm.hasSuffix("/.agents/sidehatch/bin")
        }

        let preferredUserToolPaths = [
            "\(home)/.local/bin",
            "/opt/homebrew/bin",
            "/opt/homebrew/sbin",
            "/usr/local/bin",
            "/Applications/Docker.app/Contents/Resources/bin",
            "/Applications/OrbStack.app/Contents/MacOS/xbin"
        ]
        let systemFallbackPaths = [
            "/usr/bin",
            "/bin",
            "/usr/sbin",
            "/sbin"
        ]
        let systemFallbackSet = Set(systemFallbackPaths)

        let envPath = ProcessInfo.processInfo.environment["PATH"] ?? ""
        var urls: [URL] = []
        func appendUnique(_ raw: String) {
            let norm = PathUtils.standardizedWithoutTouchingDisk(raw)
            guard !norm.isEmpty, !isExcludedShimPath(norm) else { return }
            let u = URL(fileURLWithPath: norm, isDirectory: true)
            if !urls.contains(where: { $0.path == u.path }) {
                urls.append(u)
            }
        }

        // 1. Preserve explicit non-system PATH overrides (e.g. test fixtures or custom toolchains),
        //    but defer LaunchServices default `/usr/bin:/bin:/usr/sbin:/sbin` until after Homebrew/user bins
        //    so GUI-launched Sidehatch.app resolves `/opt/homebrew/bin/python3` instead of `/usr/bin/python3`.
        for seg in envPath.split(separator: ":") {
            let s = PathUtils.standardizedWithoutTouchingDisk(String(seg))
            guard !s.isEmpty, !systemFallbackSet.contains(s) else { continue }
            appendUnique(s)
        }
        // 2. Preferred user & package-manager tool directories
        for rawPath in preferredUserToolPaths {
            appendUnique(rawPath)
        }
        // 3. System default directories and any remaining envPath entries
        for rawPath in systemFallbackPaths {
            appendUnique(rawPath)
        }
        for seg in envPath.split(separator: ":") {
            appendUnique(String(seg))
        }
        return urls
    }

    public static func resolveSystemTool(_ name: String) -> String {
        for dirURL in defaultSearchDirectories() {
            let candidate = dirURL.appendingPathComponent(name).path
            if FileManager.default.isExecutableFile(atPath: candidate) {
                return candidate
            }
        }
        return name
    }

    public static func classifyExecTier(fileName: String, args: [String], writeKeywords: [String]) -> AccessTier {
        let kwSet = Set(writeKeywords.map { $0.lowercased() })
        let baseNoExt = URL(fileURLWithPath: fileName).deletingPathExtension().lastPathComponent.lowercased()
        if kwSet.contains(fileName.lowercased()) || baseNoExt.split(separator: "_").contains(where: { kwSet.contains(String($0)) }) {
            return .write
        }
        for (i, arg) in args.enumerated() {
            if arg.hasPrefix("-") { continue }
            let lower = arg.lowercased()
            if kwSet.contains(lower) {
                return .write
            }
            if lower == "request", i + 1 < args.count {
                let verb = args[i + 1].uppercased()
                if ["POST", "PUT", "PATCH", "DELETE"].contains(verb) {
                    return .write
                }
            }
        }
        return .read
    }

    public static func extractPythonScriptPath(args: [String], cwd: String) -> String? {
        var idx = 0
        while idx < args.count {
            let tok = args[idx]
            if tok == "-c" || tok == "-m" { return nil }
            if tok == "-W" || tok == "-X" {
                idx += 2
                continue
            }
            if tok.hasPrefix("-") {
                idx += 1
                continue
            }
            if tok.hasPrefix("/") || tok.hasPrefix("~") {
                return PathUtils.canonicalPath(tok)
            }
            let joined = URL(fileURLWithPath: cwd).appendingPathComponent(tok).path
            return PathUtils.canonicalPath(joined)
        }
        return nil
    }

    public static func verifyOwnerAndPermissions(path: String) -> String? {
        var st = stat()
        guard stat(path, &st) == 0 else {
            return "file does not exist: \(path)"
        }
        if st.st_uid != getuid() && st.st_uid != 0 {
            return "file \(path) is owned by uid \(st.st_uid) (expected \(getuid()))"
        }
        if (st.st_mode & (S_IWGRP | S_IWOTH)) != 0 {
            return "file \(path) is group- or world-writable"
        }
        return nil
    }

    public static func parseAndValidateGitFlags(subcmd: String, subArgs: [String]) -> (positionals: [String]?, error: String?) {
        var positionals: [String] = []
        var idx = 0
        var afterDoubleDash = false
        while idx < subArgs.count {
            let arg = subArgs[idx]
            if afterDoubleDash {
                positionals.append(arg)
                idx += 1
                continue
            }
            if arg == "--" {
                afterDoubleDash = true
                idx += 1
                continue
            }
            if arg.hasPrefix("-") {
                if subcmd == "push" && (arg == "-u" || arg.hasPrefix("--force-with-lease=")) {
                    idx += 1
                    continue
                }
                if allowedGitBoolFlags.contains(arg) {
                    idx += 1
                    continue
                }
                if allowedGitValueFlags.contains(arg) {
                    guard idx + 1 < subArgs.count else {
                        return (nil, "flag '\(arg)' requires a value")
                    }
                    idx += 2
                    continue
                }
                let parts = arg.split(separator: "=", maxSplits: 1).map(String.init)
                if parts.count == 2 && allowedGitValueFlags.contains(parts[0]) {
                    idx += 1
                    continue
                }
                return (nil, "flag '\(arg)' is not permitted on `git \(subcmd)`")
            }
            positionals.append(arg)
            idx += 1
        }
        return (positionals, nil)
    }

    public static func readGitRemotes(repoDir: String) -> [String: [String]] {
        let gitPath = resolveSystemTool("git")
        let res = runSubprocess(executable: gitPath, args: ["-C", repoDir, "remote", "-v"], cwd: repoDir, env: buildHostEnvironment(envFiles: []), timeout: 5)
        guard res.exitCode == 0 else { return [:] }
        var out: [String: [String]] = [:]
        for line in res.stdout.components(separatedBy: .newlines) {
            let cols = line.split(whereSeparator: { $0.isWhitespace }).map(String.init)
            if cols.count >= 2 {
                out[cols[0], default: []].append(cols[1])
            }
        }
        return out
    }

    public static func readSubmoduleURLs(repoDir: String) -> [String] {
        let gitPath = resolveSystemTool("git")
        let res = runSubprocess(
            executable: gitPath,
            args: ["-C", repoDir, "config", "--file", ".gitmodules", "--get-regexp", "^submodule\\..*\\.url$"],
            cwd: repoDir,
            env: buildHostEnvironment(envFiles: []),
            timeout: 5
        )
        guard res.exitCode == 0 else { return [] }
        return res.stdout.components(separatedBy: .newlines).compactMap { line in
            let parts = line.split(maxSplits: 1, whereSeparator: { $0.isWhitespace }).map(String.init)
            return parts.count == 2 ? parts[1] : nil
        }
    }

    public static func defaultBranchRemote(repoDir: String) -> String {
        let gitPath = resolveSystemTool("git")
        let head = runSubprocess(executable: gitPath, args: ["-C", repoDir, "symbolic-ref", "--quiet", "--short", "HEAD"], cwd: repoDir, env: buildHostEnvironment(envFiles: []), timeout: 5)
        let branch = head.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        if head.exitCode == 0 && !branch.isEmpty {
            let rem = runSubprocess(executable: gitPath, args: ["-C", repoDir, "config", "--get", "branch.\(branch).remote"], cwd: repoDir, env: buildHostEnvironment(envFiles: []), timeout: 5)
            let name = rem.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            if rem.exitCode == 0 && !name.isEmpty { return name }
        }
        return "origin"
    }

    public static func buildHostEnvironment(envFiles: [String]) -> [String: String] {
        let home = PathUtils.realUserHome()
        var env = ProcessInfo.processInfo.environment
        env["HOME"] = home
        env["LANG"] = env["LANG"] ?? "en_US.UTF-8"
        env["PATH"] = defaultSearchDirectories().map(\.path).joined(separator: ":")
        env["GIT_TERMINAL_PROMPT"] = "0"

        for rawFile in envFiles {
            let path = PathUtils.expandTilde(rawFile, homeDir: home)
            guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { continue }
            for rawLine in text.components(separatedBy: .newlines) {
                var line = rawLine.trimmingCharacters(in: .whitespaces)
                if line.isEmpty || line.hasPrefix("#") { continue }
                if line.hasPrefix("export ") {
                    line = String(line.dropFirst("export ".count)).trimmingCharacters(in: .whitespaces)
                }
                guard let eq = line.firstIndex(of: "=") else { continue }
                let k = String(line[..<eq]).trimmingCharacters(in: .whitespaces)
                var v = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
                if (v.hasPrefix("\"") && v.hasSuffix("\"")) || (v.hasPrefix("'") && v.hasSuffix("'")) {
                    v = String(v.dropFirst().dropLast())
                }
                if !k.isEmpty { env[k] = v }
            }
        }
        return env
    }

    private final class AtomicFlag: @unchecked Sendable {
        private let lock = NSLock()
        private var flag = false

        func set() {
            lock.lock()
            flag = true
            lock.unlock()
        }

        var isSet: Bool {
            lock.lock()
            defer { lock.unlock() }
            return flag
        }
    }

    private final class PipeAccumulator: @unchecked Sendable {
        private static let minStreamNudgeIntervalNs: UInt64 = 120_000_000 // 120ms coalescing for noisy stream output
        private let lock = NSLock()
        private var fd: Int32
        private var liveFD: Int32
        private let nudgeFIFOPath: String?
        private var head = Data()
        private var tail = Data()
        private var totalBytes = 0
        private var lastNudgeNs: UInt64 = 0

        init(fd: Int32, livePath: String? = nil, nudgeFIFOPath: String? = nil, append: Bool = false) {
            self.fd = fd
            self.nudgeFIFOPath = nudgeFIFOPath
            if let lp = livePath {
                let flags = O_WRONLY | O_CREAT | (append ? O_APPEND : O_TRUNC) | O_CLOEXEC
                self.liveFD = Darwin.open(lp, flags, 0o600)
            } else {
                self.liveFD = -1
            }
        }

        private static func writeAll(_ fd: Int32, _ ptr: UnsafeRawPointer, count: Int) {
            var offset = 0
            while offset < count {
                let w = Darwin.write(fd, ptr.advanced(by: offset), count - offset)
                if w > 0 {
                    offset += w
                } else if w < 0 && errno == EINTR {
                    continue
                } else {
                    break
                }
            }
        }

        private func nudgeClientIfNeeded(force: Bool = false) {
            guard let fifo = nudgeFIFOPath else { return }
            let nowNs = DispatchTime.now().uptimeNanoseconds
            lock.lock()
            if !force && lastNudgeNs > 0 && nowNs >= lastNudgeNs && (nowNs - lastNudgeNs) < Self.minStreamNudgeIntervalNs {
                lock.unlock()
                return
            }
            lastNudgeNs = nowNs
            lock.unlock()

            let nfd = Darwin.open(fifo, O_WRONLY | O_NONBLOCK | O_CLOEXEC)
            if nfd >= 0 {
                var b: UInt8 = 0x32
                _ = Darwin.write(nfd, &b, 1)
                Darwin.close(nfd)
            }
        }

        func appendSyntheticFooter(_ text: String) {
            let bytes = Array(text.utf8)
            guard !bytes.isEmpty else { return }
            lock.lock()
            let lfd = liveFD
            lock.unlock()
            if lfd >= 0 {
                bytes.withUnsafeBytes { raw in
                    if let base = raw.baseAddress {
                        Self.writeAll(lfd, base, count: raw.count)
                    }
                }
                nudgeClientIfNeeded(force: true)
            }
        }

        func drainUntilEOF() {
            var buf = [UInt8](repeating: 0, count: 32768)
            let halfCap = ProcessRunner.maxOutputBytes / 2
            var wroteAnyLive = false
            while true {
                let currentFD: Int32 = {
                    lock.lock()
                    defer { lock.unlock() }
                    return fd
                }()
                if currentFD < 0 { break }
                let n = Darwin.read(currentFD, &buf, buf.count)
                if n < 0 {
                    if errno == EINTR { continue }
                    break
                }
                if n == 0 { break }

                var currentLiveFD: Int32 = -1
                lock.lock()
                currentLiveFD = liveFD
                totalBytes += n
                if head.count < halfCap {
                    let takeHead = min(n, halfCap - head.count)
                    head.append(buf, count: takeHead)
                    if takeHead < n {
                        buf.withUnsafeBufferPointer { ptr in
                            if let base = ptr.baseAddress {
                                tail.append(base.advanced(by: takeHead), count: n - takeHead)
                            }
                        }
                    }
                } else {
                    tail.append(buf, count: n)
                    if tail.count > halfCap {
                        tail.removeFirst(tail.count - halfCap)
                    }
                }
                lock.unlock()

                if currentLiveFD >= 0 {
                    buf.withUnsafeBytes { raw in
                        if let base = raw.baseAddress {
                            Self.writeAll(currentLiveFD, base, count: n)
                        }
                    }
                    wroteAnyLive = true
                    nudgeClientIfNeeded(force: false)
                }
            }
            if wroteAnyLive {
                nudgeClientIfNeeded(force: true)
            }
            closeFD()
        }

        func closeFD() {
            lock.lock()
            let old = fd
            fd = -1
            lock.unlock()
            if old >= 0 {
                Darwin.close(old)
            }
        }

        func closeLiveFD() {
            lock.lock()
            let oldLive = liveFD
            liveFD = -1
            lock.unlock()
            if oldLive >= 0 {
                Darwin.close(oldLive)
            }
        }

        func renderedString() -> String {
            lock.lock()
            let h = head
            let t = tail
            let total = totalBytes
            lock.unlock()

            if t.isEmpty {
                return ProcessRunner.truncate(String(decoding: h, as: UTF8.self))
            }
            let combined = String(decoding: h, as: UTF8.self)
                + (total > h.count + t.count ? "\n... [Sidehatch truncated \(total - h.count - t.count) bytes] ...\n" : "")
                + String(decoding: t, as: UTF8.self)
            return ProcessRunner.truncate(combined)
        }
    }

    /// Spawns `executable` inside a dedicated POSIX process group (`PGID == childPID`).
    /// Uses zero-polling kernel `kqueue` (`EVFILT_PROC` `.exit`) on both `childPID` and `watchClientPID`
    /// so long-running 2h (`7200s`) tasks block in the kernel with zero timer wakeups until completion or disconnect.
    public static func runSubprocess(
        executable: String,
        args: [String],
        cwd: String?,
        env: [String: String],
        timeout: Double,
        liveStream: LiveStreamConfig? = nil,
        watchClientPID: pid_t? = nil,
        onSpawned: (@Sendable (pid_t) -> Void)? = nil
    ) -> AirlockResponse {
        var outPipe: [Int32] = [-1, -1]
        var errPipe: [Int32] = [-1, -1]
        guard Darwin.pipe(&outPipe) == 0 else {
            return AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch pipe() failed: \(String(cString: strerror(errno)))\n")
        }
        guard Darwin.pipe(&errPipe) == 0 else {
            Darwin.close(outPipe[0]); Darwin.close(outPipe[1])
            return AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch pipe() failed: \(String(cString: strerror(errno)))\n")
        }

        _ = Darwin.fcntl(outPipe[0], F_SETFD, FD_CLOEXEC)
        _ = Darwin.fcntl(outPipe[1], F_SETFD, FD_CLOEXEC)
        _ = Darwin.fcntl(errPipe[0], F_SETFD, FD_CLOEXEC)
        _ = Darwin.fcntl(errPipe[1], F_SETFD, FD_CLOEXEC)

        let devNull = Darwin.open("/dev/null", O_RDONLY | O_CLOEXEC)

        var fileActions: posix_spawn_file_actions_t? = nil
        posix_spawn_file_actions_init(&fileActions)
        defer { posix_spawn_file_actions_destroy(&fileActions) }

        if devNull >= 0 {
            posix_spawn_file_actions_adddup2(&fileActions, devNull, STDIN_FILENO)
        }
        posix_spawn_file_actions_adddup2(&fileActions, outPipe[1], STDOUT_FILENO)
        posix_spawn_file_actions_adddup2(&fileActions, errPipe[1], STDERR_FILENO)
        posix_spawn_file_actions_addclose(&fileActions, outPipe[0])
        posix_spawn_file_actions_addclose(&fileActions, outPipe[1])
        posix_spawn_file_actions_addclose(&fileActions, errPipe[0])
        posix_spawn_file_actions_addclose(&fileActions, errPipe[1])
        if devNull > STDERR_FILENO {
            posix_spawn_file_actions_addclose(&fileActions, devNull)
        }
        if let cwd = cwd, FileManager.default.fileExists(atPath: cwd) {
            _ = cwd.withCString { posix_spawn_file_actions_addchdir_np(&fileActions, $0) }
        }

        var spawnAttr: posix_spawnattr_t? = nil
        posix_spawnattr_init(&spawnAttr)
        defer { posix_spawnattr_destroy(&spawnAttr) }
        posix_spawnattr_setflags(&spawnAttr, Int16(POSIX_SPAWN_SETPGROUP))
        posix_spawnattr_setpgroup(&spawnAttr, 0)

        let cArgv: [UnsafeMutablePointer<CChar>?] = ([executable] + args).map { strdup($0) } + [nil]
        defer { for ptr in cArgv { if let p = ptr { free(p) } } }

        let cEnvp: [UnsafeMutablePointer<CChar>?] = env.map { strdup("\($0.key)=\($0.value)") } + [nil]
        defer { for ptr in cEnvp { if let p = ptr { free(p) } } }

        var childPID: pid_t = 0
        let spawnErr = executable.withCString { execPtr in
            cArgv.withUnsafeBufferPointer { argvBuf in
                cEnvp.withUnsafeBufferPointer { envpBuf in
                    Darwin.posix_spawn(
                        &childPID,
                        execPtr,
                        &fileActions,
                        &spawnAttr,
                        argvBuf.baseAddress,
                        envpBuf.baseAddress
                    )
                }
            }
        }

        Darwin.close(outPipe[1])
        Darwin.close(errPipe[1])
        if devNull >= 0 { Darwin.close(devNull) }

        guard spawnErr == 0, childPID > 0 else {
            Darwin.close(outPipe[0])
            Darwin.close(errPipe[0])
            return AirlockResponse(
                ok: false,
                exitCode: 1,
                stderr: "Sidehatch failed launching \(executable): \(String(cString: strerror(spawnErr)))\n"
            )
        }

        onSpawned?(childPID)

        let appendLive = liveStream?.append ?? false
        let outAcc = PipeAccumulator(fd: outPipe[0], livePath: liveStream?.stdoutPath, nudgeFIFOPath: liveStream?.nudgeFIFOPath, append: appendLive)
        let errAcc = PipeAccumulator(fd: errPipe[0], livePath: liveStream?.stderrPath, nudgeFIFOPath: liveStream?.nudgeFIFOPath, append: appendLive)
        defer {
            outAcc.closeLiveFD()
            errAcc.closeLiveFD()
        }
        let ioGroup = DispatchGroup()

        ioGroup.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            outAcc.drainUntilEOF()
            ioGroup.leave()
        }
        ioGroup.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            errAcc.drainUntilEOF()
            ioGroup.leave()
        }

        let doneSem = DispatchSemaphore(value: 0)
        let childExitedFlag = AtomicFlag()
        let clientExitedFlag = AtomicFlag()
        let procQueue = DispatchQueue(label: "dev.sidehatch.proc.\(childPID)")

        let procSource = DispatchSource.makeProcessSource(identifier: childPID, eventMask: .exit, queue: procQueue)
        procSource.setEventHandler {
            childExitedFlag.set()
            doneSem.signal()
        }
        procSource.resume()

        let selfPID = Darwin.getpid()
        var clientSource: DispatchSourceProcess?
        if let cpid = watchClientPID, cpid > 1, cpid != selfPID {
            if Darwin.kill(cpid, 0) != 0 && errno == ESRCH {
                clientExitedFlag.set()
                doneSem.signal()
            } else {
                let cs = DispatchSource.makeProcessSource(identifier: cpid, eventMask: .exit, queue: procQueue)
                cs.setEventHandler {
                    clientExitedFlag.set()
                    doneSem.signal()
                }
                cs.resume()
                clientSource = cs
                // Double-check after kqueue registration to close the pre-resume exit race window
                if Darwin.kill(cpid, 0) != 0 && errno == ESRCH {
                    clientExitedFlag.set()
                    doneSem.signal()
                }
            }
        }

        var status: Int32 = 0
        var reaped = false
        if Darwin.waitpid(childPID, &status, WNOHANG) == childPID {
            reaped = true
            childExitedFlag.set()
            doneSem.signal()
        }

        let clampedTimeout = max(1.0, min(maxAllowedTimeoutSeconds, timeout))
        var timedOut = false
        var clientDisconnected = false

        if !reaped {
            if doneSem.wait(timeout: .now() + clampedTimeout) == .timedOut {
                if Darwin.waitpid(childPID, &status, WNOHANG) == childPID {
                    reaped = true
                } else {
                    timedOut = true
                }
            } else {
                if Darwin.waitpid(childPID, &status, WNOHANG) == childPID {
                    reaped = true
                } else if clientExitedFlag.isSet && !childExitedFlag.isSet {
                    clientDisconnected = true
                }
            }
        }

        clientSource?.cancel()
        clientSource = nil

        if !reaped && (timedOut || clientDisconnected) {
            let graceDeadline = Date().addingTimeInterval(2.5)
            if Darwin.kill(-childPID, SIGTERM) != 0 {
                _ = Darwin.kill(childPID, SIGTERM)
            }
            let remainingForLeader = max(0.05, graceDeadline.timeIntervalSinceNow)
            if !childExitedFlag.isSet && doneSem.wait(timeout: .now() + remainingForLeader) == .timedOut {
                _ = Darwin.kill(-childPID, SIGKILL)
                _ = Darwin.kill(childPID, SIGKILL)
            } else {
                if Darwin.waitpid(childPID, &status, WNOHANG) == childPID {
                    reaped = true
                }
                while Date() < graceDeadline {
                    if Darwin.kill(-childPID, 0) != 0 && errno == ESRCH {
                        break
                    }
                    Darwin.usleep(25_000)
                }
            }
        }

        procSource.cancel()
        if !reaped {
            while Darwin.waitpid(childPID, &status, 0) < 0 && errno == EINTR {}
        }
        if timedOut || clientDisconnected {
            _ = Darwin.kill(-childPID, SIGKILL)
        }

        if ioGroup.wait(timeout: .now() + .milliseconds(1200)) == .timedOut {
            outAcc.closeFD()
            errAcc.closeFD()
            _ = ioGroup.wait(timeout: .now() + .milliseconds(300))
        }

        let outStr = outAcc.renderedString()
        var errStr = errAcc.renderedString()
        if timedOut {
            let footer = "\nSidehatch: command timed out after \(Int(clampedTimeout))s.\n"
            errStr += footer
            errAcc.appendSyntheticFooter(footer)
        } else if clientDisconnected {
            let footer = "\nSidehatch: client disconnected; terminated subprocess group.\n"
            errStr += footer
            errAcc.appendSyntheticFooter(footer)
        }
        outAcc.closeLiveFD()
        errAcc.closeLiveFD()

        let exitCode: Int32
        if timedOut {
            exitCode = 124
        } else if clientDisconnected {
            exitCode = 130
        } else if (status & 0x7f) == 0 {
            exitCode = (status >> 8) & 0xff
        } else {
            exitCode = 128 + (status & 0x7f)
        }
        return AirlockResponse(ok: exitCode == 0, exitCode: exitCode, stdout: outStr, stderr: errStr)
    }

    public static func truncate(_ text: String) -> String {
        guard text.count > maxOutputCharacters else { return text }
        let half = maxOutputCharacters / 2
        let prefix = text.prefix(half)
        let suffix = text.suffix(half)
        return "\(prefix)\n... [Sidehatch truncated \(text.count - maxOutputCharacters) chars] ...\n\(suffix)"
    }

    public static func isTransientGitTransportFailure(stderr: String, exitCode: Int32) -> Bool {
        guard exitCode != 0, exitCode != 2, exitCode != 124, exitCode != 130 else {
            return false
        }
        let lower = stderr.lowercased()
        let permanentMarkers = [
            "repository not found",
            "project not found",
            "permission denied (publickey)",
            "authentication failed",
            "couldn't find remote ref",
            "invalid refspec",
            "does not appear to be a git repository"
        ]
        if permanentMarkers.contains(where: { lower.contains($0) }) {
            return false
        }
        let transientMarkers = [
            "could not read from remote repository",
            "connection reset",
            "connection closed",
            "kex_exchange_identification",
            "connection timed out",
            "operation timed out",
            "broken pipe",
            "early eof",
            "remote end hung up unexpectedly",
            "temporary failure in name resolution"
        ]
        return transientMarkers.contains(where: { lower.contains($0) })
    }

    private static func isPureStructuralDelimiterLine(_ line: String) -> Bool {
        let stripped = line.trimmingCharacters(in: CharacterSet(charactersIn: "{}[], \t"))
        return stripped.isEmpty
    }

    private static func hasDiagnosticSignal(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        let lower = trimmed.lowercased()
        let errorSignals = [
            "error:", "fatal:", "traceback", "exception", "runtimeerror",
            "modulenotfounderror", "permissionerror", "operation not permitted",
            "failed", "failure", "sigbus", "sigsegv", "sigabrt",
            "\"ok\": false", "\"ok\":false", "\"iserror\": true", "\"iserror\":true",
            "\"blocked_stage\"", "\"failed_checks\"", "\"auto_triage\"",
            "code=200", "code=4", "http 4", "http 5", "errno "
        ]
        return errorSignals.contains(where: { lower.contains($0) })
    }

    public static func extractErrorExcerpt(stderr: String, stdout: String, maxChars: Int = 320) -> String? {
        let trimmedErr = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedOut = stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        let source: String
        if trimmedErr.isEmpty {
            source = stdout
        } else if !trimmedOut.isEmpty && !hasDiagnosticSignal(trimmedErr) && hasDiagnosticSignal(trimmedOut) {
            // Many outer-loop watchers (`gongfeng.py mr-wait`, `pb_remote.py`, `devcloud_fleet.py`) emit
            // periodic heartbeat banners on stderr and structured JSON / compiler errors on stdout.
            source = stdout
        } else {
            source = stderr
        }

        let nonEmptyLines = source
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !nonEmptyLines.isEmpty else { return nil }

        let meaningfulLines = nonEmptyLines.filter { !isPureStructuralDelimiterLine($0) }
        let lines = meaningfulLines.isEmpty ? nonEmptyLines : meaningfulLines

        let jsonDiagnosticMarkers = [
            "\"phase\"", "\"error\"", "\"reason\"", "\"message\"", "\"cause\"",
            "\"blocked_stage\"", "\"errors\"", "\"iserror\"", "\"auto_triage\"",
            "\"description\"", "\"detail\""
        ]
        let looksLikeStructuredJSON = nonEmptyLines.first?.hasPrefix("{") == true
            || nonEmptyLines.last?.hasSuffix("}") == true
        if looksLikeStructuredJSON {
            let jsonMatches = lines.filter { ln in
                let lower = ln.lowercased()
                if lower == "\"ok\": false," || lower == "\"ok\": false" || lower == "\"ok\":false," || lower == "\"ok\":false" {
                    return false
                }
                return jsonDiagnosticMarkers.contains(where: { lower.contains($0) })
            }
            if !jsonMatches.isEmpty {
                let picked = Array(jsonMatches.prefix(3))
                let joinedJSON = picked.joined(separator: " | ")
                if joinedJSON.count <= maxChars {
                    return joinedJSON
                }
                return String(joinedJSON.prefix(maxChars - 1)) + "…"
            }
        }

        let headlineMarkers = [
            "fatal:", "error:", "ssh:", "kex_exchange_identification",
            "modulenotfounderror", "runtimeerror", "permissionerror",
            "traceback", "exception", "http ", "connection ", "failed",
            "sigbus", "sigsegv"
        ]
        let tail = Array(lines.suffix(3))
        var selected = tail
        if lines.count > 3 {
            let headCandidate = lines.first { ln in
                let lower = ln.lowercased()
                return headlineMarkers.contains(where: { lower.contains($0) })
            } ?? lines[0]
            if !tail.contains(headCandidate) {
                selected = [headCandidate] + Array(lines.suffix(2))
            }
        }

        let joined = selected.joined(separator: " | ")
        if joined.count <= maxChars {
            return joined
        }
        if selected.count >= 2 {
            let headPrefix = String(selected[0].prefix(max(60, maxChars / 2 - 4)))
            let tailSuffix = String(selected.dropFirst().joined(separator: " | ").suffix(max(60, maxChars - headPrefix.count - 5)))
            let compact = "\(headPrefix) … | \(tailSuffix)"
            if compact.count <= maxChars {
                return compact
            }
        }
        return "…" + String(joined.suffix(maxChars - 1))
    }
}
