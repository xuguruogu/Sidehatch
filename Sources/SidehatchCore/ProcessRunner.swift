import Darwin
import Foundation

public enum ProcessRunner {
    public static let maxAllowedTimeoutSeconds: Double = 7200.0
    private static let maxOutputCharacters = 4 * 1024 * 1024
    private static let maxOutputBytes = 12 * 1024 * 1024

    public struct LiveStreamConfig: Sendable {
        public let stdoutPath: String
        public let stderrPath: String
        public let nudgeFIFOPath: String?

        public init(stdoutPath: String, stderrPath: String, nudgeFIFOPath: String? = nil) {
            self.stdoutPath = stdoutPath
            self.stderrPath = stderrPath
            self.nudgeFIFOPath = nudgeFIFOPath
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

        let envPath = ProcessInfo.processInfo.environment["PATH"] ?? ""
        var urls: [URL] = []
        for seg in envPath.split(separator: ":") {
            let s = String(seg)
            guard !s.isEmpty, !isExcludedShimPath(s) else { continue }
            let u = URL(fileURLWithPath: s, isDirectory: true)
            if !urls.contains(where: { $0.path == u.path }) {
                urls.append(u)
            }
        }
        let standardPaths = [
            "\(home)/.local/bin",
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/Applications/Docker.app/Contents/Resources/bin",
            "/Applications/OrbStack.app/Contents/MacOS/xbin",
            "/usr/bin",
            "/bin",
            "/usr/sbin",
            "/sbin"
        ]
        for rawPath in standardPaths where !isExcludedShimPath(rawPath) {
            let u = URL(fileURLWithPath: rawPath, isDirectory: true)
            if !urls.contains(where: { $0.path == u.path }) {
                urls.append(u)
            }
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

    private final class PipeAccumulator: @unchecked Sendable {
        private let lock = NSLock()
        private var fd: Int32
        private var liveFD: Int32
        private let nudgeFIFOPath: String?
        private var head = Data()
        private var tail = Data()
        private var totalBytes = 0

        init(fd: Int32, livePath: String? = nil, nudgeFIFOPath: String? = nil) {
            self.fd = fd
            self.nudgeFIFOPath = nudgeFIFOPath
            if let lp = livePath {
                self.liveFD = Darwin.open(lp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0o600)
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

        private func nudgeClientIfNeeded() {
            guard let fifo = nudgeFIFOPath else { return }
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
                nudgeClientIfNeeded()
            }
        }

        func drainUntilEOF() {
            var buf = [UInt8](repeating: 0, count: 32768)
            let halfCap = ProcessRunner.maxOutputBytes / 2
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
                    nudgeClientIfNeeded()
                }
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
    /// Supports real-time zero-socket output streaming (`liveStream`), up to `7200s` (2h) monorepo timeouts,
    /// full process-group `SIGTERM` cleanup grace window -> `SIGKILL` sweep, and bounded pipe drain.
    public static func runSubprocess(
        executable: String,
        args: [String],
        cwd: String?,
        env: [String: String],
        timeout: Double,
        liveStream: LiveStreamConfig? = nil,
        watchClientPID: pid_t? = nil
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

        let outAcc = PipeAccumulator(fd: outPipe[0], livePath: liveStream?.stdoutPath, nudgeFIFOPath: liveStream?.nudgeFIFOPath)
        let errAcc = PipeAccumulator(fd: errPipe[0], livePath: liveStream?.stderrPath, nudgeFIFOPath: liveStream?.nudgeFIFOPath)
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
        let procQueue = DispatchQueue(label: "dev.sidehatch.proc.\(childPID)")
        let procSource = DispatchSource.makeProcessSource(identifier: childPID, eventMask: .exit, queue: procQueue)
        procSource.setEventHandler {
            doneSem.signal()
        }
        procSource.resume()

        var status: Int32 = 0
        var reaped = false
        if Darwin.waitpid(childPID, &status, WNOHANG) == childPID {
            reaped = true
            doneSem.signal()
        }

        let clampedTimeout = max(1.0, min(maxAllowedTimeoutSeconds, timeout))
        let deadline = Date().addingTimeInterval(clampedTimeout)
        let selfPID = Darwin.getpid()
        var timedOut = false
        var clientDisconnected = false

        if !reaped {
            while true {
                let remaining = deadline.timeIntervalSinceNow
                if remaining <= 0 {
                    timedOut = true
                    break
                }
                let slice = min(0.5, remaining)
                if doneSem.wait(timeout: .now() + slice) == .success {
                    break
                }
                if let cpid = watchClientPID, cpid > 1, cpid != selfPID {
                    if Darwin.kill(cpid, 0) != 0 && errno == ESRCH {
                        clientDisconnected = true
                        break
                    }
                }
            }
        }

        if !reaped && (timedOut || clientDisconnected) {
            let graceDeadline = Date().addingTimeInterval(2.5)
            if Darwin.kill(-childPID, SIGTERM) != 0 {
                _ = Darwin.kill(childPID, SIGTERM)
            }
            let remainingForLeader = max(0.05, graceDeadline.timeIntervalSinceNow)
            if doneSem.wait(timeout: .now() + remainingForLeader) == .timedOut {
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

    public static func extractErrorExcerpt(stderr: String, stdout: String, maxChars: Int = 240) -> String? {
        let source = !stderr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? stderr : stdout
        let lines = source
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        guard !lines.isEmpty else { return nil }
        let joined = lines.suffix(3).joined(separator: " | ")
        if joined.count <= maxChars {
            return joined
        }
        return "…" + String(joined.suffix(maxChars - 1))
    }
}
