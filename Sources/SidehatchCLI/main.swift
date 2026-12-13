import Darwin
import Foundation
import SidehatchCore

private func sendWithLiveTerminalStreaming(_ req: AirlockRequest, layout: AirlockLayout) -> AirlockResponse {
    var streamedReq = req
    streamedReq.streamOutput = true
    return AirlockClient.send(streamedReq, layout: layout) { outChunk, errChunk in
        if !outChunk.isEmpty {
            outChunk.withUnsafeBytes { raw in
                if let base = raw.baseAddress {
                    var off = 0
                    while off < raw.count {
                        let w = Darwin.write(STDOUT_FILENO, base.advanced(by: off), raw.count - off)
                        if w > 0 { off += w } else if w < 0 && errno == EINTR { continue } else { break }
                    }
                }
            }
        }
        if !errChunk.isEmpty {
            errChunk.withUnsafeBytes { raw in
                if let base = raw.baseAddress {
                    var off = 0
                    while off < raw.count {
                        let w = Darwin.write(STDERR_FILENO, base.advanced(by: off), raw.count - off)
                        if w > 0 { off += w } else if w < 0 && errno == EINTR { continue } else { break }
                    }
                }
            }
        }
    }
}

private enum ShimDispatcher {
    static let remoteGitSubcommands: Set<String> = ["fetch", "pull", "push", "ls-remote", "clone"]
    private static let longRunningDockerSubcommands: Set<String> = [
        "build", "test", "pull", "up", "verify", "debug", "migrate-ccache", "tune-vm"
    ]

    static func inferDefaultExecTimeout(scriptOrExecPath: String, args: [String]) -> Double {
        let joined = ([scriptOrExecPath] + args).joined(separator: " ")
        if scriptOrExecPath.hasSuffix("/poll_ci.py") || args.contains(where: { $0.hasSuffix("poll_ci.py") }) {
            for (idx, tok) in args.enumerated() {
                if tok == "--timeout-seconds", idx + 1 < args.count, let inner = Double(args[idx + 1]) {
                    return min(ProcessRunner.maxAllowedTimeoutSeconds, max(720.0, inner + 90.0))
                }
                if tok.hasPrefix("--timeout-seconds="),
                   let inner = Double(tok.dropFirst("--timeout-seconds=".count)) {
                    return min(ProcessRunner.maxAllowedTimeoutSeconds, max(720.0, inner + 90.0))
                }
            }
            return 900.0
        }
        if scriptOrExecPath.hasSuffix("/ci_docker.py") || args.contains(where: { $0.hasSuffix("ci_docker.py") }) {
            if args.contains(where: { longRunningDockerSubcommands.contains($0) }) {
                return 3600.0
            }
            return 300.0
        }
        if joined.contains("pb_local.py") || joined.contains("pb_remote.py") {
            return 3600.0
        }
        return 300.0
    }

    static func resolveRealBinaryPath(named name: String, excludingDir: String) -> String {
        let searchPaths = (ProcessInfo.processInfo.environment["PATH"] ?? "")
            .split(separator: ":")
            .map(String.init)
            + ExecutionEngine.defaultSearchDirectories().map(\.path)

        let excludedCanonical = PathUtils.canonicalPath(excludingDir)
        for dir in searchPaths {
            if PathUtils.canonicalPath(dir) == excludedCanonical { continue }
            let candidate = URL(fileURLWithPath: dir).appendingPathComponent(name).path
            if FileManager.default.isExecutableFile(atPath: candidate) {
                return candidate
            }
        }
        return ExecutionEngine.resolveSystemTool(name)
    }

    static func execRealBinary(named name: String, argv: [String], excludingDir: String) -> Never {
        let target = resolveRealBinaryPath(named: name, excludingDir: excludingDir)
        var cArgs: [UnsafeMutablePointer<CChar>?] = ([target] + argv).map { strdup($0) }
        cArgs.append(nil)
        execv(target, &cArgs)
        fputs("sidehatch shim: failed to exec \(target): \(String(cString: strerror(errno)))\n", stderr)
        exit(127)
    }

    static func detectGitSubcommand(_ args: [String]) -> (subcmd: String?, nextArg: String?) {
        var i = 0
        while i < args.count {
            let tok = args[i]
            if tok == "-C" || tok == "--git-dir" || tok == "--work-tree" || tok == "-c" {
                i += 2
                continue
            }
            if tok.hasPrefix("-C") && tok.count > 2 {
                i += 1
                continue
            }
            if tok.hasPrefix("-") {
                i += 1
                continue
            }
            let next = (i + 1 < args.count) ? args[i + 1] : nil
            return (tok, next)
        }
        return (nil, nil)
    }

    static func loadManifest(layout: AirlockLayout) -> PublicManifest? {
        guard let data = try? Data(contentsOf: layout.manifestURL) else { return nil }
        return try? JSONDecoder().decode(PublicManifest.self, from: data)
    }

    static func handleInvokedAsShim(invokedName: String, args: [String], layout: AirlockLayout) -> Int32 {
        let cwd = FileManager.default.currentDirectoryPath

        if invokedName == "git" {
            let (sub, next) = detectGitSubcommand(args)
            let isRemote = (sub.map { remoteGitSubcommands.contains($0) } ?? false)
                || (sub == "submodule" && (next == "update" || next == "sync"))
            if !isRemote {
                execRealBinary(named: "git", argv: args, excludingDir: layout.shimsDir.path)
            }
            let realGit = resolveRealBinaryPath(named: "git", excludingDir: layout.shimsDir.path)
            return emitAndReturn(GitRelay.execute(rawGitArgs: args, callerCwd: cwd, realGitPath: realGit, layout: layout))
        }

        if invokedName == "python3" || invokedName == "python" {
            if let manifest = loadManifest(layout: layout),
               let scriptPath = ExecutionEngine.extractPythonScriptPath(args: args, cwd: cwd) {
                let matchingProfile = manifest.profiles.first { prof in
                    prof.enabled && prof.kind == .proxiedExec && prof.allowedDirectories.contains {
                        PathUtils.isInsideDirectory(scriptPath, directory: $0)
                    }
                }
                if let matched = matchingProfile {
                    let timeout = inferDefaultExecTimeout(scriptOrExecPath: scriptPath, args: args)
                    let req = AirlockRequest(
                        kind: .exec,
                        cwd: cwd,
                        timeoutSeconds: timeout,
                        streamOutput: true,
                        exec: ExecRequestPayload(profileId: matched.id, executable: "python3", args: args)
                    )
                    return emitAndReturn(sendWithLiveTerminalStreaming(req, layout: layout))
                }
            }
            execRealBinary(named: invokedName, argv: args, excludingDir: layout.shimsDir.path)
        }

        if let manifest = loadManifest(layout: layout) {
            let matched = manifest.profiles.first { prof in
                prof.enabled && prof.kind == .proxiedExec && prof.allowedExecutables.contains {
                    URL(fileURLWithPath: $0).lastPathComponent == invokedName
                }
            }
            if let prof = matched,
               let execPath = prof.allowedExecutables.first(where: { URL(fileURLWithPath: $0).lastPathComponent == invokedName }) {
                let timeout = inferDefaultExecTimeout(scriptOrExecPath: execPath, args: args)
                let req = AirlockRequest(
                    kind: .exec,
                    cwd: cwd,
                    timeoutSeconds: timeout,
                    streamOutput: true,
                    exec: ExecRequestPayload(profileId: prof.id, executable: execPath, args: args)
                )
                return emitAndReturn(sendWithLiveTerminalStreaming(req, layout: layout))
            }
        }

        execRealBinary(named: invokedName, argv: args, excludingDir: layout.shimsDir.path)
    }
}

private func emitAndReturn(_ resp: AirlockResponse) -> Int32 {
    if !resp.streamedLive {
        if !resp.stdout.isEmpty {
            FileHandle.standardOutput.write(Data(resp.stdout.utf8))
        }
        if !resp.stderr.isEmpty {
            FileHandle.standardError.write(Data(resp.stderr.utf8))
        }
    }
    return resp.exitCode
}

private func printUsage() {
    let usage = """
    sidehatch - Zero-socket sandbox client for Sidehatch.app

    USAGE:
      sidehatch ping
      sidehatch status [--json]
      sidehatch git [--timeout <sec>] [-C <repo>] <fetch|pull|push|ls-remote|submodule|clone> [args...]
      sidehatch http <profile-id> <METHOD> <path-or-https-url> [--header K:V] [--data BODY] [--output FILE] [--timeout <sec>]
      sidehatch exec [--profile <id>] [--timeout <sec>] <executable-or-python3> [args...]
      sidehatch policy propose --reason "<why>" --file <proposal.json>
      sidehatch reload [--wait-idle <sec>] [--force] [--json]
      sidehatch self-update [--repo <Sidehatch-dir>] [--skip-tests] [--wait-idle <sec>] [--force]
      sidehatch gc [--max-age-hours <hours>]
    """
    print(usage)
}

private func parsePingPID(_ stdout: String) -> Int32? {
    guard let data = stdout.data(using: .utf8),
          let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        return nil
    }
    if let n = obj["pid"] as? Int32 { return n }
    if let n = obj["pid"] as? Int { return Int32(n) }
    if let n = obj["oldPID"] as? Int32 { return n }
    if let n = obj["oldPID"] as? Int { return Int32(n) }
    return nil
}

private func runReloadCommand(rest: [String], cwd: String, layout: AirlockLayout) -> Int32 {
    var graceSeconds: Double = 30.0
    var waitForIdle = true
    var force = false
    var jsonOut = false

    var i = 0
    while i < rest.count {
        switch rest[i] {
        case "--wait-idle":
            guard i + 1 < rest.count, let s = Double(rest[i + 1]) else {
                fputs("sidehatch reload: --wait-idle requires seconds\n", stderr)
                return 2
            }
            graceSeconds = max(0.0, s)
            waitForIdle = graceSeconds > 0
            i += 2
        case "--no-wait":
            waitForIdle = false
            graceSeconds = 0
            i += 1
        case "--force":
            force = true
            i += 1
        case "--json":
            jsonOut = true
            i += 1
        default:
            fputs("sidehatch reload: unknown option '\(rest[i])'\n", stderr)
            return 2
        }
    }

    let payload = ReloadRequestPayload(waitForIdle: waitForIdle, graceSeconds: graceSeconds, force: force)
    let req = AirlockRequest(
        kind: .reload,
        cwd: cwd,
        timeoutSeconds: max(15.0, graceSeconds + 15.0),
        reload: payload
    )
    let resp = AirlockClient.send(req, layout: layout)
    guard resp.exitCode == 0 else {
        return emitAndReturn(resp)
    }

    let oldPID = parsePingPID(resp.stdout) ?? -1
    let verifyDeadline = Date().addingTimeInterval(12.0)
    var newPID: Int32?

    Thread.sleep(forTimeInterval: 0.35)
    while Date() < verifyDeadline {
        let ping = AirlockClient.send(
            AirlockRequest(kind: .ping, timeoutSeconds: 2.0),
            layout: layout,
            claimTimeoutSeconds: 1.0
        )
        if ping.exitCode == 0, let livePID = parsePingPID(ping.stdout), livePID != oldPID {
            newPID = livePID
            break
        }
        Thread.sleep(forTimeInterval: 0.18)
    }

    guard let verifiedPID = newPID else {
        fputs("sidehatch reload: replacement daemon did not respond within 12s after oldPID=\(oldPID) exited.\n", stderr)
        return AirlockClient.exitDaemonUnavailable
    }

    if jsonOut {
        print("{\"status\":\"reloaded\",\"oldPID\":\(oldPID),\"newPID\":\(verifiedPID)}")
    } else {
        print("Sidehatch daemon hot-reloaded successfully (PID \(oldPID) -> \(verifiedPID)).")
    }
    return 0
}

private func resolveSidehatchSourceRepo(explicitRepo: String?, cwd: String) -> String? {
    let fm = FileManager.default
    var candidates: [String] = []
    if let explicit = explicitRepo, !explicit.isEmpty {
        candidates.append(PathUtils.expandTilde(explicit))
    }
    if let envRepo = ProcessInfo.processInfo.environment["SIDEHATCH_REPO"], !envRepo.isEmpty {
        candidates.append(PathUtils.expandTilde(envRepo))
    }
    candidates.append(cwd)
    candidates.append(PathUtils.expandTilde("~/Documents/cpp/Sidehatch"))

    for cand in candidates {
        let pkgPath = URL(fileURLWithPath: cand, isDirectory: true).appendingPathComponent("Package.swift").path
        let makePath = URL(fileURLWithPath: cand, isDirectory: true).appendingPathComponent("Makefile").path
        if fm.fileExists(atPath: pkgPath),
           fm.fileExists(atPath: makePath),
           let pkgText = try? String(contentsOfFile: pkgPath, encoding: .utf8),
           pkgText.contains("name: \"Sidehatch\"") {
            return cand
        }
    }
    return nil
}

private func runSelfUpdateCommand(rest: [String], cwd: String, layout: AirlockLayout) -> Int32 {
    var explicitRepo: String?
    var skipTests = false
    var waitIdleSec: Double = 30.0
    var force = false

    var i = 0
    while i < rest.count {
        switch rest[i] {
        case "--repo":
            guard i + 1 < rest.count else {
                fputs("sidehatch self-update: --repo requires a directory\n", stderr)
                return 2
            }
            explicitRepo = rest[i + 1]
            i += 2
        case "--skip-tests":
            skipTests = true
            i += 1
        case "--wait-idle":
            guard i + 1 < rest.count, let s = Double(rest[i + 1]) else {
                fputs("sidehatch self-update: --wait-idle requires seconds\n", stderr)
                return 2
            }
            waitIdleSec = max(0.0, s)
            i += 2
        case "--force":
            force = true
            i += 1
        default:
            fputs("sidehatch self-update: unknown option '\(rest[i])'\n", stderr)
            return 2
        }
    }

    guard let repoDir = resolveSidehatchSourceRepo(explicitRepo: explicitRepo, cwd: cwd) else {
        fputs("sidehatch self-update: could not locate Sidehatch repository (pass --repo /path/to/Sidehatch).\n", stderr)
        return 2
    }

    let makeBin = ExecutionEngine.resolveSystemTool("make")
    var buildEnv = ProcessRunner.buildHostEnvironment(envFiles: [])
    let excludedCanonical = PathUtils.canonicalPath(layout.shimsDir.path)
    buildEnv["PATH"] = (buildEnv["PATH"] ?? "")
        .split(separator: ":")
        .map(String.init)
        .filter { PathUtils.canonicalPath($0) != excludedCanonical }
        .joined(separator: ":")

    if !skipTests {
        print("[sidehatch self-update] 1/3 Running unit test suite in \(repoDir) ...")
        let testRes = ProcessRunner.runSubprocess(
            executable: makeBin,
            args: ["-C", repoDir, "test"],
            cwd: repoDir,
            env: buildEnv,
            timeout: 300
        )
        if testRes.exitCode != 0 {
            _ = emitAndReturn(testRes)
            fputs("[sidehatch self-update] Aborting install because unit tests failed.\n", stderr)
            return testRes.exitCode
        }
    }

    print("[sidehatch self-update] 2/3 Building, signing & installing Sidehatch.app + CLI shims ...")
    let installRes = ProcessRunner.runSubprocess(
        executable: makeBin,
        args: ["-C", repoDir, "install"],
        cwd: repoDir,
        env: buildEnv,
        timeout: 300
    )
    if installRes.exitCode != 0 {
        return emitAndReturn(installRes)
    }

    let gc = GitRelay.pruneStaleRelays(layout: layout, maxIdleSeconds: 30 * 86400, removeLegacyUnprefixedNow: true)
    if gc.removedCount > 0 {
        let mib = Double(gc.reclaimedBytes) / (1024.0 * 1024.0)
        print(String(format: "[sidehatch self-update] Reclaimed %d stale git-relay repo(s) (%.1f MiB).", gc.removedCount, mib))
    }

    print("[sidehatch self-update] 3/3 Hot-reloading running Sidehatch.app menu-bar daemon ...")
    var reloadArgs = ["--wait-idle", String(Int(waitIdleSec))]
    if force { reloadArgs.append("--force") }
    return runReloadCommand(rest: reloadArgs, cwd: repoDir, layout: layout)
}

private func runDirectCLI(args: [String], layout: AirlockLayout) -> Int32 {
    guard let subcmd = args.first else {
        printUsage()
        return 0
    }
    if subcmd == "-h" || subcmd == "--help" || subcmd == "help" {
        printUsage()
        return 0
    }

    let rest = Array(args.dropFirst())
    let cwd = FileManager.default.currentDirectoryPath

    switch subcmd {
    case "ping":
        return emitAndReturn(AirlockClient.send(AirlockRequest(kind: .ping, timeoutSeconds: 5), layout: layout))

    case "status", "list":
        if rest.contains("--json"),
           let localData = try? Data(contentsOf: layout.manifestURL),
           let str = String(data: localData, encoding: .utf8) {
            let live = AirlockClient.send(AirlockRequest(kind: .status, timeoutSeconds: 3), layout: layout, claimTimeoutSeconds: 1.5)
            if live.exitCode == 0 {
                return emitAndReturn(live)
            }
            print(str)
            return live.exitCode
        }
        let resp = AirlockClient.send(AirlockRequest(kind: .status, timeoutSeconds: 5), layout: layout)
        if resp.exitCode != 0 {
            return emitAndReturn(resp)
        }
        if rest.contains("--json") {
            return emitAndReturn(resp)
        }
        if let data = resp.stdout.data(using: .utf8),
           let manifest = try? JSONDecoder().decode(PublicManifest.self, from: data) {
            print("Sidehatch Status: \(manifest.masterActive ? "ACTIVE" : "PAUSED") (PID \(manifest.daemonPID)) | Write Valve: \(manifest.writeValve)")
            print("Env Shim Script : source \(manifest.envScriptPath)")
            print("Profiles (\(manifest.profiles.count)):")
            for p in manifest.profiles {
                let state = p.enabled ? (p.allowWrites ? "enabled (rw)" : "enabled (ro)") : "disabled"
                print("  - \(p.id) [\(p.kind.rawValue), \(state)] hosts=\(p.allowedHosts.joined(separator: ","))")
            }
            return 0
        }
        return emitAndReturn(resp)

    case "git":
        var gitArgs = rest
        var timeout = GitRelay.defaultNetworkTimeout
        if gitArgs.first == "--timeout" {
            guard gitArgs.count >= 3, let t = Double(gitArgs[1]) else {
                fputs("usage: sidehatch git [--timeout <sec>] [-C <repo>] <subcommand> [args...]\n", stderr)
                return 2
            }
            timeout = t
            gitArgs.removeFirst(2)
        }
        guard !gitArgs.isEmpty else {
            fputs("usage: sidehatch git [--timeout <sec>] [-C <repo>] <subcommand> [args...]\n", stderr)
            return 2
        }
        let realGit = ShimDispatcher.resolveRealBinaryPath(named: "git", excludingDir: layout.shimsDir.path)
        return emitAndReturn(
            GitRelay.execute(
                rawGitArgs: gitArgs,
                callerCwd: cwd,
                realGitPath: realGit,
                layout: layout,
                timeoutSeconds: timeout
            )
        )

    case "http":
        guard rest.count >= 3 else {
            fputs("usage: sidehatch http <profile-id> <METHOD> <path-or-url> [--header K:V] [--data BODY] [--output FILE]\n", stderr)
            return 2
        }
        let profileId = rest[0]
        let method = rest[1]
        let pathOrURL = rest[2]
        var headers: [String: String] = [:]
        var body: String?
        var output: String?
        var timeout: Double = 180
        var i = 3
        while i < rest.count {
            switch rest[i] {
            case "--header", "-H":
                guard i + 1 < rest.count else { fputs("sidehatch http: --header requires K:V\n", stderr); return 2 }
                let parts = rest[i + 1].split(separator: ":", maxSplits: 1).map(String.init)
                if parts.count == 2 {
                    headers[parts[0].trimmingCharacters(in: .whitespaces)] = parts[1].trimmingCharacters(in: .whitespaces)
                }
                i += 2
            case "--data", "-d":
                guard i + 1 < rest.count else { fputs("sidehatch http: --data requires value\n", stderr); return 2 }
                body = rest[i + 1]
                i += 2
            case "--output", "-o":
                guard i + 1 < rest.count else { fputs("sidehatch http: --output requires path\n", stderr); return 2 }
                output = rest[i + 1]
                i += 2
            case "--timeout":
                guard i + 1 < rest.count, let t = Double(rest[i + 1]) else { fputs("sidehatch http: invalid --timeout\n", stderr); return 2 }
                timeout = t
                i += 2
            default:
                fputs("sidehatch http: unknown option '\(rest[i])'\n", stderr)
                return 2
            }
        }
        let payload = HTTPRequestPayload(profileId: profileId, method: method, pathOrURL: pathOrURL, headers: headers, body: body, outputPath: output)
        let req = AirlockRequest(kind: .http, cwd: cwd, timeoutSeconds: timeout, http: payload)
        return emitAndReturn(AirlockClient.send(req, layout: layout))

    case "exec", "run":
        var profileId: String?
        var timeout: Double?
        var i = 0
        while i < rest.count {
            if rest[i] == "--profile", i + 1 < rest.count {
                profileId = rest[i + 1]
                i += 2
            } else if rest[i] == "--timeout", i + 1 < rest.count, let t = Double(rest[i + 1]) {
                timeout = t
                i += 2
            } else if rest[i] == "--" {
                i += 1
                break
            } else {
                break
            }
        }
        guard i < rest.count else {
            fputs("usage: sidehatch exec [--profile <id>] [--timeout <sec>] <executable> [args...]\n", stderr)
            return 2
        }
        let executable = rest[i]
        let execArgs = Array(rest[(i + 1)...])
        let resolvedTimeout = timeout ?? ShimDispatcher.inferDefaultExecTimeout(scriptOrExecPath: executable, args: execArgs)
        let req = AirlockRequest(
            kind: .exec,
            cwd: cwd,
            timeoutSeconds: resolvedTimeout,
            streamOutput: true,
            exec: ExecRequestPayload(profileId: profileId, executable: executable, args: execArgs)
        )
        return emitAndReturn(sendWithLiveTerminalStreaming(req, layout: layout))

    case "policy":
        guard rest.first == "propose" else {
            fputs("usage: sidehatch policy propose --reason \"...\" --file <proposal.json>\n", stderr)
            return 2
        }
        var reason = ""
        var filePath: String?
        var i = 1
        while i < rest.count {
            switch rest[i] {
            case "--reason":
                if i + 1 < rest.count { reason = rest[i + 1]; i += 2 } else { i += 1 }
            case "--file":
                if i + 1 < rest.count { filePath = rest[i + 1]; i += 2 } else { i += 1 }
            case "--wait":
                i += 1
            default:
                i += 1
            }
        }
        guard let path = filePath else {
            fputs("sidehatch policy propose: --file <proposal.json> is required\n", stderr)
            return 2
        }
        let expanded = PathUtils.expandTilde(path)
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: expanded)) else {
            fputs("sidehatch policy propose: cannot read \(expanded)\n", stderr)
            return 2
        }
        var proposal: PolicyProposal
        if let decoded = try? JSONDecoder().decode(PolicyProposal.self, from: data) {
            proposal = decoded
        } else if let profiles = try? JSONDecoder().decode([CapabilityProfile].self, from: data) {
            proposal = PolicyProposal(reason: reason.isEmpty ? "Agent capability proposal" : reason, cwd: cwd, profiles: profiles)
        } else if let single = try? JSONDecoder().decode(CapabilityProfile.self, from: data) {
            proposal = PolicyProposal(reason: reason.isEmpty ? "Agent capability proposal" : reason, cwd: cwd, profiles: [single])
        } else {
            fputs("sidehatch policy propose: invalid JSON schema in \(expanded)\n", stderr)
            return 2
        }
        if !reason.isEmpty { proposal.reason = reason }
        if proposal.cwd == nil { proposal.cwd = cwd }

        let req = AirlockRequest(kind: .propose, cwd: cwd, timeoutSeconds: 300, proposal: proposal)
        return emitAndReturn(AirlockClient.send(req, layout: layout))

    case "reload", "restart":
        return runReloadCommand(rest: rest, cwd: cwd, layout: layout)

    case "self-update":
        return runSelfUpdateCommand(rest: rest, cwd: cwd, layout: layout)

    case "gc":
        var maxAgeHours: Double = 720.0
        var i = 0
        while i < rest.count {
            if rest[i] == "--max-age-hours", i + 1 < rest.count, let h = Double(rest[i + 1]) {
                maxAgeHours = max(0.0, h)
                i += 2
            } else {
                fputs("sidehatch gc: unknown option '\(rest[i])'\n", stderr)
                return 2
            }
        }
        let res = GitRelay.pruneStaleRelays(
            layout: layout,
            maxIdleSeconds: maxAgeHours * 3600.0,
            removeLegacyUnprefixedNow: true
        )
        let mib = Double(res.reclaimedBytes) / (1024.0 * 1024.0)
        print(String(format: "Removed %d stale git-relay repo(s), reclaimed %.2f MiB.", res.removedCount, mib))
        return 0

    default:
        fputs("sidehatch: unknown subcommand '\(subcmd)'\n", stderr)
        printUsage()
        return 2
    }
}

let layout = AirlockLayout()
let invokedName = URL(fileURLWithPath: CommandLine.arguments[0]).lastPathComponent
let cliArgs = Array(CommandLine.arguments.dropFirst())

if invokedName != "sidehatch" && invokedName != "SidehatchCLI" {
    exit(ShimDispatcher.handleInvokedAsShim(invokedName: invokedName, args: cliArgs, layout: layout))
} else {
    exit(runDirectCLI(args: cliArgs, layout: layout))
}
