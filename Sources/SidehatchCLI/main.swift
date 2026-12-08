import Darwin
import Foundation
import SidehatchCore

private enum ShimDispatcher {
    static let remoteGitSubcommands: Set<String> = ["fetch", "pull", "push", "ls-remote", "clone"]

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
                    let timeout: Double = scriptPath.hasSuffix("/poll_ci.py") ? 720 : 240
                    let req = AirlockRequest(
                        kind: .exec,
                        cwd: cwd,
                        timeoutSeconds: timeout,
                        exec: ExecRequestPayload(profileId: matched.id, executable: "python3", args: args)
                    )
                    return emitAndReturn(AirlockClient.send(req, layout: layout))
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
                let req = AirlockRequest(
                    kind: .exec,
                    cwd: cwd,
                    timeoutSeconds: 240,
                    exec: ExecRequestPayload(profileId: prof.id, executable: execPath, args: args)
                )
                return emitAndReturn(AirlockClient.send(req, layout: layout))
            }
        }

        execRealBinary(named: invokedName, argv: args, excludingDir: layout.shimsDir.path)
    }
}

private func emitAndReturn(_ resp: AirlockResponse) -> Int32 {
    if !resp.stdout.isEmpty {
        FileHandle.standardOutput.write(Data(resp.stdout.utf8))
    }
    if !resp.stderr.isEmpty {
        FileHandle.standardError.write(Data(resp.stderr.utf8))
    }
    return resp.exitCode
}

private func printUsage() {
    let usage = """
    sidehatch - Zero-socket sandbox client for Sidehatch.app

    USAGE:
      sidehatch ping
      sidehatch status [--json]
      sidehatch git [-C <repo>] <fetch|pull|push|ls-remote|submodule|clone> [args...]
      sidehatch http <profile-id> <METHOD> <path-or-https-url> [--header K:V] [--data BODY] [--output FILE]
      sidehatch exec [--profile <id>] [--timeout <sec>] <executable-or-python3> [args...]
      sidehatch policy propose --reason "<why>" --file <proposal.json>
    """
    print(usage)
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
            // Live ping to verify daemon is actually alive; otherwise return live status from daemon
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
            print("Sidehatch Status: \(manifest.masterActive ? "ACTIVE" : "PAUSED") | Write Valve: \(manifest.writeValve)")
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
        guard !rest.isEmpty else {
            fputs("usage: sidehatch git [-C <repo>] <subcommand> [args...]\n", stderr)
            return 2
        }
        let realGit = ShimDispatcher.resolveRealBinaryPath(named: "git", excludingDir: layout.shimsDir.path)
        return emitAndReturn(GitRelay.execute(rawGitArgs: rest, callerCwd: cwd, realGitPath: realGit, layout: layout))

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
        let resolvedTimeout = timeout ?? (execArgs.contains(where: { $0.hasSuffix("poll_ci.py") }) ? 720.0 : 240.0)
        let req = AirlockRequest(
            kind: .exec,
            cwd: cwd,
            timeoutSeconds: resolvedTimeout,
            exec: ExecRequestPayload(profileId: profileId, executable: executable, args: execArgs)
        )
        return emitAndReturn(AirlockClient.send(req, layout: layout))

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
