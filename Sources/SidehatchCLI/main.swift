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

    static func inferDefaultExecTimeout(scriptOrExecPath: String, args: [String]) -> Double {
        ProcessRunner.inferDefaultExecTimeout(scriptOrExecPath: scriptOrExecPath, args: args)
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
      sidehatch awake [status|on|off|toggle] [--minutes <M>|--hours <H>|--seconds <S>] [--display|--system-only] [--auto-tasks on|off] [--json]
      sidehatch git [--timeout <sec>] [-C <repo>] <fetch|pull|push|ls-remote|submodule|clone> [args...]
      sidehatch http <profile-id> <METHOD> <path-or-https-url> [--header K:V] [--data BODY] [--output FILE] [--timeout <sec>]
      sidehatch exec [--profile <id>] [--timeout <sec>] <executable-or-python3> [args...]
      sidehatch bg start [--id <job_id>] [--profile <id>] [--timeout <sec>] [--step "<label>=<exec> <args...>"] [<executable> <args...>]
      sidehatch bg resume <job_id> [--from-step <N|label>] [--json]
      sidehatch bg status <job_id> [--tail-lines <N>] [--json]
      sidehatch bg wait <job_id> [--timeout <sec>] [--tail-lines <N>] [--json]
      sidehatch bg list [--json]
      sidehatch bg cancel <job_id> [--tail-lines <N>] [--json]
      sidehatch wait [--mode all|any] [--fail-fast] [--timeout <sec>] [--heartbeat <sec>] [--tail-lines <N>] [--json] --cmd "<label>=<cmd>" [--cmd ...]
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

/// POSIX-style quote/escape tokenizer for `sidehatch bg start --step "<label>=<executable> <arg1> ..."`
/// so multi-step detached pipelines can be declared cleanly without invoking `/bin/sh` or bypassing `CapabilityProfile`.
private func tokenizeCommandWords(_ input: String) throws -> [String] {
    var tokens: [String] = []
    var current = ""
    var inToken = false
    var inSingle = false
    var inDouble = false
    var escaped = false
    var tokenWasQuoted = false
    let home = PathUtils.realUserHome()

    func flushToken() {
        guard inToken else { return }
        if !tokenWasQuoted && (current == "~" || current.hasPrefix("~/")) {
            current = PathUtils.expandTilde(current, homeDir: home)
        }
        tokens.append(current)
        current = ""
        inToken = false
        tokenWasQuoted = false
    }

    for ch in input {
        if escaped {
            current.append(ch)
            escaped = false
            inToken = true
            continue
        }
        if inSingle {
            if ch == "'" {
                inSingle = false
            } else {
                current.append(ch)
            }
            continue
        }
        if inDouble {
            if ch == "\"" {
                inDouble = false
            } else if ch == "\\" {
                escaped = true
            } else {
                current.append(ch)
            }
            continue
        }
        if ch == "\\" {
            escaped = true
            inToken = true
            continue
        }
        if ch == "'" {
            inSingle = true
            inToken = true
            tokenWasQuoted = true
            continue
        }
        if ch == "\"" {
            inDouble = true
            inToken = true
            tokenWasQuoted = true
            continue
        }
        if ch.isWhitespace {
            flushToken()
            continue
        }
        inToken = true
        current.append(ch)
    }

    if escaped || inSingle || inDouble {
        throw NSError(domain: "SidehatchCLI", code: 2, userInfo: [NSLocalizedDescriptionKey: "unterminated quote or escape in --step specification"])
    }
    flushToken()
    return tokens
}

private func formatDetachedJobSummary(_ stdout: String, jsonOut: Bool) {
    if jsonOut {
        FileHandle.standardOutput.write(Data(stdout.utf8))
        return
    }
    guard let data = stdout.data(using: .utf8),
          let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        FileHandle.standardOutput.write(Data(stdout.utf8))
        return
    }
    if let jobs = obj["jobs"] as? [[String: Any]] {
        let activeCount = obj["active_count"] as? Int ?? 0
        print("Detached Background Jobs (active: \(activeCount), total: \(jobs.count)):")
        if jobs.isEmpty {
            print("  (none)")
            return
        }
        for j in jobs {
            let jid = j["job_id"] as? String ?? "?"
            let st = j["state"] as? String ?? "?"
            let cur = j["current_step"] as? Int ?? 1
            let tot = j["total_steps"] as? Int ?? 1
            let el = j["elapsed_sec"] as? Double ?? 0
            let logFile = j["log_file"] as? String ?? ""
            print(String(format: "  - %-28s [%-9s] step=%d/%d elapsed=%.1fs log=%@", (jid as NSString).utf8String!, (st as NSString).utf8String!, cur, tot, el, logFile))
        }
        return
    }

    let jid = obj["job_id"] as? String ?? "?"
    let st = obj["state"] as? String ?? "?"
    let cur = obj["current_step"] as? Int ?? 1
    let tot = obj["total_steps"] as? Int ?? 1
    let el = obj["elapsed_sec"] as? Double ?? 0
    let logFile = obj["log_file"] as? String ?? ""
    let waitExp = (obj["wait_expired"] as? Bool) ?? false
    let expNote = waitExp ? " (wait window elapsed; job continues running in Sidehatch.app)" : ""
    print(String(format: "[sidehatch bg] job=%@ state=%@%@ step=%d/%d elapsed=%.1fs log=%@", jid, st, expNote, cur, tot, el, logFile))
    if let steps = obj["steps"] as? [[String: Any]] {
        for s in steps {
            let idx = (s["index"] as? Int ?? 0) + 1
            let lbl = s["label"] as? String ?? "step-\(idx)"
            let sst = s["state"] as? String ?? "?"
            let summ = s["summary"] as? String ?? ""
            let ecPart = (s["exit_code"] as? Int).map { " exit=\($0)" } ?? ""
            print("  [\(idx)/\(tot) \(lbl)] \(sst)\(ecPart) — \(summ)")
        }
    }
    if let err = obj["error_excerpt"] as? String, !err.isEmpty {
        print("  error: \(err)")
    }
    if let tail = obj["log_tail"] as? String, !tail.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        print("--- log tail ---")
        print(tail)
    }
}

private func runBgCommand(defaultAction: String?, rest: [String], cwd: String, layout: AirlockLayout) -> Int32 {
    var args = rest
    let actionStr: String
    if let preset = defaultAction {
        actionStr = preset
    } else {
        guard let first = args.first else {
            fputs("usage: sidehatch bg <start|resume|status|wait|list|cancel> [options]\n", stderr)
            return 2
        }
        if first == "-h" || first == "--help" {
            printUsage()
            return 0
        }
        actionStr = first
        args.removeFirst()
    }

    switch actionStr {
    case "start", "submit", "run":
        var jobId: String?
        var profileId: String?
        var stepTimeout: Double?
        var jsonOut = false
        var explicitStepStrings: [String] = []
        var i = 0
        while i < args.count {
            switch args[i] {
            case "--id", "--job-id":
                guard i + 1 < args.count else { fputs("sidehatch bg start: --id requires value\n", stderr); return 2 }
                jobId = args[i + 1]
                i += 2
            case "--profile":
                guard i + 1 < args.count else { fputs("sidehatch bg start: --profile requires id\n", stderr); return 2 }
                profileId = args[i + 1]
                i += 2
            case "--timeout":
                guard i + 1 < args.count, let t = Double(args[i + 1]), t > 0 else {
                    fputs("sidehatch bg start: --timeout requires positive seconds\n", stderr)
                    return 2
                }
                stepTimeout = t
                i += 2
            case "--step":
                guard i + 1 < args.count else { fputs("sidehatch bg start: --step requires \"[label=]<exec> <args...>\"\n", stderr); return 2 }
                explicitStepStrings.append(args[i + 1])
                i += 2
            case "--json":
                jsonOut = true
                i += 1
            case "-h", "--help":
                print("""
                usage: sidehatch bg start [--id <job_id>] [--profile <id>] [--timeout <sec>] [--json] <executable> [args...]
                   or: sidehatch bg start [--id <job_id>] [--timeout <sec>] [--json] --step "<label>=<exec> <args...>" [--step "..."]

                Starts a daemon-owned detached background job inside Sidehatch.app (with macOS anti-sleep assertion
                and zero client-disconnect kill, surviving AI agent single-turn step limits and client reconnects).
                """)
                return 0
            case "--":
                i += 1
                gotoPositional: do {}
                break
            default:
                if args[i].hasPrefix("-") && explicitStepStrings.isEmpty {
                    fputs("sidehatch bg start: unknown option '\(args[i])' (use `--` before executable if needed)\n", stderr)
                    return 2
                }
                break
            }
            if i > 0 && args[i - 1] == "--" { break }
            if i < args.count && !args[i].hasPrefix("-") { break }
        }

        var stepSpecs: [DetachedJobStepSpec] = []
        for (idx, rawStep) in explicitStepStrings.enumerated() {
            let parsed = parseLabeledWaitSpec(rawStep, fallbackIndex: idx + 1)
            do {
                let words = try tokenizeCommandWords(parsed.command)
                guard let bin = words.first else {
                    fputs("sidehatch bg start: empty --step command\n", stderr)
                    return 2
                }
                stepSpecs.append(
                    DetachedJobStepSpec(
                        label: parsed.label,
                        exec: ExecRequestPayload(profileId: profileId, executable: bin, args: Array(words.dropFirst())),
                        timeoutSeconds: stepTimeout
                    )
                )
            } catch {
                fputs("sidehatch bg start: \(error.localizedDescription)\n", stderr)
                return 2
            }
        }

        if i < args.count {
            let pos = Array(args[i...])
            if let bin = pos.first {
                stepSpecs.append(
                    DetachedJobStepSpec(
                        label: "step-\(stepSpecs.count + 1)",
                        exec: ExecRequestPayload(profileId: profileId, executable: bin, args: Array(pos.dropFirst())),
                        timeoutSeconds: stepTimeout
                    )
                )
            }
        }

        guard !stepSpecs.isEmpty else {
            fputs("sidehatch bg start: specify <executable> [args...] or one or more --step \"<label>=<exec> <args...>\"\n", stderr)
            return 2
        }

        let payload = DetachedJobRequestPayload(action: .start, jobId: jobId, steps: stepSpecs)
        let resp = AirlockClient.send(AirlockRequest(kind: .bg, cwd: cwd, timeoutSeconds: 60, bg: payload), layout: layout)
        if !resp.stderr.isEmpty {
            FileHandle.standardError.write(Data(resp.stderr.utf8))
        }
        if !resp.stdout.isEmpty {
            formatDetachedJobSummary(resp.stdout, jsonOut: jsonOut)
        }
        return resp.exitCode

    case "resume", "continue":
        var jobId: String?
        var fromStep: String?
        var jsonOut = false
        var i = 0
        while i < args.count {
            switch args[i] {
            case "--id", "--job-id":
                guard i + 1 < args.count else { fputs("sidehatch bg resume: --id requires job_id\n", stderr); return 2 }
                jobId = args[i + 1]; i += 2
            case "--from-step", "--from":
                guard i + 1 < args.count else { fputs("sidehatch bg resume: --from-step requires 1-based step index or label\n", stderr); return 2 }
                fromStep = args[i + 1]; i += 2
            case "--json":
                jsonOut = true; i += 1
            case "-h", "--help":
                print("usage: sidehatch bg resume <job_id> [--from-step <1-based-index-or-label>] [--json]")
                return 0
            default:
                if !args[i].hasPrefix("-") && jobId == nil {
                    jobId = args[i]; i += 1
                } else {
                    fputs("sidehatch bg resume: unknown option '\(args[i])'\n", stderr); return 2
                }
            }
        }
        guard let id = jobId else {
            fputs("usage: sidehatch bg resume <job_id> [--from-step <N|label>] [--json]\n", stderr)
            return 2
        }
        let payload = DetachedJobRequestPayload(action: .resume, jobId: id, fromStep: fromStep)
        let resp = AirlockClient.send(AirlockRequest(kind: .bg, cwd: cwd, timeoutSeconds: 30, bg: payload), layout: layout)
        if !resp.stderr.isEmpty { FileHandle.standardError.write(Data(resp.stderr.utf8)) }
        if !resp.stdout.isEmpty { formatDetachedJobSummary(resp.stdout, jsonOut: jsonOut) }
        return resp.exitCode

    case "status":
        var jobId: String?
        var tailLines: Int = 40
        var jsonOut = false
        var i = 0
        while i < args.count {
            switch args[i] {
            case "--id", "--job-id":
                guard i + 1 < args.count else { fputs("sidehatch bg status: --id requires job_id\n", stderr); return 2 }
                jobId = args[i + 1]; i += 2
            case "--tail-lines":
                guard i + 1 < args.count, let n = Int(args[i + 1]), n >= 0 else {
                    fputs("sidehatch bg status: --tail-lines requires non-negative integer\n", stderr); return 2
                }
                tailLines = n; i += 2
            case "--json":
                jsonOut = true; i += 1
            default:
                if !args[i].hasPrefix("-") && jobId == nil {
                    jobId = args[i]; i += 1
                } else {
                    fputs("sidehatch bg status: unknown option '\(args[i])'\n", stderr); return 2
                }
            }
        }
        guard let id = jobId else {
            fputs("usage: sidehatch bg status <job_id> [--tail-lines <N>] [--json]\n", stderr)
            return 2
        }
        let payload = DetachedJobRequestPayload(action: .status, jobId: id, tailLines: tailLines)
        let resp = AirlockClient.send(AirlockRequest(kind: .bg, cwd: cwd, timeoutSeconds: 15, bg: payload), layout: layout)
        if !resp.stderr.isEmpty { FileHandle.standardError.write(Data(resp.stderr.utf8)) }
        if !resp.stdout.isEmpty { formatDetachedJobSummary(resp.stdout, jsonOut: jsonOut) }
        return resp.exitCode

    case "wait":
        var jobId: String?
        var waitTimeout: Double = 3600.0
        var tailLines: Int = 50
        var jsonOut = false
        var i = 0
        while i < args.count {
            switch args[i] {
            case "--id", "--job-id":
                guard i + 1 < args.count else { fputs("sidehatch bg wait: --id requires job_id\n", stderr); return 2 }
                jobId = args[i + 1]; i += 2
            case "--timeout":
                guard i + 1 < args.count, let t = Double(args[i + 1]), t > 0 else {
                    fputs("sidehatch bg wait: --timeout requires positive seconds\n", stderr); return 2
                }
                waitTimeout = min(ProcessRunner.maxAllowedTimeoutSeconds, t); i += 2
            case "--tail-lines":
                guard i + 1 < args.count, let n = Int(args[i + 1]), n >= 0 else {
                    fputs("sidehatch bg wait: --tail-lines requires non-negative integer\n", stderr); return 2
                }
                tailLines = n; i += 2
            case "--json":
                jsonOut = true; i += 1
            default:
                if !args[i].hasPrefix("-") && jobId == nil {
                    jobId = args[i]; i += 1
                } else {
                    fputs("sidehatch bg wait: unknown option '\(args[i])'\n", stderr); return 2
                }
            }
        }
        guard let id = jobId else {
            fputs("usage: sidehatch bg wait <job_id> [--timeout <sec>] [--tail-lines <N>] [--json]\n", stderr)
            return 2
        }
        let payload = DetachedJobRequestPayload(action: .wait, jobId: id, waitTimeoutSeconds: waitTimeout, tailLines: tailLines)
        let resp = AirlockClient.send(
            AirlockRequest(kind: .bg, cwd: cwd, timeoutSeconds: waitTimeout + 15.0, bg: payload),
            layout: layout
        )
        if !resp.stderr.isEmpty { FileHandle.standardError.write(Data(resp.stderr.utf8)) }
        if !resp.stdout.isEmpty { formatDetachedJobSummary(resp.stdout, jsonOut: jsonOut) }
        return resp.exitCode

    case "list", "ls":
        let jsonOut = args.contains("--json")
        let payload = DetachedJobRequestPayload(action: .list)
        let resp = AirlockClient.send(AirlockRequest(kind: .bg, cwd: cwd, timeoutSeconds: 15, bg: payload), layout: layout)
        if !resp.stderr.isEmpty { FileHandle.standardError.write(Data(resp.stderr.utf8)) }
        if !resp.stdout.isEmpty { formatDetachedJobSummary(resp.stdout, jsonOut: jsonOut) }
        return resp.exitCode

    case "cancel", "kill", "stop":
        var jobId: String?
        var tailLines: Int = 30
        var jsonOut = false
        var i = 0
        while i < args.count {
            switch args[i] {
            case "--id", "--job-id":
                guard i + 1 < args.count else { fputs("sidehatch bg cancel: --id requires job_id\n", stderr); return 2 }
                jobId = args[i + 1]; i += 2
            case "--tail-lines":
                guard i + 1 < args.count, let n = Int(args[i + 1]), n >= 0 else {
                    fputs("sidehatch bg cancel: --tail-lines requires non-negative integer\n", stderr); return 2
                }
                tailLines = n; i += 2
            case "--json":
                jsonOut = true; i += 1
            default:
                if !args[i].hasPrefix("-") && jobId == nil {
                    jobId = args[i]; i += 1
                } else {
                    fputs("sidehatch bg cancel: unknown option '\(args[i])'\n", stderr); return 2
                }
            }
        }
        guard let id = jobId else {
            fputs("usage: sidehatch bg cancel <job_id> [--tail-lines <N>] [--json]\n", stderr)
            return 2
        }
        let payload = DetachedJobRequestPayload(action: .cancel, jobId: id, tailLines: tailLines)
        let resp = AirlockClient.send(AirlockRequest(kind: .bg, cwd: cwd, timeoutSeconds: 20, bg: payload), layout: layout)
        if !resp.stderr.isEmpty { FileHandle.standardError.write(Data(resp.stderr.utf8)) }
        if !resp.stdout.isEmpty { formatDetachedJobSummary(resp.stdout, jsonOut: jsonOut) }
        return resp.exitCode

    default:
        fputs("sidehatch bg: unknown action '\(actionStr)' (expected start|resume|status|wait|list|cancel)\n", stderr)
        return 2
    }
}

private func formatAwakeSummary(_ stdout: String, jsonOut: Bool) {
    if jsonOut {
        FileHandle.standardOutput.write(Data(stdout.utf8))
        return
    }
    guard let data = stdout.data(using: .utf8),
          let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        FileHandle.standardOutput.write(Data(stdout.utf8))
        return
    }
    let mode = obj["keep_awake"] as? String ?? "off"
    let dispOpt = (obj["prevent_display_sleep"] as? Bool) ?? true
    let autoTasks = (obj["prevent_sleep_during_tasks"] as? Bool) ?? true
    let sysHeld = (obj["system_sleep_assertion_held"] as? Bool) ?? false
    let dispHeld = (obj["display_sleep_assertion_held"] as? Bool) ?? false
    let activeBg = obj["active_background_jobs"] as? Int ?? 0
    let scope = dispOpt ? "System + Display" : "System Only"
    print("Keep Mac Awake (Caffeine): \(mode) [scope: \(scope) | auto-on-tasks: \(autoTasks ? "on" : "off")]")
    print("Active IOKit Assertions  : system=\(sysHeld ? "HELD" : "idle") | display=\(dispHeld ? "HELD" : "idle") | detached_jobs=\(activeBg)")
}

private func runAwakeCommand(rest: [String], cwd: String, layout: AirlockLayout) -> Int32 {
    var args = rest
    var action: AwakeAction = .status
    if let first = args.first, !first.hasPrefix("-") {
        switch first.lowercased() {
        case "status", "show", "info":
            action = .status
            args.removeFirst()
        case "on", "enable", "start", "indefinite":
            action = .on
            args.removeFirst()
        case "off", "disable", "stop", "auto":
            action = .off
            args.removeFirst()
        case "toggle":
            action = .toggle
            args.removeFirst()
        default:
            fputs("sidehatch awake: unknown action '\(first)' (expected status|on|off|toggle)\n", stderr)
            return 2
        }
    }

    var durationSeconds: Double?
    var preventDisplay: Bool?
    var preventDuringTasks: Bool?
    var jsonOut = false
    var i = 0
    while i < args.count {
        switch args[i] {
        case "-m", "--minutes":
            guard i + 1 < args.count, let m = Double(args[i + 1]), m > 0 else {
                fputs("sidehatch awake: --minutes requires positive number\n", stderr); return 2
            }
            durationSeconds = m * 60.0
            i += 2
        case "--hours":
            guard i + 1 < args.count, let h = Double(args[i + 1]), h > 0 else {
                fputs("sidehatch awake: --hours requires positive number\n", stderr); return 2
            }
            durationSeconds = h * 3600.0
            i += 2
        case "-s", "--seconds", "--for":
            guard i + 1 < args.count, let s = Double(args[i + 1]), s > 0 else {
                fputs("sidehatch awake: --seconds requires positive number\n", stderr); return 2
            }
            durationSeconds = s
            i += 2
        case "--display":
            preventDisplay = true
            i += 1
        case "--system-only", "--no-display":
            preventDisplay = false
            i += 1
        case "--auto-tasks":
            guard i + 1 < args.count else {
                fputs("sidehatch awake: --auto-tasks requires on|off\n", stderr); return 2
            }
            let v = args[i + 1].lowercased()
            if v == "on" || v == "true" || v == "1" {
                preventDuringTasks = true
            } else if v == "off" || v == "false" || v == "0" {
                preventDuringTasks = false
            } else {
                fputs("sidehatch awake: --auto-tasks expects on|off\n", stderr); return 2
            }
            i += 2
        case "--json":
            jsonOut = true
            i += 1
        case "-h", "--help":
            print("""
            usage: sidehatch awake [status|on|off|toggle] [options]
               (alias: sidehatch caffeine)

            Built-in Keep Mac Awake (Caffeine replacement) managed directly by Sidehatch.app via IOKit power assertions.

            EXAMPLES:
              sidehatch awake status
              sidehatch awake on                        # Keep Mac & Display awake indefinitely
              sidehatch awake on --minutes 30           # Keep Mac awake for 30 minutes
              sidehatch awake on --hours 2 --system-only
              sidehatch awake toggle                    # Toggle indefinite Keep-Awake on/off (same as ⌘-Click menu bar)
              sidehatch awake off                       # Return to Auto-Only (prevents sleep only while tasks run)
            """)
            return 0
        default:
            fputs("sidehatch awake: unknown option '\(args[i])'\n", stderr)
            return 2
        }
    }

    if durationSeconds != nil && action == .status {
        action = .on
    }

    let payload = AwakeRequestPayload(
        action: action,
        durationSeconds: durationSeconds,
        preventDisplaySleep: preventDisplay,
        preventSleepDuringTasks: preventDuringTasks
    )
    let resp = AirlockClient.send(AirlockRequest(kind: .awake, cwd: cwd, timeoutSeconds: 10, awake: payload), layout: layout)
    if !resp.stderr.isEmpty {
        FileHandle.standardError.write(Data(resp.stderr.utf8))
    }
    if !resp.stdout.isEmpty {
        formatAwakeSummary(resp.stdout, jsonOut: jsonOut)
    }
    return resp.exitCode
}

private final class WaitJobSlot: @unchecked Sendable {
    let index: Int
    let label: String
    let command: String
    let logPath: String
    let startedAt: Date
    var pid: pid_t = 0
    var source: DispatchSourceProcess?
    var finished: Bool = false
    var killedBySupervisor: Bool = false
    var exitCode: Int32 = -1
    var finishedAt: Date?

    init(index: Int, label: String, command: String, logPath: String, startedAt: Date) {
        self.index = index
        self.label = label
        self.command = command
        self.logPath = logPath
        self.startedAt = startedAt
    }
}

private func parseLabeledWaitSpec(_ raw: String, fallbackIndex: Int) -> (label: String, command: String) {
    if let eq = raw.firstIndex(of: "=") {
        let prefix = String(raw[..<eq]).trimmingCharacters(in: .whitespaces)
        let cmd = String(raw[raw.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
        let isValidLabel = !prefix.isEmpty && !cmd.isEmpty && prefix.unicodeScalars.allSatisfy { sc in
            CharacterSet.alphanumerics.contains(sc) || sc == "." || sc == "_" || sc == "-"
        }
        if isValidLabel {
            return (prefix, cmd)
        }
    }
    return ("job-\(fallbackIndex)", raw)
}

private func tailLinesFromFile(_ path: String, maxLines: Int) -> String {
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

/// Event-driven outer-loop supervisor (`sidehatch wait`) that monitors 1..N long-running tasks
/// (builds, P6N rollouts, BK-CI polls, bare-metal handoffs) concurrently inside ONE background process
/// using kernel `kqueue` process exit notifications (`0` polling wakeups, buffered per-job logs).
private func runWaitCommand(rest: [String], cwd: String, layout: AirlockLayout) -> Int32 {
    var mode = "all" // "all" or "any"
    var failFast = false
    var timeoutSec: Double = 7200.0
    var heartbeatSec: Double = 180.0
    var tailLines: Int = 40
    var jsonOut = false
    var quietEvents = false
    var rawSpecs: [String] = []

    var i = 0
    while i < rest.count {
        switch rest[i] {
        case "--mode":
            guard i + 1 < rest.count, ["all", "any"].contains(rest[i + 1]) else {
                fputs("sidehatch wait: --mode requires 'all' or 'any'\n", stderr)
                return 2
            }
            mode = rest[i + 1]
            i += 2
        case "--any":
            mode = "any"
            i += 1
        case "--all":
            mode = "all"
            i += 1
        case "--fail-fast":
            failFast = true
            i += 1
        case "--timeout":
            guard i + 1 < rest.count, let t = Double(rest[i + 1]), t > 0 else {
                fputs("sidehatch wait: --timeout requires positive seconds\n", stderr)
                return 2
            }
            timeoutSec = min(14400.0, t)
            i += 2
        case "--heartbeat":
            guard i + 1 < rest.count, let h = Double(rest[i + 1]), h >= 0 else {
                fputs("sidehatch wait: --heartbeat requires non-negative seconds (0 to disable)\n", stderr)
                return 2
            }
            heartbeatSec = h
            i += 2
        case "--tail-lines":
            guard i + 1 < rest.count, let n = Int(rest[i + 1]), n >= 0 else {
                fputs("sidehatch wait: --tail-lines requires non-negative integer\n", stderr)
                return 2
            }
            tailLines = n
            i += 2
        case "--json":
            jsonOut = true
            i += 1
        case "--quiet", "-q":
            quietEvents = true
            i += 1
        case "--cmd", "-c":
            guard i + 1 < rest.count else {
                fputs("sidehatch wait: --cmd requires '<label>=<command>' or '<command>'\n", stderr)
                return 2
            }
            rawSpecs.append(rest[i + 1])
            i += 2
        case "--":
            let rem = Array(rest[(i + 1)...])
            if !rem.isEmpty {
                rawSpecs.append(rem.joined(separator: " "))
            }
            i = rest.count
        case "-h", "--help":
            print("""
            usage: sidehatch wait [options] --cmd "<label>=<command>" [--cmd ...]

            Runs 1..N long-blocking watchers concurrently inside a single quiet outer process
            (event-driven via macOS kqueue EVFILT_PROC, buffering noisy logs to /tmp) so AI agents
            only track ONE background command instead of round-robin polling.

            OPTIONS:
              --cmd, -c "<label>=<cmd>"  Task command to supervise (repeatable)
              --mode <all|any>           Wait for all tasks (default) or return on first finished task
              --fail-fast                In --mode all, abort remaining tasks immediately if any task exits non-zero
              --timeout <sec>            Overall outer timeout in seconds (default: 7200, max: 14400)
              --heartbeat <sec>          Single-line stderr heartbeat interval (default: 180; 0 = silent)
              --tail-lines <N>           Log tail lines per task in final report (default: 40; failures show >= 100)
              --quiet, -q                Suppress intermediate stderr progress lines; emit final summary only
              --json                     Emit structured JSON final report to stdout
            """)
            return 0
        default:
            fputs("sidehatch wait: unknown option '\(rest[i])' (pass --cmd \"label=command\")\n", stderr)
            return 2
        }
    }

    guard !rawSpecs.isEmpty else {
        fputs("sidehatch wait: provide at least one --cmd \"<label>=<command>\"\n", stderr)
        return 2
    }

    let powerGuard = PowerAssertionManager()
    powerGuard.retain(reason: "sidehatch wait active multi-job supervisor")
    defer { powerGuard.release() }

    let selfPID = ProcessInfo.processInfo.processIdentifier
    let startedAt = Date()
    var childEnv = ProcessRunner.buildHostEnvironment(envFiles: [])
    let existingPath = childEnv["PATH"] ?? "/usr/bin:/bin"
    childEnv["PATH"] = "\(layout.shimsDir.path):\(layout.binDir.path):\(existingPath)"

    let cEnvp: [UnsafeMutablePointer<CChar>?] = childEnv.map { strdup("\($0.key)=\($0.value)") } + [nil]
    defer { for ptr in cEnvp { if let p = ptr { free(p) } } }

    let stateLock = NSLock()
    let eventSem = DispatchSemaphore(value: 0)
    let procQueue = DispatchQueue(label: "dev.sidehatch.wait.supervisor")
    var slots: [WaitJobSlot] = []

    func reapSlotIfExited(_ slot: WaitJobSlot) -> Bool {
        stateLock.lock()
        if slot.finished || slot.pid <= 0 {
            let done = slot.finished
            stateLock.unlock()
            return done
        }
        let pid = slot.pid
        stateLock.unlock()

        var st: Int32 = 0
        let w = Darwin.waitpid(pid, &st, WNOHANG)
        guard w == pid else { return false }

        let rc: Int32
        if (st & 0x7f) == 0 {
            rc = (st >> 8) & 0xff
        } else {
            rc = 128 + (st & 0x7f)
        }
        let now = Date()
        stateLock.lock()
        if !slot.finished {
            slot.finished = true
            slot.exitCode = rc
            slot.finishedAt = now
        }
        let suppressed = quietEvents || jsonOut || slot.killedBySupervisor
        let dur = Int(now.timeIntervalSince(slot.startedAt))
        let lbl = slot.label
        stateLock.unlock()

        if !suppressed {
            fputs("[sidehatch wait] DONE \(lbl) exit=\(rc) (\(dur)s)\n", stderr)
        }
        return true
    }

    for (idx, spec) in rawSpecs.enumerated() {
        let parsed = parseLabeledWaitSpec(spec, fallbackIndex: idx + 1)
        let safeLabel = parsed.label.replacingOccurrences(of: "/", with: "_")
        let logPath = "/tmp/sidehatch-wait-\(selfPID)-\(idx + 1)-\(safeLabel).log"
        let slot = WaitJobSlot(index: idx, label: parsed.label, command: parsed.command, logPath: logPath, startedAt: startedAt)
        slots.append(slot)

        let logFD = Darwin.open(logPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0o600)
        let devNull = Darwin.open("/dev/null", O_RDONLY | O_CLOEXEC)

        var actions: posix_spawn_file_actions_t? = nil
        posix_spawn_file_actions_init(&actions)
        if devNull >= 0 {
            posix_spawn_file_actions_adddup2(&actions, devNull, STDIN_FILENO)
        }
        if logFD >= 0 {
            posix_spawn_file_actions_adddup2(&actions, logFD, STDOUT_FILENO)
            posix_spawn_file_actions_adddup2(&actions, logFD, STDERR_FILENO)
        }
        if devNull > STDERR_FILENO { posix_spawn_file_actions_addclose(&actions, devNull) }
        if logFD > STDERR_FILENO { posix_spawn_file_actions_addclose(&actions, logFD) }
        if FileManager.default.fileExists(atPath: cwd) {
            _ = cwd.withCString { posix_spawn_file_actions_addchdir_np(&actions, $0) }
        }

        var attr: posix_spawnattr_t? = nil
        posix_spawnattr_init(&attr)
        posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETPGROUP))
        posix_spawnattr_setpgroup(&attr, 0)

        let bashBin = "/bin/bash"
        let cArgv: [UnsafeMutablePointer<CChar>?] = [strdup(bashBin), strdup("-c"), strdup(parsed.command), nil]
        var childPID: pid_t = 0
        let spawnErr = bashBin.withCString { execPtr in
            cArgv.withUnsafeBufferPointer { argvBuf in
                cEnvp.withUnsafeBufferPointer { envpBuf in
                    Darwin.posix_spawn(&childPID, execPtr, &actions, &attr, argvBuf.baseAddress, envpBuf.baseAddress)
                }
            }
        }
        for p in cArgv { if let p = p { free(p) } }
        posix_spawnattr_destroy(&attr)
        posix_spawn_file_actions_destroy(&actions)
        if logFD >= 0 { Darwin.close(logFD) }
        if devNull >= 0 { Darwin.close(devNull) }

        if spawnErr != 0 || childPID <= 0 {
            stateLock.lock()
            slot.finished = true
            slot.exitCode = 127
            slot.finishedAt = Date()
            stateLock.unlock()
            try? "sidehatch wait: failed spawning '\(parsed.command)': \(String(cString: strerror(spawnErr)))\n"
                .write(toFile: logPath, atomically: true, encoding: .utf8)
            eventSem.signal()
            continue
        }

        stateLock.lock()
        slot.pid = childPID
        stateLock.unlock()

        let src = DispatchSource.makeProcessSource(identifier: childPID, eventMask: .exit, queue: procQueue)
        src.setEventHandler {
            _ = reapSlotIfExited(slot)
            eventSem.signal()
        }
        src.resume()
        stateLock.lock()
        slot.source = src
        stateLock.unlock()

        if reapSlotIfExited(slot) {
            eventSem.signal()
        }
    }

    if !quietEvents && !jsonOut {
        let names = slots.map(\.label).joined(separator: ", ")
        fputs("[sidehatch wait] Supervising \(slots.count) job(s) [mode=\(mode), timeout=\(Int(timeoutSec))s]: \(names)\n", stderr)
    }

    let deadline = startedAt.addingTimeInterval(timeoutSec)
    var nextHeartbeat = heartbeatSec > 0 ? startedAt.addingTimeInterval(heartbeatSec) : Date.distantFuture
    var timedOut = false

    while true {
        for slot in slots {
            _ = reapSlotIfExited(slot)
        }

        stateLock.lock()
        let doneCount = slots.filter(\.finished).count
        let failedCount = slots.filter { $0.finished && $0.exitCode != 0 }.count
        let runningLabels = slots.filter { !$0.finished }.map(\.label)
        stateLock.unlock()

        if mode == "any" && doneCount >= 1 {
            break
        }
        if mode == "all" {
            if doneCount == slots.count {
                break
            }
            if failFast && failedCount > 0 {
                break
            }
        }

        let now = Date()
        let remTotal = deadline.timeIntervalSince(now)
        if remTotal <= 0 {
            timedOut = true
            break
        }

        if heartbeatSec > 0 && now >= nextHeartbeat {
            if !quietEvents && !jsonOut && !runningLabels.isEmpty {
                let elapsed = Int(now.timeIntervalSince(startedAt))
                fputs("[sidehatch wait] HEARTBEAT elapsed=\(elapsed)s done=\(doneCount)/\(slots.count) running=\(runningLabels.joined(separator: ","))\n", stderr)
            }
            nextHeartbeat = now.addingTimeInterval(heartbeatSec)
        }

        let remHb = heartbeatSec > 0 ? max(0.05, nextHeartbeat.timeIntervalSince(now)) : remTotal
        let waitSlice = min(remTotal, remHb)
        _ = eventSem.wait(timeout: .now() + waitSlice)
    }

    // Terminate any remaining in-flight process groups cleanly (e.g. on --mode any, --fail-fast, or timeout)
    var toTerminate: [WaitJobSlot] = []
    stateLock.lock()
    for slot in slots where !slot.finished && slot.pid > 0 {
        slot.killedBySupervisor = true
        toTerminate.append(slot)
    }
    stateLock.unlock()

    if !toTerminate.isEmpty {
        for slot in toTerminate {
            if Darwin.kill(-slot.pid, SIGTERM) != 0 {
                _ = Darwin.kill(slot.pid, SIGTERM)
            }
        }
        let termGrace = Date().addingTimeInterval(0.6)
        while Date() < termGrace {
            var allReaped = true
            for slot in toTerminate {
                if !reapSlotIfExited(slot) {
                    allReaped = false
                }
            }
            if allReaped { break }
            Darwin.usleep(30_000)
        }
        for slot in toTerminate {
            if !reapSlotIfExited(slot) {
                _ = Darwin.kill(-slot.pid, SIGKILL)
                _ = Darwin.kill(slot.pid, SIGKILL)
                var st: Int32 = 0
                while Darwin.waitpid(slot.pid, &st, 0) < 0 && errno == EINTR {}
                stateLock.lock()
                slot.finished = true
                slot.exitCode = timedOut ? 124 : 130
                slot.finishedAt = Date()
                stateLock.unlock()
            } else if timedOut {
                stateLock.lock()
                slot.exitCode = 124
                stateLock.unlock()
            }
        }
    }

    for slot in slots {
        stateLock.lock()
        let src = slot.source
        slot.source = nil
        stateLock.unlock()
        src?.cancel()
    }

    let totalElapsed = round(Date().timeIntervalSince(startedAt) * 100.0) / 100.0
    var overallExit: Int32 = 0
    if timedOut {
        overallExit = 124
    } else if mode == "any" {
        let completed = slots
            .filter { !$0.killedBySupervisor && $0.finished }
            .sorted { ($0.finishedAt ?? .distantFuture) < ($1.finishedAt ?? .distantFuture) }
        overallExit = completed.first?.exitCode ?? 1
    } else {
        if let firstBad = slots.first(where: { $0.exitCode != 0 }) {
            overallExit = firstBad.exitCode
        }
    }

    if jsonOut {
        var jobsArr: [[String: Any]] = []
        for slot in slots {
            let dur = round((slot.finishedAt ?? Date()).timeIntervalSince(slot.startedAt) * 100.0) / 100.0
            let linesCount = (slot.exitCode == 0) ? tailLines : max(tailLines, 100)
            let stateStr: String
            if timedOut && slot.killedBySupervisor {
                stateStr = "timed_out"
            } else if slot.killedBySupervisor {
                stateStr = "cancelled"
            } else if slot.exitCode == 0 {
                stateStr = "succeeded"
            } else {
                stateStr = "failed"
            }
            jobsArr.append([
                "label": slot.label,
                "command": slot.command,
                "state": stateStr,
                "exit_code": Int(slot.exitCode),
                "duration_sec": dur,
                "log_file": slot.logPath,
                "log_tail": tailLinesFromFile(slot.logPath, maxLines: linesCount)
            ])
        }
        let report: [String: Any] = [
            "ok": overallExit == 0,
            "mode": mode,
            "timed_out": timedOut,
            "exit_code": Int(overallExit),
            "elapsed_sec": totalElapsed,
            "jobs": jobsArr
        ]
        if let data = try? JSONSerialization.data(withJSONObject: report, options: [.prettyPrinted, .sortedKeys]),
           let str = String(data: data, encoding: .utf8) {
            print(str)
        }
        return overallExit
    }

    let headerState = timedOut ? "TIMEOUT" : (overallExit == 0 ? "OK" : "FAILED(exit=\(overallExit))")
    print("=== sidehatch wait [\(headerState)] mode=\(mode) elapsed=\(totalElapsed)s ===")
    for slot in slots {
        let dur = round((slot.finishedAt ?? Date()).timeIntervalSince(slot.startedAt) * 100.0) / 100.0
        let tag: String
        if timedOut && slot.killedBySupervisor {
            tag = "TIMEOUT(124)"
        } else if slot.killedBySupervisor {
            tag = "CANCELLED"
        } else if slot.exitCode == 0 {
            tag = "OK(0)"
        } else {
            tag = "FAIL(\(slot.exitCode))"
        }
        print("[\(slot.label)] \(tag) | \(dur)s | log=\(slot.logPath)")
        let linesCount = (slot.exitCode == 0) ? tailLines : max(tailLines, 100)
        let tail = tailLinesFromFile(slot.logPath, maxLines: linesCount)
        if !tail.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            print(tail)
        }
    }
    return overallExit
}

private func isLocalPIDAlive(_ pid: Int32) -> Bool {
    guard pid > 1 else { return false }
    if Darwin.kill(pid, 0) == 0 { return true }
    return errno == EPERM
}

private func detectManifestDaemonPID(layout: AirlockLayout) -> Int32? {
    guard let manifest = ShimDispatcher.loadManifest(layout: layout), manifest.daemonPID > 1 else {
        return nil
    }
    return isLocalPIDAlive(manifest.daemonPID) ? manifest.daemonPID : nil
}

private func hasNonAutoResumableRunningBgJobs(layout: AirlockLayout) -> Bool {
    guard let dirs = try? FileManager.default.contentsOfDirectory(at: layout.jobsDir, includingPropertiesForKeys: nil) else {
        return false
    }
    let dec = JSONDecoder()
    for dir in dirs {
        let sfile = dir.appendingPathComponent("status.json")
        guard let sdata = try? Data(contentsOf: sfile),
              let rec = try? dec.decode(DetachedJobStatusRecord.self, from: sdata),
              rec.state == "running" else {
            continue
        }
        let specFile = dir.appendingPathComponent("spec.json")
        if let spData = try? Data(contentsOf: specFile),
           let spec = try? dec.decode(DetachedJobSavedSpec.self, from: spData),
           spec.autoResumeOnRestart {
            continue
        }
        return true
    }
    return false
}

private func spawnInstalledDaemonBundle(bundlePath: String) {
    let openBin = "/usr/bin/open"
    if FileManager.default.isExecutableFile(atPath: openBin) {
        let openRes = ProcessRunner.runSubprocess(
            executable: openBin,
            args: ["-n", bundlePath, "--args", "--replace"],
            cwd: nil,
            env: ProcessRunner.buildHostEnvironment(envFiles: []),
            timeout: 10
        )
        if openRes.exitCode == 0 {
            return
        }
    }

    let execPath = URL(fileURLWithPath: bundlePath, isDirectory: true)
        .appendingPathComponent("Contents/MacOS/SidehatchApp").path
    guard FileManager.default.isExecutableFile(atPath: execPath) else { return }

    var attr: posix_spawnattr_t? = nil
    posix_spawnattr_init(&attr)
    defer { posix_spawnattr_destroy(&attr) }
    posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_SETSID))

    var actions: posix_spawn_file_actions_t? = nil
    posix_spawn_file_actions_init(&actions)
    defer { posix_spawn_file_actions_destroy(&actions) }
    let devNull = Darwin.open("/dev/null", O_RDWR)
    if devNull >= 0 {
        posix_spawn_file_actions_adddup2(&actions, devNull, STDIN_FILENO)
        posix_spawn_file_actions_adddup2(&actions, devNull, STDOUT_FILENO)
        posix_spawn_file_actions_adddup2(&actions, devNull, STDERR_FILENO)
        if devNull > STDERR_FILENO {
            posix_spawn_file_actions_addclose(&actions, devNull)
        }
    }

    let argv: [UnsafeMutablePointer<CChar>?] = [strdup(execPath), strdup("--replace"), nil]
    defer { for p in argv { if let p = p { free(p) } } }

    let envMap = ProcessRunner.buildHostEnvironment(envFiles: [])
    let envp: [UnsafeMutablePointer<CChar>?] = envMap.map { strdup("\($0.key)=\($0.value)") } + [nil]
    defer { for p in envp { if let p = p { free(p) } } }

    var pid: pid_t = 0
    _ = execPath.withCString { cPath in
        argv.withUnsafeBufferPointer { aBuf in
            envp.withUnsafeBufferPointer { eBuf in
                Darwin.posix_spawn(&pid, cPath, &actions, &attr, aBuf.baseAddress, eBuf.baseAddress)
            }
        }
    }
    if devNull >= 0 { Darwin.close(devNull) }
}

/// Out-of-band recovery hot-restart used when an older pre-fix daemon's IPC worker pool is wedged (`exitCode == 124`).
private func recoverAndRestartWedgedDaemon(wedgedPID: Int32, force: Bool, layout: AirlockLayout) -> Result<Int32, AirlockResponse> {
    if !force && hasNonAutoResumableRunningBgJobs(layout: layout) {
        return .failure(
            AirlockResponse(
                ok: false,
                exitCode: 75,
                stderr: "Sidehatch reload: daemon PID \(wedgedPID) timed out on IPC and non-resumable bg jobs are active; pass --force to force restart.\n"
            )
        )
    }

    let installedAppPath = URL(fileURLWithPath: PathUtils.realUserHome(), isDirectory: true)
        .appendingPathComponent("Applications/Sidehatch.app", isDirectory: true).path

    if wedgedPID > 1 && isLocalPIDAlive(wedgedPID) {
        _ = Darwin.kill(wedgedPID, SIGTERM)
        let termDeadline = Date().addingTimeInterval(2.5)
        while Date() < termDeadline && isLocalPIDAlive(wedgedPID) {
            Thread.sleep(forTimeInterval: 0.08)
        }
        if isLocalPIDAlive(wedgedPID) {
            _ = Darwin.kill(wedgedPID, SIGKILL)
            let killDeadline = Date().addingTimeInterval(1.0)
            while Date() < killDeadline && isLocalPIDAlive(wedgedPID) {
                Thread.sleep(forTimeInterval: 0.05)
            }
        }
    }

    if let promoteErr = layout.promoteStagedBundleIfPresent(to: installedAppPath) {
        return .failure(
            AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch out-of-band reload aborted: \(promoteErr)\n")
        )
    }

    guard FileManager.default.fileExists(atPath: URL(fileURLWithPath: installedAppPath).appendingPathComponent("Contents/MacOS/SidehatchApp").path) else {
        return .failure(
            AirlockResponse(ok: false, exitCode: AirlockClient.exitDaemonUnavailable, stderr: "Sidehatch reload: installed bundle not found at \(installedAppPath).\n")
        )
    }

    spawnInstalledDaemonBundle(bundlePath: installedAppPath)
    return .success(wedgedPID)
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

    let preReloadManifestPID = detectManifestDaemonPID(layout: layout)
    let payload = ReloadRequestPayload(waitForIdle: waitForIdle, graceSeconds: graceSeconds, force: force)
    let ipcTimeout = force ? 8.0 : max(10.0, min(20.0, graceSeconds + 10.0))
    let req = AirlockRequest(
        kind: .reload,
        cwd: cwd,
        timeoutSeconds: ipcTimeout,
        reload: payload
    )
    let resp = AirlockClient.send(req, layout: layout)
    if resp.exitCode == 75 {
        if jsonOut && !resp.stdout.isEmpty {
            FileHandle.standardOutput.write(Data(resp.stdout.utf8))
        } else if !resp.stderr.isEmpty {
            FileHandle.standardError.write(Data(resp.stderr.utf8))
        }
        return 75
    }

    var oldPID: Int32 = -1
    if resp.exitCode == 0 {
        oldPID = parsePingPID(resp.stdout) ?? (preReloadManifestPID ?? -1)
    } else if resp.exitCode == 124, let wedgedPID = preReloadManifestPID ?? detectManifestDaemonPID(layout: layout) {
        if !jsonOut {
            fputs("[sidehatch reload] Daemon PID \(wedgedPID) is unresponsive on IPC (wedged queue); performing out-of-band safe hot-restart ...\n", stderr)
        }
        switch recoverAndRestartWedgedDaemon(wedgedPID: wedgedPID, force: force, layout: layout) {
        case .failure(let errResp):
            return emitAndReturn(errResp)
        case .success(let recoveredOldPID):
            oldPID = recoveredOldPID
        }
    } else {
        return emitAndReturn(resp)
    }

    let verifyDeadline = Date().addingTimeInterval(15.0)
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
        fputs("sidehatch reload: replacement daemon did not respond within 15s after oldPID=\(oldPID) exited.\n", stderr)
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

    let livePing = AirlockClient.send(AirlockRequest(kind: .ping, timeoutSeconds: 2.0), layout: layout, claimTimeoutSeconds: 1.0)
    let manifestDaemonPID = detectManifestDaemonPID(layout: layout)
    let daemonIsLive = (livePing.exitCode == 0) || (manifestDaemonPID != nil)
    let makeTarget = daemonIsLive ? "stage" : "install"
    print("[sidehatch self-update] 2/3 Building & signing Sidehatch.app (\(makeTarget)) + CLI shims ...")
    let installRes = ProcessRunner.runSubprocess(
        executable: makeBin,
        args: ["-C", repoDir, makeTarget],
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

    if !daemonIsLive {
        print("[sidehatch self-update] 3/3 Installed Sidehatch.app cleanly (daemon was not running).")
        return 0
    }
    print("[sidehatch self-update] 3/3 Hot-reloading running Sidehatch.app menu-bar daemon ...")
    var reloadArgs = ["--wait-idle", String(Int(waitIdleSec))]
    if force { reloadArgs.append("--force") }
    let rc = runReloadCommand(rest: reloadArgs, cwd: repoDir, layout: layout)
    if rc == 75 {
        print("[sidehatch self-update] Update staged cleanly without touching active daemon binary; Sidehatch.app will auto-reload as soon as in-flight tasks drain.")
        return 0
    }
    return rc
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
            let queueSuffix = " | Queue: \(manifest.activeRequests) active / \(manifest.queuedRequests) queued (cap \(manifest.maxConcurrentExec))"
            let bgSuffix = manifest.activeBackgroundJobs > 0 ? " | Detached Jobs: \(manifest.activeBackgroundJobs)" : ""
            let sleepSuffix: String
            if manifest.sleepAssertionActive {
                sleepSuffix = manifest.displaySleepAssertionActive
                    ? " | Anti-Sleep: ON (System+Display)"
                    : " | Anti-Sleep: ON (System)"
            } else {
                sleepSuffix = ""
            }
            let awakeScope = manifest.keepAwakePreventDisplaySleep ? "System+Display" : "System"
            let autoNote = manifest.preventSleepDuringTasks ? "auto-on-tasks" : "manual-only"
            print("Sidehatch Status: \(manifest.masterActive ? "ACTIVE" : "PAUSED") (PID \(manifest.daemonPID)) | Write Valve: \(manifest.writeValve)\(queueSuffix)\(bgSuffix)\(sleepSuffix)")
            print("Keep Mac Awake  : \(manifest.keepAwake) (\(awakeScope), \(autoNote))")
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

    case "awake", "caffeine":
        return runAwakeCommand(rest: rest, cwd: cwd, layout: layout)

    case "bg":
        return runBgCommand(defaultAction: nil, rest: rest, cwd: cwd, layout: layout)
    case "bg-start":
        return runBgCommand(defaultAction: "start", rest: rest, cwd: cwd, layout: layout)
    case "bg-resume":
        return runBgCommand(defaultAction: "resume", rest: rest, cwd: cwd, layout: layout)
    case "bg-status":
        return runBgCommand(defaultAction: "status", rest: rest, cwd: cwd, layout: layout)
    case "bg-wait":
        return runBgCommand(defaultAction: "wait", rest: rest, cwd: cwd, layout: layout)
    case "bg-list":
        return runBgCommand(defaultAction: "list", rest: rest, cwd: cwd, layout: layout)
    case "bg-cancel":
        return runBgCommand(defaultAction: "cancel", rest: rest, cwd: cwd, layout: layout)

    case "wait", "watch":
        return runWaitCommand(rest: rest, cwd: cwd, layout: layout)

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
        let prunedJobs = DetachedJobManager.pruneCompletedJobsOffline(layout: layout, maxAgeSeconds: maxAgeHours * 3600.0)
        let mib = Double(res.reclaimedBytes) / (1024.0 * 1024.0)
        print(String(format: "Removed %d stale git-relay repo(s) (%.2f MiB) and %d completed bg job record(s).", res.removedCount, mib, prunedJobs))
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
