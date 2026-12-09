import Darwin
import Foundation

public enum ProcessRunner {
    private static let maxOutputCharacters = 4 * 1024 * 1024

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
        let envPath = ProcessInfo.processInfo.environment["PATH"] ?? ""
        var urls = envPath.split(separator: ":").map { URL(fileURLWithPath: String($0), isDirectory: true) }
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
        for rawPath in standardPaths {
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

    public static func runSubprocess(
        executable: String,
        args: [String],
        cwd: String?,
        env: [String: String],
        timeout: Double
    ) -> AirlockResponse {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = args
        if let cwd = cwd, FileManager.default.fileExists(atPath: cwd) {
            proc.currentDirectoryURL = URL(fileURLWithPath: cwd)
        }
        proc.environment = env

        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        nonisolated(unsafe) var outData = Data()
        nonisolated(unsafe) var errData = Data()
        let ioGroup = DispatchGroup()

        ioGroup.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            outData = outPipe.fileHandleForReading.readDataToEndOfFile()
            ioGroup.leave()
        }
        ioGroup.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            ioGroup.leave()
        }

        do {
            try proc.run()
        } catch {
            return AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch failed launching \(executable): \(error)\n")
        }

        let deadline = DispatchTime.now() + max(1.0, min(1800.0, timeout))
        let doneSem = DispatchSemaphore(value: 0)
        proc.terminationHandler = { _ in doneSem.signal() }

        var timedOut = false
        if doneSem.wait(timeout: deadline) == .timedOut {
            timedOut = true
            proc.terminate()
            _ = doneSem.wait(timeout: .now() + .seconds(2))
        }
        ioGroup.wait()

        let outStr = truncate(String(data: outData, encoding: .utf8) ?? "")
        var errStr = truncate(String(data: errData, encoding: .utf8) ?? "")
        if timedOut {
            errStr += "\nSidehatch: command timed out after \(Int(timeout))s.\n"
        }
        let code: Int32 = timedOut ? 124 : proc.terminationStatus
        return AirlockResponse(ok: code == 0, exitCode: code, stdout: outStr, stderr: errStr)
    }

    public static func truncate(_ text: String) -> String {
        guard text.count > maxOutputCharacters else { return text }
        let half = maxOutputCharacters / 2
        let prefix = text.prefix(half)
        let suffix = text.suffix(half)
        return "\(prefix)\n... [Sidehatch truncated \(text.count - maxOutputCharacters) chars] ...\n\(suffix)"
    }
}
