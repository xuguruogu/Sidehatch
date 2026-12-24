import CryptoKit
import Darwin
import Foundation
import SidehatchCore

@_silgen_name("flock")
private func sysFlock(_ fd: Int32, _ operation: Int32) -> Int32

/// Stages and syncs Git objects between the caller's workspace (e.g. `~/Documents/...`, where the caller
/// already holds folder access) and a non-TCC bare relay repository (`~/.agents/sidehatch/git-relay/`),
/// so `Sidehatch.app` performs all network Git transports without ever touching macOS TCC-protected folders.
///
/// Concurrency & Storage Invariants (v0.2+):
/// - Relay bare repositories are keyed by canonical `--git-common-dir` (`common-<hash12>.git`), so all
///   linked `git worktree` checkouts of a large monorepo share ONE bare object store instead of duplicating
///   hundreds of MB per worktree.
/// - Every relay transaction acquires an exclusive `flock` (`<relayPath>/.sidehatch-relay.lock`) across
///   staging, remote transport, and workspace ref sync-back, preventing concurrent subagents from clobbering
///   `HEAD`, `config`, or `FETCH_HEAD`.
/// - Orphaned legacy per-worktree relay repos (`<hash24>.git`) and stale unused relays are automatically
///   pruned to prevent unbounded multi-GB disk growth.
enum GitRelay {
    static let defaultNetworkTimeout: Double = 600.0

    static func execute(
        rawGitArgs: [String],
        callerCwd: String,
        realGitPath: String,
        layout: AirlockLayout,
        timeoutSeconds: Double = defaultNetworkTimeout
    ) -> AirlockResponse {
        var idx = 0
        var explicitRepo: String?
        while idx < rawGitArgs.count {
            let tok = rawGitArgs[idx]
            if tok == "-C" {
                guard idx + 1 < rawGitArgs.count else {
                    return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git: -C requires a directory.\n")
                }
                explicitRepo = rawGitArgs[idx + 1]
                idx += 2
                continue
            }
            if tok.hasPrefix("-C") && tok.count > 2 {
                explicitRepo = String(tok.dropFirst(2))
                idx += 1
                continue
            }
            if tok == "--git-dir" || tok == "--work-tree" || tok == "-c" {
                break
            }
            break
        }

        guard idx < rawGitArgs.count else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git: missing subcommand.\n")
        }

        let subcmd = rawGitArgs[idx]
        let subArgs = Array(rawGitArgs[(idx + 1)...])
        let workDir = PathUtils.expandTilde(explicitRepo ?? callerCwd)
        let cleanEnv = cleanLocalGitEnv(excludingDir: layout.shimsDir.path)

        let parseRes = ExecutionEngine.parseAndValidateGitFlags(subcmd: subcmd, subArgs: subArgs)
        guard let positionals = parseRes.positionals else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git: \(parseRes.error ?? "disallowed flag")\n")
        }

        // Opportunistically sweep legacy per-worktree `<24hex>.git` relay dirs without recursive byte sizing on hot git calls
        if Int.random(in: 0..<8) == 0 {
            _ = pruneStaleRelays(layout: layout, maxIdleSeconds: 30 * 86400, removeLegacyUnprefixedNow: true, computeSizes: false)
        }

        switch subcmd {
        case "ls-remote":
            return runLsRemote(
                workDir: workDir,
                subArgs: subArgs,
                positionals: positionals,
                realGitPath: realGitPath,
                cleanEnv: cleanEnv,
                layout: layout,
                timeoutSeconds: timeoutSeconds
            )
        case "push":
            return runPush(
                workDir: workDir,
                subArgs: subArgs,
                positionals: positionals,
                realGitPath: realGitPath,
                cleanEnv: cleanEnv,
                layout: layout,
                timeoutSeconds: timeoutSeconds
            )
        case "fetch":
            return runFetch(
                workDir: workDir,
                subArgs: subArgs,
                positionals: positionals,
                realGitPath: realGitPath,
                cleanEnv: cleanEnv,
                layout: layout,
                timeoutSeconds: timeoutSeconds
            )
        case "pull":
            return runPull(
                workDir: workDir,
                subArgs: subArgs,
                positionals: positionals,
                realGitPath: realGitPath,
                cleanEnv: cleanEnv,
                layout: layout,
                timeoutSeconds: timeoutSeconds
            )
        case "clone":
            return runClone(
                workDir: workDir,
                subArgs: subArgs,
                positionals: positionals,
                realGitPath: realGitPath,
                cleanEnv: cleanEnv,
                layout: layout,
                timeoutSeconds: timeoutSeconds
            )
        default:
            let req = AirlockRequest(kind: .git, cwd: callerCwd, timeoutSeconds: timeoutSeconds, gitArgs: rawGitArgs)
            return AirlockClient.send(req, layout: layout)
        }
    }

    // MARK: - Stale Relay Garbage Collection

    @discardableResult
    static func pruneStaleRelays(
        layout: AirlockLayout,
        maxIdleSeconds: TimeInterval = 7 * 86400,
        removeLegacyUnprefixedNow: Bool = true,
        computeSizes: Bool = true
    ) -> (removedCount: Int, reclaimedBytes: Int64) {
        let fm = FileManager.default
        let roots = [
            layout.baseDir.appendingPathComponent("git-relay", isDirectory: true),
            URL(fileURLWithPath: "/tmp", isDirectory: true).appendingPathComponent("sidehatch-relay-\(getuid())", isDirectory: true)
        ]
        var removedCount = 0
        var reclaimedBytes: Int64 = 0
        let now = Date()

        for root in roots {
            guard let items = try? fm.contentsOfDirectory(at: root, includingPropertiesForKeys: [.contentModificationDateKey, .isDirectoryKey]) else {
                continue
            }
            for dirURL in items where dirURL.pathExtension == "git" || dirURL.lastPathComponent.hasPrefix("clone-") {
                let name = dirURL.lastPathComponent
                let isLegacyWorktreeHash = !name.hasPrefix("common-") && name.hasSuffix(".git") && name.count == 28
                let attrs = try? fm.attributesOfItem(atPath: dirURL.path)
                let mtime = (attrs?[.modificationDate] as? Date) ?? Date.distantPast
                let idle = now.timeIntervalSince(mtime)

                let shouldRemove: Bool
                if name.hasPrefix("clone-") {
                    shouldRemove = idle > 3600
                } else if isLegacyWorktreeHash && removeLegacyUnprefixedNow {
                    shouldRemove = idle > 30
                } else {
                    shouldRemove = idle >= maxIdleSeconds
                }

                guard shouldRemove else { continue }

                // Skip if an active git transaction currently holds `.sidehatch-relay.lock`
                let lockFile = dirURL.appendingPathComponent(".sidehatch-relay.lock").path
                let lfd = Darwin.open(lockFile, O_RDONLY)
                if lfd >= 0 {
                    if sysFlock(lfd, LOCK_EX | LOCK_NB) != 0 {
                        Darwin.close(lfd)
                        continue
                    }
                    _ = sysFlock(lfd, LOCK_UN)
                    Darwin.close(lfd)
                }

                let bytes = computeSizes ? directorySizeBytes(dirURL) : 0
                if (try? fm.removeItem(at: dirURL)) != nil {
                    removedCount += 1
                    reclaimedBytes += bytes
                }
            }
        }
        return (removedCount, reclaimedBytes)
    }

    private static func directorySizeBytes(_ url: URL) -> Int64 {
        guard let enumerator = FileManager.default.enumerator(
            at: url,
            includingPropertiesForKeys: [.fileSizeKey, .isRegularFileKey],
            options: []
        ) else {
            return 0
        }
        var total: Int64 = 0
        for case let fileURL as URL in enumerator {
            if let vals = try? fileURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
               vals.isRegularFile == true,
               let sz = vals.fileSize {
                total += Int64(sz)
            }
        }
        return total
    }

    // MARK: - Exclusive Per-Relay Flock

    private static func withExclusiveRelayLock<T>(relayPath: String, timeoutSeconds: Double = 300.0, body: () -> T) -> T? {
        let lockPath = URL(fileURLWithPath: relayPath, isDirectory: true).appendingPathComponent(".sidehatch-relay.lock").path
        let fd = Darwin.open(lockPath, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else { return nil }
        defer {
            _ = sysFlock(fd, LOCK_UN)
            Darwin.close(fd)
        }

        let deadline = Date().addingTimeInterval(max(5.0, timeoutSeconds))
        while true {
            if sysFlock(fd, LOCK_EX | LOCK_NB) == 0 {
                break
            }
            if errno != EWOULDBLOCK && errno != EAGAIN {
                return nil
            }
            if Date() >= deadline {
                return nil
            }
            Thread.sleep(forTimeInterval: 0.15)
        }

        // Touch directory mtime so active common relays are never treated as idle by GC
        _ = utimes(relayPath, nil)
        return body()
    }

    // MARK: - Subcommand Implementations

    private static func runLsRemote(
        workDir: String,
        subArgs: [String],
        positionals: [String],
        realGitPath: String,
        cleanEnv: [String: String],
        layout: AirlockLayout,
        timeoutSeconds: Double
    ) -> AirlockResponse {
        var rewrittenArgs = subArgs
        if let firstPos = positionals.first {
            if HostMatcher.extractGitHost(firstPos) == nil,
               let url = resolveLocalRemoteURL(repoDir: workDir, remote: firstPos, push: false, realGitPath: realGitPath, env: cleanEnv),
               let argIdx = rewrittenArgs.firstIndex(of: firstPos) {
                rewrittenArgs[argIdx] = url
            }
        } else {
            let defRem = resolveDefaultRemote(repoDir: workDir, realGitPath: realGitPath, env: cleanEnv)
            if let url = resolveLocalRemoteURL(repoDir: workDir, remote: defRem, push: false, realGitPath: realGitPath, env: cleanEnv) {
                rewrittenArgs.append(url)
            }
        }

        return sendRelayGitRequest(
            subcmdAndArgs: ["ls-remote"] + rewrittenArgs,
            preferredCwd: ensureRelayRootDirectory(layout: layout, fallbackTmp: false).path,
            fallbackTmpCwd: ensureRelayRootDirectory(layout: layout, fallbackTmp: true).path,
            layout: layout,
            timeoutSeconds: timeoutSeconds
        )
    }

    private static func runPush(
        workDir: String,
        subArgs: [String],
        positionals: [String],
        realGitPath: String,
        cleanEnv: [String: String],
        layout: AirlockLayout,
        timeoutSeconds: Double
    ) -> AirlockResponse {
        guard let (repoTop, commonGitDir) = resolveRepoAndCommonGitDir(workDir: workDir, realGitPath: realGitPath, env: cleanEnv) else {
            return AirlockResponse(ok: false, exitCode: 128, stderr: "fatal: not a git repository: \(workDir)\n")
        }

        let currBranch = currentSymbolicBranch(repoDir: repoTop, realGitPath: realGitPath, env: cleanEnv)
        let remoteSpec = positionals.first ?? resolveDefaultRemote(repoDir: repoTop, realGitPath: realGitPath, env: cleanEnv)

        let remoteName: String
        let pushURL: String
        if HostMatcher.extractGitHost(remoteSpec) != nil {
            remoteName = "origin"
            pushURL = remoteSpec
        } else {
            remoteName = remoteSpec
            guard let resolvedURL = resolveLocalRemoteURL(repoDir: repoTop, remote: remoteName, push: true, realGitPath: realGitPath, env: cleanEnv) else {
                return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git: unknown remote '\(remoteName)' in \(repoTop).\n")
            }
            pushURL = resolvedURL
        }

        let execResult = executeWithLockedRelayRepo(
            repoTop: repoTop,
            commonGitDir: commonGitDir,
            remoteName: remoteName,
            remoteURL: pushURL,
            currBranch: currBranch,
            seedAllLocalHeads: true,
            realGitPath: realGitPath,
            cleanEnv: cleanEnv,
            layout: layout,
            timeoutSeconds: timeoutSeconds
        ) { relayPath in
            let req = AirlockRequest(kind: .git, cwd: relayPath, timeoutSeconds: timeoutSeconds, gitArgs: ["push"] + subArgs)
            let resp = AirlockClient.send(req, layout: layout)
            if resp.exitCode == 0 {
                if hasRefsUnder(repoDir: relayPath, prefix: "refs/remotes/\(remoteName)", realGitPath: realGitPath, env: cleanEnv) {
                    _ = ProcessRunner.runSubprocess(
                        executable: realGitPath,
                        args: ["-C", repoTop, "fetch", "--quiet", relayPath, "+refs/remotes/\(remoteName)/*:refs/remotes/\(remoteName)/*"],
                        cwd: repoTop,
                        env: cleanEnv,
                        timeout: 60
                    )
                }
            }
            return resp
        }

        guard let (_, resp) = execResult else {
            return AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch git: failed preparing or locking local git relay.\n")
        }

        if resp.exitCode == 0,
           (subArgs.contains("-u") || subArgs.contains("--set-upstream")),
           HostMatcher.extractGitHost(remoteSpec) == nil,
           let branch = currBranch {
            let targetBranch = inferPushedRemoteBranch(positionals: positionals, localBranch: branch)
            _ = ProcessRunner.runSubprocess(
                executable: realGitPath,
                args: ["-C", repoTop, "config", "branch.\(branch).remote", remoteName],
                cwd: repoTop,
                env: cleanEnv,
                timeout: 5
            )
            _ = ProcessRunner.runSubprocess(
                executable: realGitPath,
                args: ["-C", repoTop, "config", "branch.\(branch).merge", "refs/heads/\(targetBranch)"],
                cwd: repoTop,
                env: cleanEnv,
                timeout: 5
            )
        }
        return resp
    }

    private static func runFetch(
        workDir: String,
        subArgs: [String],
        positionals: [String],
        realGitPath: String,
        cleanEnv: [String: String],
        layout: AirlockLayout,
        timeoutSeconds: Double
    ) -> AirlockResponse {
        guard let (repoTop, commonGitDir) = resolveRepoAndCommonGitDir(workDir: workDir, realGitPath: realGitPath, env: cleanEnv) else {
            return AirlockResponse(ok: false, exitCode: 128, stderr: "fatal: not a git repository: \(workDir)\n")
        }

        let currBranch = currentSymbolicBranch(repoDir: repoTop, realGitPath: realGitPath, env: cleanEnv)
        let remoteSpec = positionals.first ?? resolveDefaultRemote(repoDir: repoTop, realGitPath: realGitPath, env: cleanEnv)
        let remoteName: String
        let fetchURL: String
        if HostMatcher.extractGitHost(remoteSpec) != nil {
            remoteName = "origin"
            fetchURL = remoteSpec
        } else {
            remoteName = remoteSpec
            guard let resolvedURL = resolveLocalRemoteURL(repoDir: repoTop, remote: remoteName, push: false, realGitPath: realGitPath, env: cleanEnv) else {
                return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git: unknown remote '\(remoteName)' in \(repoTop).\n")
            }
            fetchURL = resolvedURL
        }

        var relayFetchArgs = subArgs
        if positionals.count >= 2, HostMatcher.extractGitHost(remoteSpec) == nil {
            for i in 1..<positionals.count {
                let spec = positionals[i]
                if !spec.contains(":"), !spec.hasPrefix("+"),
                   let idxInArgs = relayFetchArgs.lastIndex(of: spec) {
                    relayFetchArgs[idxInArgs] = "+\(spec):refs/remotes/\(remoteName)/\(spec)"
                }
            }
        }

        let execResult = executeWithLockedRelayRepo(
            repoTop: repoTop,
            commonGitDir: commonGitDir,
            remoteName: remoteName,
            remoteURL: fetchURL,
            currBranch: currBranch,
            seedAllLocalHeads: false,
            realGitPath: realGitPath,
            cleanEnv: cleanEnv,
            layout: layout,
            timeoutSeconds: timeoutSeconds
        ) { relayPath in
            let req = AirlockRequest(kind: .git, cwd: relayPath, timeoutSeconds: timeoutSeconds, gitArgs: ["fetch"] + relayFetchArgs)
            let resp = AirlockClient.send(req, layout: layout)
            if resp.exitCode == 0 {
                syncFetchedRefsBackToWorkspace(
                    relayPath: relayPath,
                    repoTop: repoTop,
                    remoteName: remoteName,
                    prune: subArgs.contains("-p") || subArgs.contains("--prune"),
                    realGitPath: realGitPath,
                    env: cleanEnv
                )
            }
            return resp
        }

        guard let (_, resp) = execResult else {
            return AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch git: failed preparing or locking local git relay.\n")
        }
        return resp
    }

    private static func runPull(
        workDir: String,
        subArgs: [String],
        positionals: [String],
        realGitPath: String,
        cleanEnv: [String: String],
        layout: AirlockLayout,
        timeoutSeconds: Double
    ) -> AirlockResponse {
        guard let (repoTop, _) = resolveRepoAndCommonGitDir(workDir: workDir, realGitPath: realGitPath, env: cleanEnv) else {
            return AirlockResponse(ok: false, exitCode: 128, stderr: "fatal: not a git repository: \(workDir)\n")
        }

        let currBranch = currentSymbolicBranch(repoDir: repoTop, realGitPath: realGitPath, env: cleanEnv)
        let remoteSpec = positionals.first ?? resolveDefaultRemote(repoDir: repoTop, realGitPath: realGitPath, env: cleanEnv)
        let branchSpecs: [String]
        if positionals.count >= 2 {
            branchSpecs = Array(positionals.dropFirst())
        } else if let curr = currBranch,
                  let mergeRef = gitConfigGet(repoDir: repoTop, key: "branch.\(curr).merge", realGitPath: realGitPath, env: cleanEnv) {
            let short = mergeRef.hasPrefix("refs/heads/") ? String(mergeRef.dropFirst("refs/heads/".count)) : mergeRef
            branchSpecs = [short]
        } else if let curr = currBranch {
            branchSpecs = [curr]
        } else {
            branchSpecs = []
        }

        let fetchPos = [remoteSpec] + branchSpecs
        let fetchResp = runFetch(
            workDir: repoTop,
            subArgs: fetchPos,
            positionals: fetchPos,
            realGitPath: realGitPath,
            cleanEnv: cleanEnv,
            layout: layout,
            timeoutSeconds: timeoutSeconds
        )
        guard fetchResp.exitCode == 0 else {
            return fetchResp
        }

        let remoteName = (HostMatcher.extractGitHost(remoteSpec) != nil) ? "origin" : remoteSpec
        guard let targetBranch = branchSpecs.first else {
            return fetchResp
        }
        let trackingRef = "refs/remotes/\(remoteName)/\(targetBranch)"

        let wantsRebase: Bool = {
            if subArgs.contains("--no-rebase") { return false }
            if subArgs.contains("--rebase") || subArgs.contains("-r") { return true }
            let cfg = gitConfigGet(repoDir: repoTop, key: "pull.rebase", realGitPath: realGitPath, env: cleanEnv)?.lowercased()
            return cfg == "true" || cfg == "1" || cfg == "merges"
        }()

        var localArgs = ["-C", repoTop]
        if wantsRebase {
            localArgs.append("rebase")
            if subArgs.contains("--autostash") { localArgs.append("--autostash") }
            localArgs.append(trackingRef)
        } else {
            localArgs.append("merge")
            if subArgs.contains("--ff-only") { localArgs.append("--ff-only") }
            if subArgs.contains("--no-ff") { localArgs.append("--no-ff") }
            if subArgs.contains("--autostash") { localArgs.append("--autostash") }
            localArgs.append(trackingRef)
        }

        let localRes = ProcessRunner.runSubprocess(
            executable: realGitPath,
            args: localArgs,
            cwd: repoTop,
            env: cleanEnv,
            timeout: 120
        )
        let combinedOut = fetchResp.stdout + localRes.stdout
        let combinedErr = fetchResp.stderr + localRes.stderr
        return AirlockResponse(ok: localRes.exitCode == 0, exitCode: localRes.exitCode, stdout: combinedOut, stderr: combinedErr)
    }

    private static func runClone(
        workDir: String,
        subArgs: [String],
        positionals: [String],
        realGitPath: String,
        cleanEnv: [String: String],
        layout: AirlockLayout,
        timeoutSeconds: Double
    ) -> AirlockResponse {
        guard let cloneURL = positionals.first else {
            return AirlockResponse(ok: false, exitCode: 2, stderr: "Sidehatch git clone: missing repository URL.\n")
        }
        let repoBaseName: String = {
            if positionals.count >= 2 { return positionals[1] }
            let last = URL(fileURLWithPath: cloneURL).lastPathComponent
            return last.hasSuffix(".git") ? String(last.dropLast(4)) : last
        }()
        let finalDest: URL = repoBaseName.hasPrefix("/")
            ? URL(fileURLWithPath: repoBaseName)
            : URL(fileURLWithPath: workDir).appendingPathComponent(repoBaseName)

        if FileManager.default.fileExists(atPath: finalDest.path) {
            return AirlockResponse(ok: false, exitCode: 128, stderr: "fatal: destination path '\(finalDest.path)' already exists.\n")
        }

        let stagingParent = ensureRelayRootDirectory(layout: layout, fallbackTmp: false)
        let stagingDir = stagingParent.appendingPathComponent("clone-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: stagingDir) }

        var stagedArgs = subArgs
        if positionals.count >= 2, let destIdx = stagedArgs.lastIndex(of: positionals[1]) {
            stagedArgs[destIdx] = stagingDir.path
        } else {
            stagedArgs.append(stagingDir.path)
        }

        var resp = AirlockClient.send(
            AirlockRequest(kind: .git, cwd: stagingParent.path, timeoutSeconds: timeoutSeconds, gitArgs: ["clone"] + stagedArgs),
            layout: layout
        )
        if resp.exitCode != 0 && resp.stderr.contains("are not authorized by any active git profile") {
            let tmpParent = ensureRelayRootDirectory(layout: layout, fallbackTmp: true)
            let tmpStaging = tmpParent.appendingPathComponent("clone-\(UUID().uuidString)")
            defer { try? FileManager.default.removeItem(at: tmpStaging) }
            var tmpArgs = subArgs
            if positionals.count >= 2, let destIdx = tmpArgs.lastIndex(of: positionals[1]) {
                tmpArgs[destIdx] = tmpStaging.path
            } else {
                tmpArgs.append(tmpStaging.path)
            }
            resp = AirlockClient.send(
                AirlockRequest(kind: .git, cwd: tmpParent.path, timeoutSeconds: timeoutSeconds, gitArgs: ["clone"] + tmpArgs),
                layout: layout
            )
            if resp.exitCode == 0 {
                do {
                    try FileManager.default.createDirectory(at: finalDest.deletingLastPathComponent(), withIntermediateDirectories: true)
                    try FileManager.default.moveItem(at: tmpStaging, to: finalDest)
                } catch {
                    return AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch clone move failed: \(error)\n")
                }
            }
            return resp
        }

        if resp.exitCode == 0 {
            do {
                try FileManager.default.createDirectory(at: finalDest.deletingLastPathComponent(), withIntermediateDirectories: true)
                try FileManager.default.moveItem(at: stagingDir, to: finalDest)
            } catch {
                return AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch clone move failed: \(error)\n")
            }
        }
        return resp
    }

    // MARK: - Relay Repository Helpers

    private static func ensureRelayRootDirectory(layout: AirlockLayout, fallbackTmp: Bool) -> URL {
        let dir: URL
        if fallbackTmp {
            dir = URL(fileURLWithPath: "/tmp", isDirectory: true)
                .appendingPathComponent("sidehatch-relay-\(getuid())", isDirectory: true)
        } else {
            dir = layout.baseDir.appendingPathComponent("git-relay", isDirectory: true)
        }
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        chmod(dir.path, 0o700)
        return dir
    }

    private static func sendRelayGitRequest(
        subcmdAndArgs: [String],
        preferredCwd: String,
        fallbackTmpCwd: String,
        layout: AirlockLayout,
        timeoutSeconds: Double
    ) -> AirlockResponse {
        let resp = AirlockClient.send(
            AirlockRequest(kind: .git, cwd: preferredCwd, timeoutSeconds: timeoutSeconds, gitArgs: subcmdAndArgs),
            layout: layout
        )
        if resp.exitCode != 0 && resp.stderr.contains("are not authorized by any active git profile") {
            return AirlockClient.send(
                AirlockRequest(kind: .git, cwd: fallbackTmpCwd, timeoutSeconds: timeoutSeconds, gitArgs: subcmdAndArgs),
                layout: layout
            )
        }
        return resp
    }

    private static func relayDirectoryURL(in rootDir: URL, commonGitDir: String) -> URL {
        let hashHex = SHA256.hash(data: Data(commonGitDir.utf8)).prefix(12).map { String(format: "%02x", $0) }.joined()
        return rootDir.appendingPathComponent("common-\(hashHex).git", isDirectory: true)
    }

    /// Initializes and seeds the shared common bare relay under an already-held exclusive `flock`.
    /// Optimized for multi-GiB monorepos (e.g. 1.6 GiB `fkvsql/.git`): seeds remote tracking refs only once on
    /// cold relay initialization and skips redundant local pushes on subsequent `git fetch` invocations.
    private static func configureLockedRelayRepo(
        relayURL: URL,
        repoTop: String,
        remoteName: String,
        remoteURL: String,
        currBranch: String?,
        seedAllLocalHeads: Bool,
        realGitPath: String,
        env: [String: String],
        localSyncTimeout: Double
    ) -> Bool {
        let relayPath = relayURL.path
        if !FileManager.default.fileExists(atPath: relayURL.appendingPathComponent("HEAD").path) {
            let initRes = ProcessRunner.runSubprocess(
                executable: realGitPath,
                args: ["init", "--bare", "--quiet", relayPath],
                cwd: relayURL.deletingLastPathComponent().path,
                env: env,
                timeout: 15
            )
            guard initRes.exitCode == 0 else { return false }
        }

        _ = ProcessRunner.runSubprocess(
            executable: realGitPath,
            args: ["-C", relayPath, "config", "remote.\(remoteName).url", remoteURL],
            cwd: relayPath,
            env: env,
            timeout: 5
        )
        _ = ProcessRunner.runSubprocess(
            executable: realGitPath,
            args: ["-C", relayPath, "config", "remote.\(remoteName).fetch", "+refs/heads/*:refs/remotes/\(remoteName)/*"],
            cwd: relayPath,
            env: env,
            timeout: 5
        )

        let relayAlreadyWarm = hasRefsUnder(repoDir: relayPath, prefix: "refs/remotes/\(remoteName)", realGitPath: realGitPath, env: env)
            || hasRefsUnder(repoDir: relayPath, prefix: "refs/heads", realGitPath: realGitPath, env: env)
            || hasRefsUnder(repoDir: relayPath, prefix: "refs/sidehatch_seed", realGitPath: realGitPath, env: env)

        var pushSpecs: [String] = []
        if seedAllLocalHeads {
            if let branch = currBranch {
                pushSpecs.append("+refs/heads/\(branch):refs/heads/\(branch)")
            } else if hasRefsUnder(repoDir: repoTop, prefix: "refs/heads", realGitPath: realGitPath, env: env) {
                pushSpecs.append("+refs/heads/*:refs/heads/*")
            } else {
                pushSpecs.append("+HEAD:refs/heads/__sidehatch_detached")
            }
            if hasRefsUnder(repoDir: repoTop, prefix: "refs/tags", realGitPath: realGitPath, env: env) && !relayAlreadyWarm {
                pushSpecs.append("+refs/tags/*:refs/tags/*")
            }
        } else if !relayAlreadyWarm {
            if let branch = currBranch {
                pushSpecs.append("+refs/heads/\(branch):refs/sidehatch_seed/heads/\(branch)")
            }
        }

        if !relayAlreadyWarm && hasRefsUnder(repoDir: repoTop, prefix: "refs/remotes/\(remoteName)", realGitPath: realGitPath, env: env) {
            pushSpecs.append("+refs/remotes/\(remoteName)/*:refs/remotes/\(remoteName)/*")
        }

        if !pushSpecs.isEmpty {
            _ = ProcessRunner.runSubprocess(
                executable: realGitPath,
                args: ["-C", repoTop, "push", "--quiet", "--thin", "--force", relayPath] + pushSpecs,
                cwd: repoTop,
                env: env,
                timeout: localSyncTimeout
            )
        }

        if let branch = currBranch {
            _ = ProcessRunner.runSubprocess(
                executable: realGitPath,
                args: ["-C", relayPath, "symbolic-ref", "HEAD", "refs/heads/\(branch)"],
                cwd: relayPath,
                env: env,
                timeout: 5
            )
            if let upRem = gitConfigGet(repoDir: repoTop, key: "branch.\(branch).remote", realGitPath: realGitPath, env: env) {
                _ = ProcessRunner.runSubprocess(
                    executable: realGitPath,
                    args: ["-C", relayPath, "config", "branch.\(branch).remote", upRem],
                    cwd: relayPath,
                    env: env,
                    timeout: 5
                )
            }
            if let upMerge = gitConfigGet(repoDir: repoTop, key: "branch.\(branch).merge", realGitPath: realGitPath, env: env) {
                _ = ProcessRunner.runSubprocess(
                    executable: realGitPath,
                    args: ["-C", relayPath, "config", "branch.\(branch).merge", upMerge],
                    cwd: relayPath,
                    env: env,
                    timeout: 5
                )
            }
        }

        return true
    }

    private static func executeWithLockedRelayRepo(
        repoTop: String,
        commonGitDir: String,
        remoteName: String,
        remoteURL: String,
        currBranch: String?,
        seedAllLocalHeads: Bool,
        realGitPath: String,
        cleanEnv: [String: String],
        layout: AirlockLayout,
        timeoutSeconds: Double,
        block: (String) -> AirlockResponse
    ) -> (relayPath: String, response: AirlockResponse)? {
        let localSyncTimeout = max(300.0, min(1800.0, timeoutSeconds))
        let primaryRoot = ensureRelayRootDirectory(layout: layout, fallbackTmp: false)
        let primaryURL = relayDirectoryURL(in: primaryRoot, commonGitDir: commonGitDir)
        try? FileManager.default.createDirectory(at: primaryURL, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])

        let primaryAttempt: AirlockResponse? = withExclusiveRelayLock(relayPath: primaryURL.path, timeoutSeconds: timeoutSeconds) {
            guard configureLockedRelayRepo(
                relayURL: primaryURL,
                repoTop: repoTop,
                remoteName: remoteName,
                remoteURL: remoteURL,
                currBranch: currBranch,
                seedAllLocalHeads: seedAllLocalHeads,
                realGitPath: realGitPath,
                env: cleanEnv,
                localSyncTimeout: localSyncTimeout
            ) else {
                return AirlockResponse(ok: false, exitCode: 1, stderr: "Sidehatch git: failed initializing relay repo.\n")
            }
            return block(primaryURL.path)
        }

        guard let resp = primaryAttempt else {
            return nil
        }

        if resp.exitCode != 0 && resp.stderr.contains("are not authorized by any active git profile") {
            let tmpRoot = ensureRelayRootDirectory(layout: layout, fallbackTmp: true)
            let tmpURL = relayDirectoryURL(in: tmpRoot, commonGitDir: commonGitDir)
            try? FileManager.default.createDirectory(at: tmpURL, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let tmpAttempt: AirlockResponse? = withExclusiveRelayLock(relayPath: tmpURL.path, timeoutSeconds: timeoutSeconds) {
                guard configureLockedRelayRepo(
                    relayURL: tmpURL,
                    repoTop: repoTop,
                    remoteName: remoteName,
                    remoteURL: remoteURL,
                    currBranch: currBranch,
                    seedAllLocalHeads: seedAllLocalHeads,
                    realGitPath: realGitPath,
                    env: cleanEnv,
                    localSyncTimeout: localSyncTimeout
                ) else {
                    return resp
                }
                return block(tmpURL.path)
            }
            if let tmpResp = tmpAttempt {
                return (tmpURL.path, tmpResp)
            }
        }
        return (primaryURL.path, resp)
    }

    private static func syncFetchedRefsBackToWorkspace(
        relayPath: String,
        repoTop: String,
        remoteName: String,
        prune: Bool,
        realGitPath: String,
        env: [String: String]
    ) {
        var specs: [String] = []
        if hasRefsUnder(repoDir: relayPath, prefix: "refs/remotes/\(remoteName)", realGitPath: realGitPath, env: env) {
            specs.append("+refs/remotes/\(remoteName)/*:refs/remotes/\(remoteName)/*")
        }
        if hasRefsUnder(repoDir: relayPath, prefix: "refs/tags", realGitPath: realGitPath, env: env) {
            specs.append("+refs/tags/*:refs/tags/*")
        }
        if !specs.isEmpty {
            var fetchArgs = ["-C", repoTop, "fetch", "--quiet"]
            if prune { fetchArgs.append("--prune") }
            fetchArgs.append(relayPath)
            fetchArgs.append(contentsOf: specs)
            _ = ProcessRunner.runSubprocess(
                executable: realGitPath,
                args: fetchArgs,
                cwd: repoTop,
                env: env,
                timeout: 120
            )
        }

        let relayFetchHead = URL(fileURLWithPath: relayPath).appendingPathComponent("FETCH_HEAD")
        if FileManager.default.fileExists(atPath: relayFetchHead.path) {
            let gitDirRes = ProcessRunner.runSubprocess(
                executable: realGitPath,
                args: ["-C", repoTop, "rev-parse", "--git-dir"],
                cwd: repoTop,
                env: env,
                timeout: 5
            )
            let rawGitDir = gitDirRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            if gitDirRes.exitCode == 0 && !rawGitDir.isEmpty {
                let dstGitDir = rawGitDir.hasPrefix("/")
                    ? URL(fileURLWithPath: rawGitDir)
                    : URL(fileURLWithPath: repoTop).appendingPathComponent(rawGitDir)
                let dstFetchHead = dstGitDir.appendingPathComponent("FETCH_HEAD")
                if let content = try? Data(contentsOf: relayFetchHead) {
                    try? content.write(to: dstFetchHead, options: .atomic)
                }
            }
        }
    }

    // MARK: - Local Git Queries

    private static func cleanLocalGitEnv(excludingDir: String) -> [String: String] {
        var env = ProcessInfo.processInfo.environment
        let excludedCanonical = PathUtils.canonicalPath(excludingDir)
        let filteredPaths = (env["PATH"] ?? "")
            .split(separator: ":")
            .map(String.init)
            .filter { PathUtils.canonicalPath($0) != excludedCanonical }
        let fallbackDirs = ExecutionEngine.defaultSearchDirectories().map(\.path)
        var merged = filteredPaths
        for d in fallbackDirs where !merged.contains(d) && PathUtils.canonicalPath(d) != excludedCanonical {
            merged.append(d)
        }
        env["PATH"] = merged.joined(separator: ":")
        env["GIT_TERMINAL_PROMPT"] = "0"
        return env
    }

    /// Returns `(repoToplevelOrBareDir, canonicalCommonGitDir)` so all linked worktrees share one relay.
    private static func resolveRepoAndCommonGitDir(
        workDir: String,
        realGitPath: String,
        env: [String: String]
    ) -> (repoTop: String, commonGitDir: String)? {
        let commonRes = ProcessRunner.runSubprocess(
            executable: realGitPath,
            args: ["-C", workDir, "rev-parse", "--path-format=absolute", "--git-common-dir"],
            cwd: workDir,
            env: env,
            timeout: 5
        )
        let commonStr = commonRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        guard commonRes.exitCode == 0, !commonStr.isEmpty else {
            return nil
        }
        let canonicalCommon = PathUtils.standardizedWithoutTouchingDisk(commonStr)

        let top = ProcessRunner.runSubprocess(
            executable: realGitPath,
            args: ["-C", workDir, "rev-parse", "--show-toplevel"],
            cwd: workDir,
            env: env,
            timeout: 5
        )
        let topStr = top.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        if top.exitCode == 0 && !topStr.isEmpty {
            return (topStr, canonicalCommon)
        }
        let bare = ProcessRunner.runSubprocess(
            executable: realGitPath,
            args: ["-C", workDir, "rev-parse", "--is-bare-repository"],
            cwd: workDir,
            env: env,
            timeout: 5
        )
        if bare.exitCode == 0 && bare.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == "true" {
            return (workDir, canonicalCommon)
        }
        return nil
    }

    private static func currentSymbolicBranch(repoDir: String, realGitPath: String, env: [String: String]) -> String? {
        let res = ProcessRunner.runSubprocess(
            executable: realGitPath,
            args: ["-C", repoDir, "symbolic-ref", "--quiet", "--short", "HEAD"],
            cwd: repoDir,
            env: env,
            timeout: 5
        )
        let name = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        return (res.exitCode == 0 && !name.isEmpty) ? name : nil
    }

    private static func gitConfigGet(repoDir: String, key: String, realGitPath: String, env: [String: String]) -> String? {
        let res = ProcessRunner.runSubprocess(
            executable: realGitPath,
            args: ["-C", repoDir, "config", "--get", key],
            cwd: repoDir,
            env: env,
            timeout: 5
        )
        let val = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        return (res.exitCode == 0 && !val.isEmpty) ? val : nil
    }

    private static func resolveDefaultRemote(repoDir: String, realGitPath: String, env: [String: String]) -> String {
        if let branch = currentSymbolicBranch(repoDir: repoDir, realGitPath: realGitPath, env: env),
           let rem = gitConfigGet(repoDir: repoDir, key: "branch.\(branch).remote", realGitPath: realGitPath, env: env) {
            return rem
        }
        return "origin"
    }

    private static func resolveLocalRemoteURL(repoDir: String, remote: String, push: Bool, realGitPath: String, env: [String: String]) -> String? {
        var args = ["-C", repoDir, "remote", "get-url"]
        if push { args.append("--push") }
        args.append(remote)
        let res = ProcessRunner.runSubprocess(executable: realGitPath, args: args, cwd: repoDir, env: env, timeout: 5)
        let url = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        return (res.exitCode == 0 && !url.isEmpty) ? url : nil
    }

    private static func hasRefsUnder(repoDir: String, prefix: String, realGitPath: String, env: [String: String]) -> Bool {
        let res = ProcessRunner.runSubprocess(
            executable: realGitPath,
            args: ["-C", repoDir, "for-each-ref", "--count=1", prefix],
            cwd: repoDir,
            env: env,
            timeout: 5
        )
        return res.exitCode == 0 && !res.stdout.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private static func inferPushedRemoteBranch(positionals: [String], localBranch: String) -> String {
        guard positionals.count >= 2 else { return localBranch }
        let spec = positionals[1]
        if let colon = spec.firstIndex(of: ":") {
            let rhs = String(spec[spec.index(after: colon)...])
            if rhs.hasPrefix("refs/heads/") {
                return String(rhs.dropFirst("refs/heads/".count))
            }
            return rhs.isEmpty ? localBranch : rhs
        }
        return spec == "HEAD" ? localBranch : spec
    }
}
