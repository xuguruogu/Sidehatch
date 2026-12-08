import Foundation

public enum PathUtils {
    private static let tccProtectedHomeFolders: Set<String> = [
        "Documents", "Downloads", "Desktop", "Movies", "Music", "Pictures"
    ]

    public static func realUserHome() -> String {
        if let pw = getpwuid(getuid()), let dir = pw.pointee.pw_dir {
            return String(cString: dir)
        }
        return NSHomeDirectory()
    }

    public static func expandTilde(_ path: String, homeDir: String? = nil) -> String {
        let home = homeDir ?? realUserHome()
        if path == "~" {
            return home
        }
        if path.hasPrefix("~/") {
            return home + String(path.dropFirst(1))
        }
        return path
    }

    /// Pure string path normalization (including macOS `/tmp`, `/var`, `/etc` -> `/private/...` symlinks)
    /// without performing filesystem `getattrlist`/`realpath` syscalls that could trigger macOS TCC prompts
    /// on untouched folders like `~/Downloads` or `~/Documents`.
    public static func standardizedWithoutTouchingDisk(_ path: String, homeDir: String? = nil) -> String {
        let expanded = expandTilde(path, homeDir: homeDir)
        var std = (expanded as NSString).standardizingPath
        for prefix in ["/tmp", "/var", "/etc"] {
            if std == prefix {
                std = "/private" + prefix
                break
            } else if std.hasPrefix(prefix + "/") {
                std = "/private" + std
                break
            }
        }
        return std
    }

    public static func isInsideTCCProtectedHomeFolder(_ rawPath: String, homeDir: String? = nil) -> Bool {
        let home = standardizedWithoutTouchingDisk(homeDir ?? realUserHome(), homeDir: homeDir)
        let target = standardizedWithoutTouchingDisk(rawPath, homeDir: home)
        guard target.hasPrefix(home + "/") else { return false }
        let rel = String(target.dropFirst(home.count + 1))
        guard let top = rel.split(separator: "/").first else { return false }
        return tccProtectedHomeFolders.contains(String(top))
    }

    public static func canonicalPath(_ path: String, homeDir: String? = nil) -> String {
        let expanded = expandTilde(path, homeDir: homeDir)
        return URL(fileURLWithPath: expanded).resolvingSymlinksInPath().standardized.path
    }

    /// Ensures a workspace or download directory is under allowed roots and not inside
    /// hidden home dot-directories or macOS Library directories.
    /// Avoids calling `resolvingSymlinksInPath()` on unmatched TCC-protected roots (`~/Downloads`, `~/Documents`).
    public static func isSafeWorkspacePath(
        _ rawPath: String,
        allowedRoots: [String],
        homeDir: String? = nil
    ) -> (ok: Bool, resolved: String, error: String?) {
        let home = canonicalPath(homeDir ?? realUserHome(), homeDir: homeDir)
        let resolved = canonicalPath(rawPath, homeDir: home)

        if resolved == home || resolved.hasPrefix(home + "/") {
            let rel = String(resolved.dropFirst(home.count)).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            if let first = rel.split(separator: "/").first {
                if first.hasPrefix(".") || first == "Library" {
                    return (false, resolved, "refusing access inside protected home directory: \(resolved)")
                }
            }
        }

        let normalizedRoots = allowedRoots.map { root -> String in
            let pureStd = standardizedWithoutTouchingDisk(root, homeDir: home)
            if isInsideTCCProtectedHomeFolder(pureStd, homeDir: home) {
                return pureStd
            }
            return canonicalPath(root, homeDir: home)
        }

        let matched = normalizedRoots.contains { root in
            resolved == root || resolved.hasPrefix(root + "/")
        }
        if !matched {
            return (false, resolved, "path \(resolved) is outside allowed roots \(normalizedRoots)")
        }
        return (true, resolved, nil)
    }

    public static func isInsideDirectory(_ filePath: String, directory: String, homeDir: String? = nil) -> Bool {
        let home = homeDir ?? realUserHome()
        let fileCanonical = canonicalPath(filePath, homeDir: home)
        let dirCanonical = isInsideTCCProtectedHomeFolder(directory, homeDir: home)
            ? standardizedWithoutTouchingDisk(directory, homeDir: home)
            : canonicalPath(directory, homeDir: home)
        return fileCanonical == dirCanonical || fileCanonical.hasPrefix(dirCanonical + "/")
    }
}

public enum HostMatcher {
    public static func normalizeHost(_ rawHost: String) -> String {
        var host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if host.hasPrefix("[") {
            if let closeIdx = host.firstIndex(of: "]") {
                return String(host[host.index(after: host.startIndex)..<closeIdx])
            }
        }
        if let colonIdx = host.firstIndex(of: ":") {
            host = String(host[..<colonIdx])
        }
        if host.hasSuffix(".") {
            host.removeLast()
        }
        return host
    }

    public static func matches(host rawHost: String, patterns: [String]) -> Bool {
        let host = normalizeHost(rawHost)
        guard !host.isEmpty else { return false }

        for rawPattern in patterns {
            let pattern = rawPattern.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if pattern.isEmpty { continue }
            if pattern.hasPrefix("*.") {
                let suffix = String(pattern.dropFirst(2))
                if !suffix.isEmpty && (host == suffix || host.hasSuffix("." + suffix)) {
                    return true
                }
            } else if normalizeHost(pattern) == host {
                return true
            }
        }
        return false
    }

    /// Parses SSH (`git@host:org/repo.git`, `ssh://git@host/...`) and HTTPS (`https://host/...`) Git remote URLs.
    public static func extractGitHost(_ remoteURL: String) -> String? {
        let trimmed = remoteURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        if trimmed.contains("://"), let url = URL(string: trimmed), let scheme = url.scheme?.lowercased() {
            guard scheme == "https" || scheme == "ssh" else { return nil }
            return url.host.map { normalizeHost($0) }
        }

        // SCP-style syntax: user@host:path
        if let atIdx = trimmed.firstIndex(of: "@"),
           let colonIdx = trimmed[atIdx...].firstIndex(of: ":") {
            let user = String(trimmed[..<atIdx])
            let host = String(trimmed[trimmed.index(after: atIdx)..<colonIdx])
            let path = String(trimmed[trimmed.index(after: colonIdx)...])
            if !user.isEmpty && !host.isEmpty && !path.isEmpty && !host.contains("/") {
                return normalizeHost(host)
            }
        }
        return nil
    }

    public static func globMatch(text: String, pattern: String) -> Bool {
        let escaped = NSRegularExpression.escapedPattern(for: pattern)
            .replacingOccurrences(of: "\\*", with: ".*")
            .replacingOccurrences(of: "\\?", with: ".")
        guard let regex = try? NSRegularExpression(pattern: "^\(escaped)$", options: [.caseInsensitive]) else {
            return false
        }
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        return regex.firstMatch(in: text, options: [], range: range) != nil
    }
}
