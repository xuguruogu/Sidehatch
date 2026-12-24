import Foundation

public enum AccessTier: String, Codable, Sendable {
    case read
    case write
}

public enum ProfileKind: String, Codable, Sendable {
    case git
    case http
    case proxiedExec = "proxied-exec"
}

public enum MenuBarClickMode: String, Codable, Equatable, Sendable {
    case standardMenu = "standard"
    case toggleKeepAwake = "keep_awake"
    case toggleAirlock = "airlock"
}

public enum KeepAwakeState: Equatable, Sendable {
    case off
    case timed(until: Date)
    case indefinite

    public func isActive(at now: Date = Date()) -> Bool {
        switch self {
        case .off:
            return false
        case .timed(let until):
            return now < until
        case .indefinite:
            return true
        }
    }

    public func manifestLabel(at now: Date = Date()) -> String {
        switch self {
        case .off:
            return "off"
        case .timed(let until):
            if now >= until { return "off" }
            let remaining = Int(until.timeIntervalSince(now))
            return "awake_for_\(remaining)s"
        case .indefinite:
            return "indefinite"
        }
    }

    public func persistedRepresentation() -> (mode: String, until: TimeInterval?) {
        switch self {
        case .off:
            return ("off", nil)
        case .timed(let until):
            return ("timed", until.timeIntervalSince1970)
        case .indefinite:
            return ("indefinite", nil)
        }
    }

    public static func fromPersisted(mode: String, until: TimeInterval?, now: Date = Date()) -> KeepAwakeState {
        switch mode {
        case "indefinite":
            return .indefinite
        case "timed":
            if let ts = until {
                let date = Date(timeIntervalSince1970: ts)
                if date > now {
                    return .timed(until: date)
                }
            }
            return .off
        default:
            return .off
        }
    }
}

public struct AuthHeaderSpec: Codable, Equatable, Sendable {
    public var headerName: String
    public var valueTemplate: String
    public var secretName: String

    public init(headerName: String, valueTemplate: String = "{{secret}}", secretName: String) {
        self.headerName = headerName
        self.valueTemplate = valueTemplate
        self.secretName = secretName
    }
}

public struct CapabilityProfile: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var displayName: String
    public var enabled: Bool
    public var allowWrites: Bool
    public var kind: ProfileKind
    public var allowedHosts: [String]

    // Git settings
    public var workspaceRoots: [String]

    // HTTP settings
    public var baseURL: String?
    public var auth: AuthHeaderSpec?
    public var readPostPathPatterns: [String]
    public var allowedOutputRoots: [String]

    // Proxied-exec settings
    public var allowedDirectories: [String]
    public var allowedExecutables: [String]
    public var blockedFilenames: [String]
    public var envSecrets: [String: String]
    public var envFiles: [String]
    public var writeKeywords: [String]
    public var enforceChildSandbox: Bool

    public init(
        id: String,
        displayName: String,
        enabled: Bool = true,
        allowWrites: Bool = true,
        kind: ProfileKind,
        allowedHosts: [String],
        workspaceRoots: [String] = ["~/Documents", "/tmp"],
        baseURL: String? = nil,
        auth: AuthHeaderSpec? = nil,
        readPostPathPatterns: [String] = [],
        allowedOutputRoots: [String] = ["/tmp", "~/Downloads", "~/Documents"],
        allowedDirectories: [String] = [],
        allowedExecutables: [String] = [],
        blockedFilenames: [String] = ["hot_reload.py"],
        envSecrets: [String: String] = [:],
        envFiles: [String] = [],
        writeKeywords: [String] = [
            "push", "create", "delete", "remove", "update", "merge",
            "start", "stop", "retry", "review", "upload", "publish",
            "branch-create", "mr-create", "mr-merge", "mr-comment", "mr-review"
        ],
        enforceChildSandbox: Bool = true
    ) {
        self.id = id
        self.displayName = displayName
        self.enabled = enabled
        self.allowWrites = allowWrites
        self.kind = kind
        self.allowedHosts = allowedHosts
        self.workspaceRoots = workspaceRoots
        self.baseURL = baseURL
        self.auth = auth
        self.readPostPathPatterns = readPostPathPatterns
        self.allowedOutputRoots = allowedOutputRoots
        self.allowedDirectories = allowedDirectories
        self.allowedExecutables = allowedExecutables
        self.blockedFilenames = blockedFilenames
        self.envSecrets = envSecrets
        self.envFiles = envFiles
        self.writeKeywords = writeKeywords
        self.enforceChildSandbox = enforceChildSandbox
    }
}

public struct PolicyStoreData: Codable, Equatable, Sendable {
    public var version: Int
    public var bootInReadOnly: Bool
    public var rememberWriteModeAcrossRestarts: Bool
    public var persistedMasterActive: Bool
    public var persistedWriteMode: String
    public var persistedWriteUntil: TimeInterval?
    public var classicCaffeineClick: Bool
    public var menuBarClickMode: MenuBarClickMode
    public var promptOnLockedWrite: Bool
    public var preventSleepDuringTasks: Bool
    public var keepAwakePreventDisplaySleep: Bool
    public var persistedKeepAwakeMode: String
    public var persistedKeepAwakeUntil: TimeInterval?
    public var profiles: [CapabilityProfile]

    public init(
        version: Int = 2,
        bootInReadOnly: Bool = false,
        rememberWriteModeAcrossRestarts: Bool = true,
        persistedMasterActive: Bool = true,
        persistedWriteMode: String = "locked",
        persistedWriteUntil: TimeInterval? = nil,
        classicCaffeineClick: Bool = false,
        menuBarClickMode: MenuBarClickMode? = nil,
        promptOnLockedWrite: Bool = true,
        preventSleepDuringTasks: Bool = true,
        keepAwakePreventDisplaySleep: Bool = true,
        persistedKeepAwakeMode: String = "off",
        persistedKeepAwakeUntil: TimeInterval? = nil,
        profiles: [CapabilityProfile] = []
    ) {
        self.version = version
        self.bootInReadOnly = bootInReadOnly
        self.rememberWriteModeAcrossRestarts = rememberWriteModeAcrossRestarts
        self.persistedMasterActive = persistedMasterActive
        self.persistedWriteMode = persistedWriteMode
        self.persistedWriteUntil = persistedWriteUntil
        self.classicCaffeineClick = classicCaffeineClick
        self.menuBarClickMode = menuBarClickMode ?? (classicCaffeineClick ? .toggleAirlock : .standardMenu)
        self.promptOnLockedWrite = promptOnLockedWrite
        self.preventSleepDuringTasks = preventSleepDuringTasks
        self.keepAwakePreventDisplaySleep = keepAwakePreventDisplaySleep
        self.persistedKeepAwakeMode = persistedKeepAwakeMode
        self.persistedKeepAwakeUntil = persistedKeepAwakeUntil
        self.profiles = profiles
    }

    enum CodingKeys: String, CodingKey {
        case version
        case bootInReadOnly
        case rememberWriteModeAcrossRestarts
        case persistedMasterActive
        case persistedWriteMode
        case persistedWriteUntil
        case classicCaffeineClick
        case menuBarClickMode
        case promptOnLockedWrite
        case preventSleepDuringTasks
        case keepAwakePreventDisplaySleep
        case persistedKeepAwakeMode
        case persistedKeepAwakeUntil
        case profiles
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.version = try c.decodeIfPresent(Int.self, forKey: .version) ?? 2
        self.bootInReadOnly = try c.decodeIfPresent(Bool.self, forKey: .bootInReadOnly) ?? false
        self.rememberWriteModeAcrossRestarts = try c.decodeIfPresent(Bool.self, forKey: .rememberWriteModeAcrossRestarts) ?? true
        self.persistedMasterActive = try c.decodeIfPresent(Bool.self, forKey: .persistedMasterActive) ?? true
        self.persistedWriteMode = try c.decodeIfPresent(String.self, forKey: .persistedWriteMode) ?? "indefinite"
        self.persistedWriteUntil = try c.decodeIfPresent(TimeInterval.self, forKey: .persistedWriteUntil)
        let classic = try c.decodeIfPresent(Bool.self, forKey: .classicCaffeineClick) ?? false
        self.classicCaffeineClick = classic
        self.menuBarClickMode = try c.decodeIfPresent(MenuBarClickMode.self, forKey: .menuBarClickMode)
            ?? (classic ? .toggleAirlock : .standardMenu)
        self.promptOnLockedWrite = try c.decodeIfPresent(Bool.self, forKey: .promptOnLockedWrite) ?? true
        self.preventSleepDuringTasks = try c.decodeIfPresent(Bool.self, forKey: .preventSleepDuringTasks) ?? true
        self.keepAwakePreventDisplaySleep = try c.decodeIfPresent(Bool.self, forKey: .keepAwakePreventDisplaySleep) ?? true
        self.persistedKeepAwakeMode = try c.decodeIfPresent(String.self, forKey: .persistedKeepAwakeMode) ?? "off"
        self.persistedKeepAwakeUntil = try c.decodeIfPresent(TimeInterval.self, forKey: .persistedKeepAwakeUntil)
        self.profiles = try c.decodeIfPresent([CapabilityProfile].self, forKey: .profiles) ?? []
    }
}

public struct ProposedSecretSpec: Codable, Equatable, Sendable {
    public var secretName: String
    public var description: String
    public var hostImportHint: String?

    public init(secretName: String, description: String, hostImportHint: String? = nil) {
        self.secretName = secretName
        self.description = description
        self.hostImportHint = hostImportHint
    }
}

public struct PolicyProposal: Codable, Equatable, Sendable {
    public var id: String
    public var reason: String
    public var cwd: String?
    public var requestedSecrets: [ProposedSecretSpec]
    public var profiles: [CapabilityProfile]

    public init(
        id: String = UUID().uuidString,
        reason: String,
        cwd: String? = nil,
        requestedSecrets: [ProposedSecretSpec] = [],
        profiles: [CapabilityProfile]
    ) {
        self.id = id
        self.reason = reason
        self.cwd = cwd
        self.requestedSecrets = requestedSecrets
        self.profiles = profiles
    }
}

public enum WriteValveState: Equatable, Sendable {
    case locked
    case timed(until: Date)
    case indefinite

    public func isUnlocked(at now: Date = Date()) -> Bool {
        switch self {
        case .locked:
            return false
        case .timed(let until):
            return now < until
        case .indefinite:
            return true
        }
    }

    public func manifestLabel(at now: Date = Date()) -> String {
        switch self {
        case .locked:
            return "locked"
        case .timed(let until):
            if now >= until { return "locked" }
            let remaining = Int(until.timeIntervalSince(now))
            return "unlocked_for_\(remaining)s"
        case .indefinite:
            return "indefinite"
        }
    }

    public func persistedRepresentation() -> (mode: String, until: TimeInterval?) {
        switch self {
        case .locked:
            return ("locked", nil)
        case .timed(let until):
            return ("timed", until.timeIntervalSince1970)
        case .indefinite:
            return ("indefinite", nil)
        }
    }

    public static func fromPersisted(mode: String, until: TimeInterval?, now: Date = Date()) -> WriteValveState {
        switch mode {
        case "indefinite":
            return .indefinite
        case "timed":
            if let ts = until {
                let date = Date(timeIntervalSince1970: ts)
                if date > now {
                    return .timed(until: date)
                }
            }
            return .locked
        default:
            return .locked
        }
    }
}

public struct PublicProfileSummary: Codable, Equatable, Sendable {
    public var id: String
    public var displayName: String
    public var enabled: Bool
    public var allowWrites: Bool
    public var kind: ProfileKind
    public var allowedHosts: [String]
    public var baseURL: String?
    public var allowedDirectories: [String]
    public var allowedExecutables: [String]

    public init(from profile: CapabilityProfile, homeDir: String) {
        self.id = profile.id
        self.displayName = profile.displayName
        self.enabled = profile.enabled
        self.allowWrites = profile.allowWrites
        self.kind = profile.kind
        self.allowedHosts = profile.allowedHosts
        self.baseURL = profile.baseURL
        self.allowedDirectories = profile.allowedDirectories.map { PathUtils.expandTilde($0, homeDir: homeDir) }
        self.allowedExecutables = profile.allowedExecutables.map { PathUtils.expandTilde($0, homeDir: homeDir) }
    }
}

public struct PublicManifest: Codable, Equatable, Sendable {
    public var version: Int
    public var updatedAt: TimeInterval
    public var daemonPID: Int32
    public var masterActive: Bool
    public var writeValve: String
    public var keepAwake: String
    public var keepAwakePreventDisplaySleep: Bool
    public var preventSleepDuringTasks: Bool
    public var activeRequests: Int
    public var queuedRequests: Int
    public var maxConcurrentExec: Int
    public var activeBackgroundJobs: Int
    public var sleepAssertionActive: Bool
    public var displaySleepAssertionActive: Bool
    public var shimsDirectory: String
    public var binDirectory: String
    public var envScriptPath: String
    public var profiles: [PublicProfileSummary]

    public init(
        version: Int = 3,
        updatedAt: TimeInterval = Date().timeIntervalSince1970,
        daemonPID: Int32,
        masterActive: Bool,
        writeValve: String,
        keepAwake: String = "off",
        keepAwakePreventDisplaySleep: Bool = true,
        preventSleepDuringTasks: Bool = true,
        activeRequests: Int = 0,
        queuedRequests: Int = 0,
        maxConcurrentExec: Int = 32,
        activeBackgroundJobs: Int = 0,
        sleepAssertionActive: Bool = false,
        displaySleepAssertionActive: Bool = false,
        shimsDirectory: String,
        binDirectory: String,
        envScriptPath: String,
        profiles: [PublicProfileSummary]
    ) {
        self.version = version
        self.updatedAt = updatedAt
        self.daemonPID = daemonPID
        self.masterActive = masterActive
        self.writeValve = writeValve
        self.keepAwake = keepAwake
        self.keepAwakePreventDisplaySleep = keepAwakePreventDisplaySleep
        self.preventSleepDuringTasks = preventSleepDuringTasks
        self.activeRequests = activeRequests
        self.queuedRequests = queuedRequests
        self.maxConcurrentExec = maxConcurrentExec
        self.activeBackgroundJobs = activeBackgroundJobs
        self.sleepAssertionActive = sleepAssertionActive
        self.displaySleepAssertionActive = displaySleepAssertionActive
        self.shimsDirectory = shimsDirectory
        self.binDirectory = binDirectory
        self.envScriptPath = envScriptPath
        self.profiles = profiles
    }

    enum CodingKeys: String, CodingKey {
        case version, updatedAt, daemonPID, masterActive, writeValve
        case keepAwake, keepAwakePreventDisplaySleep, preventSleepDuringTasks
        case activeRequests, queuedRequests, maxConcurrentExec
        case activeBackgroundJobs, sleepAssertionActive, displaySleepAssertionActive
        case shimsDirectory, binDirectory, envScriptPath, profiles
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.version = try c.decodeIfPresent(Int.self, forKey: .version) ?? 3
        self.updatedAt = try c.decodeIfPresent(TimeInterval.self, forKey: .updatedAt) ?? 0
        self.daemonPID = try c.decode(Int32.self, forKey: .daemonPID)
        self.masterActive = try c.decode(Bool.self, forKey: .masterActive)
        self.writeValve = try c.decode(String.self, forKey: .writeValve)
        self.keepAwake = try c.decodeIfPresent(String.self, forKey: .keepAwake) ?? "off"
        self.keepAwakePreventDisplaySleep = try c.decodeIfPresent(Bool.self, forKey: .keepAwakePreventDisplaySleep) ?? true
        self.preventSleepDuringTasks = try c.decodeIfPresent(Bool.self, forKey: .preventSleepDuringTasks) ?? true
        self.activeRequests = try c.decodeIfPresent(Int.self, forKey: .activeRequests) ?? 0
        self.queuedRequests = try c.decodeIfPresent(Int.self, forKey: .queuedRequests) ?? 0
        self.maxConcurrentExec = try c.decodeIfPresent(Int.self, forKey: .maxConcurrentExec) ?? 32
        self.activeBackgroundJobs = try c.decodeIfPresent(Int.self, forKey: .activeBackgroundJobs) ?? 0
        self.sleepAssertionActive = try c.decodeIfPresent(Bool.self, forKey: .sleepAssertionActive) ?? false
        self.displaySleepAssertionActive = try c.decodeIfPresent(Bool.self, forKey: .displaySleepAssertionActive) ?? false
        self.shimsDirectory = try c.decode(String.self, forKey: .shimsDirectory)
        self.binDirectory = try c.decode(String.self, forKey: .binDirectory)
        self.envScriptPath = try c.decode(String.self, forKey: .envScriptPath)
        self.profiles = try c.decodeIfPresent([PublicProfileSummary].self, forKey: .profiles) ?? []
    }
}

public enum AirlockRequestKind: String, Codable, Sendable {
    case ping
    case status
    case git
    case http
    case exec
    case bg
    case awake
    case propose
    case reload
}

public enum AwakeAction: String, Codable, Sendable {
    case status
    case on
    case off
    case toggle
}

public struct AwakeRequestPayload: Codable, Equatable, Sendable {
    public var action: AwakeAction
    /// Duration in seconds when `action == .on`; `nil` or `<= 0` means indefinite.
    public var durationSeconds: Double?
    /// Optional update to whether Keep-Awake also prevents display sleep.
    public var preventDisplaySleep: Bool?
    /// Optional update to whether active Sidehatch tasks automatically prevent idle system sleep.
    public var preventSleepDuringTasks: Bool?

    public init(
        action: AwakeAction,
        durationSeconds: Double? = nil,
        preventDisplaySleep: Bool? = nil,
        preventSleepDuringTasks: Bool? = nil
    ) {
        self.action = action
        self.durationSeconds = durationSeconds
        self.preventDisplaySleep = preventDisplaySleep
        self.preventSleepDuringTasks = preventSleepDuringTasks
    }
}

public enum DetachedJobAction: String, Codable, Sendable {
    case start
    case resume
    case status
    case wait
    case list
    case cancel
}

public struct DetachedJobStepSpec: Codable, Equatable, Sendable {
    public var label: String?
    public var exec: ExecRequestPayload
    public var timeoutSeconds: Double?

    public init(label: String? = nil, exec: ExecRequestPayload, timeoutSeconds: Double? = nil) {
        self.label = label
        self.exec = exec
        self.timeoutSeconds = timeoutSeconds
    }
}

public struct DetachedJobRequestPayload: Codable, Equatable, Sendable {
    public var action: DetachedJobAction
    public var jobId: String?
    public var steps: [DetachedJobStepSpec]?
    public var fromStep: String?
    public var autoResumeOnRestart: Bool?
    public var waitTimeoutSeconds: Double?
    public var tailLines: Int?

    public init(
        action: DetachedJobAction,
        jobId: String? = nil,
        steps: [DetachedJobStepSpec]? = nil,
        fromStep: String? = nil,
        autoResumeOnRestart: Bool? = nil,
        waitTimeoutSeconds: Double? = nil,
        tailLines: Int? = nil
    ) {
        self.action = action
        self.jobId = jobId
        self.steps = steps
        self.fromStep = fromStep
        self.autoResumeOnRestart = autoResumeOnRestart
        self.waitTimeoutSeconds = waitTimeoutSeconds
        self.tailLines = tailLines
    }
}

public struct ReloadRequestPayload: Codable, Equatable, Sendable {
    public var waitForIdle: Bool
    public var graceSeconds: Double
    public var force: Bool

    public init(waitForIdle: Bool = true, graceSeconds: Double = 30.0, force: Bool = false) {
        self.waitForIdle = waitForIdle
        self.graceSeconds = graceSeconds
        self.force = force
    }
}

public struct HTTPRequestPayload: Codable, Equatable, Sendable {
    public var profileId: String
    public var method: String
    public var pathOrURL: String
    public var headers: [String: String]
    public var body: String?
    public var outputPath: String?

    public init(
        profileId: String,
        method: String,
        pathOrURL: String,
        headers: [String: String] = [:],
        body: String? = nil,
        outputPath: String? = nil
    ) {
        self.profileId = profileId
        self.method = method
        self.pathOrURL = pathOrURL
        self.headers = headers
        self.body = body
        self.outputPath = outputPath
    }
}

public struct ExecRequestPayload: Codable, Equatable, Sendable {
    public var profileId: String?
    public var executable: String
    public var args: [String]

    public init(profileId: String? = nil, executable: String, args: [String]) {
        self.profileId = profileId
        self.executable = executable
        self.args = args
    }
}

public struct AirlockRequest: Codable, Equatable, Sendable {
    public var kind: AirlockRequestKind
    public var cwd: String?
    public var timeoutSeconds: Double
    public var streamOutput: Bool
    public var gitArgs: [String]?
    public var http: HTTPRequestPayload?
    public var exec: ExecRequestPayload?
    public var bg: DetachedJobRequestPayload?
    public var awake: AwakeRequestPayload?
    public var proposal: PolicyProposal?
    public var reload: ReloadRequestPayload?

    public init(
        kind: AirlockRequestKind,
        cwd: String? = nil,
        timeoutSeconds: Double = 120,
        streamOutput: Bool = false,
        gitArgs: [String]? = nil,
        http: HTTPRequestPayload? = nil,
        exec: ExecRequestPayload? = nil,
        bg: DetachedJobRequestPayload? = nil,
        awake: AwakeRequestPayload? = nil,
        proposal: PolicyProposal? = nil,
        reload: ReloadRequestPayload? = nil
    ) {
        self.kind = kind
        self.cwd = cwd
        self.timeoutSeconds = timeoutSeconds
        self.streamOutput = streamOutput
        self.gitArgs = gitArgs
        self.http = http
        self.exec = exec
        self.bg = bg
        self.awake = awake
        self.proposal = proposal
        self.reload = reload
    }

    enum CodingKeys: String, CodingKey {
        case kind, cwd, timeoutSeconds, streamOutput, gitArgs, http, exec, bg, awake, proposal, reload
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.kind = try c.decode(AirlockRequestKind.self, forKey: .kind)
        self.cwd = try c.decodeIfPresent(String.self, forKey: .cwd)
        self.timeoutSeconds = try c.decodeIfPresent(Double.self, forKey: .timeoutSeconds) ?? 120
        self.streamOutput = try c.decodeIfPresent(Bool.self, forKey: .streamOutput) ?? false
        self.gitArgs = try c.decodeIfPresent([String].self, forKey: .gitArgs)
        self.http = try c.decodeIfPresent(HTTPRequestPayload.self, forKey: .http)
        self.exec = try c.decodeIfPresent(ExecRequestPayload.self, forKey: .exec)
        self.bg = try c.decodeIfPresent(DetachedJobRequestPayload.self, forKey: .bg)
        self.awake = try c.decodeIfPresent(AwakeRequestPayload.self, forKey: .awake)
        self.proposal = try c.decodeIfPresent(PolicyProposal.self, forKey: .proposal)
        self.reload = try c.decodeIfPresent(ReloadRequestPayload.self, forKey: .reload)
    }
}

public struct AirlockResponse: Codable, Equatable, Sendable, Error {
    public var ok: Bool
    public var exitCode: Int32
    public var stdout: String
    public var stderr: String
    public var streamedLive: Bool

    public init(ok: Bool, exitCode: Int32, stdout: String = "", stderr: String = "", streamedLive: Bool = false) {
        self.ok = ok
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
        self.streamedLive = streamedLive
    }

    enum CodingKeys: String, CodingKey {
        case ok, exitCode, stdout, stderr, streamedLive
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.ok = try c.decode(Bool.self, forKey: .ok)
        self.exitCode = try c.decode(Int32.self, forKey: .exitCode)
        self.stdout = try c.decodeIfPresent(String.self, forKey: .stdout) ?? ""
        self.stderr = try c.decodeIfPresent(String.self, forKey: .stderr) ?? ""
        self.streamedLive = try c.decodeIfPresent(Bool.self, forKey: .streamedLive) ?? false
    }
}

public enum AuditOutcomeKind: Equatable, Sendable {
    case succeeded
    case failed(Int32)
    case timedOut
    case blocked
}

public struct AuditEntry: Codable, Equatable, Sendable, Identifiable {
    public var id: UUID
    public var timestamp: Date
    public var profileId: String
    public var tier: AccessTier
    /// True when Sidehatch policy permitted the request to execute; false when blocked by policy, write valve, pause, or domain fence.
    public var allowed: Bool
    public var durationMs: Int
    public var summary: String
    public var reason: String?
    public var exitCode: Int32?
    public var timedOut: Bool
    public var errorExcerpt: String?

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        profileId: String,
        tier: AccessTier,
        allowed: Bool,
        durationMs: Int,
        summary: String,
        reason: String? = nil,
        exitCode: Int32? = nil,
        timedOut: Bool = false,
        errorExcerpt: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.profileId = profileId
        self.tier = tier
        self.allowed = allowed
        self.durationMs = durationMs
        self.summary = summary
        self.reason = reason
        self.exitCode = exitCode
        self.timedOut = timedOut
        self.errorExcerpt = errorExcerpt
    }

    public var outcomeKind: AuditOutcomeKind {
        if !allowed {
            // Backward compatibility for v0.1 entries where non-zero process exits had `allowed == false` and `reason == nil`
            if exitCode == nil && reason == nil && durationMs > 0 {
                return .failed(1)
            }
            return .blocked
        }
        if timedOut || exitCode == 124 {
            return .timedOut
        }
        // Exit 75 (`EX_TEMPFAIL`) denotes non-error continuation (`bg wait` window elapsed while job runs, or deferred idle reload)
        if let code = exitCode, code != 0, code != 75 {
            return .failed(code)
        }
        return .succeeded
    }

    enum CodingKeys: String, CodingKey {
        case id, timestamp, profileId, tier, allowed, durationMs, summary, reason, exitCode, timedOut, errorExcerpt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        self.timestamp = try c.decode(Date.self, forKey: .timestamp)
        self.profileId = try c.decode(String.self, forKey: .profileId)
        self.tier = try c.decode(AccessTier.self, forKey: .tier)
        self.allowed = try c.decode(Bool.self, forKey: .allowed)
        self.durationMs = try c.decode(Int.self, forKey: .durationMs)
        self.summary = try c.decode(String.self, forKey: .summary)
        self.reason = try c.decodeIfPresent(String.self, forKey: .reason)
        self.exitCode = try c.decodeIfPresent(Int32.self, forKey: .exitCode)
        self.timedOut = try c.decodeIfPresent(Bool.self, forKey: .timedOut) ?? false
        self.errorExcerpt = try c.decodeIfPresent(String.self, forKey: .errorExcerpt)
    }
}
