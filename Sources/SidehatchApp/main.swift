import AppKit
import Foundation
import ServiceManagement
import SidehatchCore

@MainActor
final class SidehatchAppDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private let statusMenu = NSMenu()
    private var engine: ExecutionEngine!
    private var server: AirlockServer!
    private let approvalUI = NativeApprovalController()
    private var auditWindowController: AuditWindowController?
    private var preferencesWindowController: PreferencesWindowController?
    private var countdownTimer: Timer?
    private var stateRefreshCoalescedPending = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.applicationIconImage = IconRenderer.fullColorAppIcon()
        installStandardEditAndWindowMenu()

        let layout = AirlockLayout()
        let store = SealedPolicyStore()

        do {
            engine = try ExecutionEngine(policyStore: store, layout: layout)
        } catch {
            let alert = NSAlert()
            alert.alertStyle = .critical
            alert.icon = IconRenderer.fullColorAppIcon(dimension: 128)
            alert.messageText = "Sidehatch Policy Integrity Error"
            alert.informativeText = error.localizedDescription
            alert.runModal()
            engine = try! ExecutionEngine(policyStore: store, layout: layout, initialMasterActive: false)
        }

        engine.approvalDelegate = approvalUI

        // Locate sibling `sidehatch` CLI inside the .app bundle (`Contents/MacOS/sidehatch`)
        let execPath = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath().path
        let macOSDir = URL(fileURLWithPath: execPath).deletingLastPathComponent()
        let bundledCLI = macOSDir.appendingPathComponent("sidehatch").path
        if FileManager.default.isExecutableFile(atPath: bundledCLI) {
            engine.cliBinaryPathForShims = bundledCLI
        }
        let bundlePath = Bundle.main.bundlePath
        if bundlePath.hasSuffix(".app") {
            engine.bundlePathForVerification = bundlePath
        }

        setupStatusItem()

        engine.onStateChanged = { @Sendable [weak self] in
            Task { @MainActor in
                self?.scheduleCoalescedStateRefresh()
            }
        }
        engine.onReloadRequested = { @Sendable [weak self] in
            Task { @MainActor in
                self?.restartApp()
            }
        }

        let activeEngine = self.engine!
        let airlockServer = AirlockServer(layout: layout, handlerWithRequestID: { req, reqID in
            activeEngine.handle(req, reqID: reqID)
        })
        self.server = airlockServer
        engine.queueMetricsProvider = { @Sendable [weak airlockServer] in
            airlockServer?.queueMetricsSnapshot() ?? (0, 0, AirlockServer.defaultMaxDataConcurrency)
        }
        engine.publishManifestAndNotify()

        do {
            try server.start()
        } catch {
            let alert = NSAlert(error: error)
            alert.icon = IconRenderer.fullColorAppIcon(dimension: 128)
            alert.runModal()
        }

        // First-launch bootstrap proposal onboarding
        DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(350)) { [weak self] in
            self?.checkBootstrapProposalIfNeeded()
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        countdownTimer?.invalidate()
        server?.stop()
    }

    /// Accessory (`LSUIElement`) apps need an explicit main menu so standard shortcuts
    /// (`⌘C`, `⌘V`, `⌘X`, `⌘A`, `⌘F`, `⌘W`, `⌘,`, `⌘L`, `⌘Q`) work inside windows and secure fields.
    private func installStandardEditAndWindowMenu() {
        let mainMenu = NSMenu()

        // App menu
        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu(title: "Sidehatch")
        let aboutItem = NSMenuItem(title: "About Sidehatch", action: #selector(showAboutPanel), keyEquivalent: "")
        aboutItem.target = self
        appMenu.addItem(aboutItem)
        appMenu.addItem(.separator())
        let prefsItem = NSMenuItem(title: "Preferences...", action: #selector(openPreferences), keyEquivalent: ",")
        prefsItem.target = self
        appMenu.addItem(prefsItem)
        let auditItem = NSMenuItem(title: "Audit Log...", action: #selector(openAuditLog), keyEquivalent: "l")
        auditItem.target = self
        appMenu.addItem(auditItem)
        appMenu.addItem(.separator())
        let quitItem = NSMenuItem(title: "Quit Sidehatch", action: #selector(quitApp), keyEquivalent: "q")
        quitItem.target = self
        appMenu.addItem(quitItem)
        appMenuItem.submenu = appMenu
        mainMenu.addItem(appMenuItem)

        // Edit menu
        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: "Edit")
        editMenu.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "Redo", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenu.addItem(.separator())
        let findItem = NSMenuItem(title: "Find in Audit Log...", action: #selector(focusAuditSearch), keyEquivalent: "f")
        findItem.target = self
        editMenu.addItem(findItem)
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)

        // Window menu
        let winMenuItem = NSMenuItem()
        let winMenu = NSMenu(title: "Window")
        winMenu.addItem(withTitle: "Close Window", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        winMenu.addItem(withTitle: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        winMenuItem.submenu = winMenu
        mainMenu.addItem(winMenuItem)

        NSApp.mainMenu = mainMenu
    }

    private func setupStatusItem() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = statusItem.button {
            button.target = self
            button.action = #selector(handleStatusBarClick(_:))
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
            button.imagePosition = .imageLeading
        }
        refreshStatusAppearance()
    }

    @objc private func handleStatusBarClick(_ sender: NSStatusBarButton) {
        let event = NSApp.currentEvent
        let flags = event?.modifierFlags ?? []

        // Command-Click (⌘-Click) always toggles Keep Mac Awake (Caffeine) On <-> Off
        if flags.contains(.command) {
            engine.toggleKeepAwakeIndefinite()
            refreshStatusAppearance()
            return
        }

        // Option-Click (⌥-Click) always toggles Airlock Master Active <-> Paused
        if flags.contains(.option) {
            engine.masterActive.toggle()
            refreshStatusAppearance()
            return
        }

        let isRightClick = (event?.type == .rightMouseUp) || flags.contains(.control)
        let clickMode = engine.currentPolicySnapshot().menuBarClickMode

        switch clickMode {
        case .standardMenu:
            if isRightClick {
                openPreferences()
            } else {
                popUpStatusMenu()
            }
        case .toggleKeepAwake:
            if isRightClick {
                popUpStatusMenu()
            } else {
                engine.toggleKeepAwakeIndefinite()
                refreshStatusAppearance()
            }
        case .toggleAirlock:
            if isRightClick {
                popUpStatusMenu()
            } else {
                engine.masterActive.toggle()
                refreshStatusAppearance()
            }
        }
    }

    private func popUpStatusMenu() {
        rebuildMenu()
        statusItem.menu = statusMenu
        statusItem.button?.performClick(nil)
        statusItem.menu = nil
    }

    private func scheduleCoalescedStateRefresh() {
        guard !stateRefreshCoalescedPending else { return }
        stateRefreshCoalescedPending = true
        DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(100)) { [weak self] in
            guard let self = self else { return }
            self.stateRefreshCoalescedPending = false
            self.handleEngineStateChanged()
        }
    }

    private func handleEngineStateChanged() {
        refreshStatusAppearance()
        if let auditWin = auditWindowController, auditWin.window?.isVisible == true {
            auditWin.reloadFromEngine()
        }
        if let prefWin = preferencesWindowController, prefWin.window?.isVisible == true {
            prefWin.refreshAll()
        }
    }

    private func refreshStatusAppearance() {
        guard let button = statusItem?.button else { return }
        let snap = engine.currentPolicySnapshot()
        let active = engine.masterActive
        let valve = engine.writeValve
        let awake = engine.keepAwake
        let inflight = engine.activeRequestsCount
        let queued = engine.queuedRequestsCount
        let bgCount = engine.activeBackgroundJobsCount
        let sleepHeld = engine.isHoldingSleepAssertion

        let iconMode: MenuIconMode
        var badgeParts: [String] = []
        let stateDescription: String

        if !active {
            iconMode = .paused
            stateDescription = "Paused"
        } else if inflight > 0 || queued > 0 {
            iconMode = .busy
            let queuePart = queued > 0 ? ", \(queued) queued" : ""
            if bgCount > 0 {
                stateDescription = "Active (\(inflight) active\(queuePart) / \(bgCount) bg)"
            } else {
                stateDescription = "Active (\(inflight) active\(queuePart))"
            }
        } else {
            switch valve {
            case .locked:
                iconMode = .readOnly
                stateDescription = "Active (Read-Only)"
            case .timed(let until):
                let rem = Int(until.timeIntervalSinceNow)
                if rem <= 0 {
                    iconMode = .readOnly
                    stateDescription = "Active (Read-Only)"
                } else {
                    iconMode = .readWrite
                    let mins = max(1, (rem + 59) / 60)
                    badgeParts.append("\(mins)m")
                    stateDescription = "Active (Read + Write, \(mins)m left)"
                }
            case .indefinite:
                iconMode = .readWrite
                stateDescription = "Active (Read + Write)"
            }
        }

        let awakeSummary: String
        switch awake {
        case .off:
            if sleepHeld {
                let dispNote = engine.isHoldingDisplaySleepAssertion ? "System + Display" : "System Only"
                awakeSummary = "Keep-Awake: Active while tasks run (\(dispNote))"
            } else {
                awakeSummary = snap.preventSleepDuringTasks
                    ? "Keep-Awake: Auto on active tasks"
                    : "Keep-Awake: Off"
            }
        case .timed(let until):
            let rem = max(0, Int(until.timeIntervalSinceNow))
            if rem > 0 {
                let mins = max(1, (rem + 59) / 60)
                if badgeParts.isEmpty {
                    badgeParts.append(mins >= 60 && mins % 60 == 0 ? "☕\(mins / 60)h" : "☕\(mins)m")
                }
                let dispNote = snap.keepAwakePreventDisplaySleep ? "System + Display" : "System Only"
                awakeSummary = "Keep-Awake: ON (\(mins)m left · \(dispNote))"
            } else {
                awakeSummary = "Keep-Awake: Off"
            }
        case .indefinite:
            let dispNote = snap.keepAwakePreventDisplaySleep ? "System + Display" : "System Only"
            awakeSummary = "Keep-Awake: Indefinite (\(dispNote))"
        }

        button.image = IconRenderer.menuBarIcon(mode: iconMode, keepAwakeActive: sleepHeld)
        button.title = badgeParts.isEmpty ? "" : " " + badgeParts.joined(separator: " ")

        let clickHint: String
        switch snap.menuBarClickMode {
        case .standardMenu:
            clickHint = "Left-click: Menu · Right-click: Preferences · ⌘-click: Keep Awake · ⌥-click: Pause"
        case .toggleKeepAwake:
            clickHint = "Left-click: Toggle Keep Awake · Right-click: Menu · ⌥-click: Pause Airlock"
        case .toggleAirlock:
            clickHint = "Left-click: Toggle Airlock · Right-click: Menu · ⌘-click: Keep Awake"
        }
        button.toolTip = "Sidehatch — \(stateDescription)\n\(awakeSummary)\n\(clickHint)"

        // Keep a 5s timer ONLY while a timed write-unlock or timed keep-awake countdown is active (0% idle CPU otherwise)
        let hasTimedWrite: Bool = { if case .timed(let u) = valve { return u > Date() }; return false }()
        let hasTimedAwake: Bool = { if case .timed(let u) = awake { return u > Date() }; return false }()
        if hasTimedWrite || hasTimedAwake {
            if countdownTimer == nil {
                countdownTimer = Timer.scheduledTimer(withTimeInterval: 5.0, repeats: true) { [weak self] _ in
                    Task { @MainActor in
                        self?.refreshStatusAppearance()
                    }
                }
            }
        } else {
            countdownTimer?.invalidate()
            countdownTimer = nil
        }
    }

    private func rebuildMenu() {
        statusMenu.removeAllItems()

        let active = engine.masterActive
        let valve = engine.writeValve
        let awake = engine.keepAwake
        let snapshot = engine.currentPolicySnapshot()

        let headerText: String
        if !active {
            headerText = "Sidehatch — Paused"
        } else {
            switch valve {
            case .locked:
                headerText = "Sidehatch — Active (Read-Only)"
            case .timed(let until):
                let secs = max(0, Int(until.timeIntervalSinceNow))
                headerText = String(format: "Sidehatch — Read + Write (%dm %02ds left)", secs / 60, secs % 60)
            case .indefinite:
                headerText = "Sidehatch — Active (Read + Write)"
            }
        }
        let headerItem = NSMenuItem(title: headerText, action: nil, keyEquivalent: "")
        headerItem.isEnabled = false
        statusMenu.addItem(headerItem)

        let toggleMaster = NSMenuItem(
            title: active ? "Pause Airlock (⌥-Click)" : "Resume Airlock (⌥-Click)",
            action: #selector(toggleMasterActive),
            keyEquivalent: ""
        )
        toggleMaster.target = self
        statusMenu.addItem(toggleMaster)

        statusMenu.addItem(.separator())

        // Keep Mac Awake (Caffeine) section
        let awakeHeaderTitle: String = {
            switch awake {
            case .off:
                if engine.isHoldingSleepAssertion {
                    let dispNote = engine.isHoldingDisplaySleepAssertion ? "System + Display" : "System"
                    return "Keep Mac Awake — Active (\(dispNote))"
                }
                return "Keep Mac Awake (Caffeine)"
            case .timed(let until):
                let secs = max(0, Int(until.timeIntervalSinceNow))
                return String(format: "Keep Mac Awake — %dm %02ds left", secs / 60, secs % 60)
            case .indefinite:
                return "Keep Mac Awake — Always On"
            }
        }()
        let awakeHeader = NSMenuItem(title: awakeHeaderTitle, action: nil, keyEquivalent: "")
        awakeHeader.isEnabled = false
        statusMenu.addItem(awakeHeader)

        let isAwakeOff = !awake.isActive()
        let isAwakeIndef: Bool = { if case .indefinite = awake { return true }; return false }()
        let awakeRemMins: Int? = {
            if case .timed(let u) = awake, u > Date() {
                return max(1, Int(round(u.timeIntervalSinceNow / 60.0)))
            }
            return nil
        }()

        let awakeOffTitle = snapshot.preventSleepDuringTasks
            ? "Auto Only (While Tasks Run)"
            : "Off (Allow Normal Sleep)"
        let awakeOffItem = NSMenuItem(title: awakeOffTitle, action: #selector(setKeepAwakeOff), keyEquivalent: "")
        awakeOffItem.target = self
        awakeOffItem.state = isAwakeOff ? .on : .off
        statusMenu.addItem(awakeOffItem)

        let presets: [(String, Int, ClosedRange<Int>)] = [
            ("For 30 Minutes", 30, 1...35),
            ("For 1 Hour", 60, 36...75),
            ("For 2 Hours", 120, 76...150),
            ("For 4 Hours", 240, 151...10000)
        ]
        for (title, mins, matchRange) in presets {
            let item = NSMenuItem(title: title, action: #selector(setKeepAwakeMinutes(_:)), keyEquivalent: "")
            item.target = self
            item.tag = mins
            if let rem = awakeRemMins, matchRange.contains(rem) {
                item.state = .on
            }
            statusMenu.addItem(item)
        }

        let awakeIndefItem = NSMenuItem(title: "Indefinitely (⌘-Click Icon)", action: #selector(setKeepAwakeIndefinite), keyEquivalent: "")
        awakeIndefItem.target = self
        awakeIndefItem.state = isAwakeIndef ? .on : .off
        statusMenu.addItem(awakeIndefItem)

        let awakeOptsItem = NSMenuItem(title: "Sleep Options", action: nil, keyEquivalent: "")
        let awakeOptsSub = NSMenu()
        let displayCheck = NSMenuItem(title: "Also Prevent Display Sleep", action: #selector(togglePreventDisplaySleep), keyEquivalent: "")
        displayCheck.target = self
        displayCheck.state = snapshot.keepAwakePreventDisplaySleep ? .on : .off
        awakeOptsSub.addItem(displayCheck)

        let autoTasksCheck = NSMenuItem(title: "Auto-Prevent Sleep During Active Tasks", action: #selector(togglePreventSleepDuringTasks), keyEquivalent: "")
        autoTasksCheck.target = self
        autoTasksCheck.state = snapshot.preventSleepDuringTasks ? .on : .off
        awakeOptsSub.addItem(autoTasksCheck)
        awakeOptsItem.submenu = awakeOptsSub
        statusMenu.addItem(awakeOptsItem)

        statusMenu.addItem(.separator())

        // Write Access Mode section
        let writeHeader = NSMenuItem(title: "Write Access Mode", action: nil, keyEquivalent: "")
        writeHeader.isEnabled = false
        statusMenu.addItem(writeHeader)

        let isLocked = !valve.isUnlocked()
        let isTimed: Bool = { if case .timed(let u) = valve { return u > Date() }; return false }()
        let isIndef: Bool = { if case .indefinite = valve { return true }; return false }()

        let lockItem = NSMenuItem(title: "Read-Only (Prompt on Write)", action: #selector(setWriteLocked), keyEquivalent: "")
        lockItem.target = self
        lockItem.state = isLocked ? .on : .off
        statusMenu.addItem(lockItem)

        let w15Item = NSMenuItem(title: "Allow Writes for 15 Minutes", action: #selector(setWrite15m), keyEquivalent: "")
        w15Item.target = self
        w15Item.state = isTimed ? .on : .off
        statusMenu.addItem(w15Item)

        let w60Item = NSMenuItem(title: "Allow Writes for 1 Hour", action: #selector(setWrite1h), keyEquivalent: "")
        w60Item.target = self
        statusMenu.addItem(w60Item)

        let wInfItem = NSMenuItem(title: "Allow Writes Indefinitely", action: #selector(setWriteIndefinite), keyEquivalent: "")
        wInfItem.target = self
        wInfItem.state = isIndef ? .on : .off
        statusMenu.addItem(wInfItem)

        statusMenu.addItem(.separator())

        // Whitelist Services section
        let enabledCount = snapshot.profiles.filter(\.enabled).count
        let profHeader = NSMenuItem(title: "Whitelist Services (\(enabledCount)/\(snapshot.profiles.count) Active)", action: nil, keyEquivalent: "")
        profHeader.isEnabled = false
        statusMenu.addItem(profHeader)

        if snapshot.profiles.isEmpty {
            let empty = NSMenuItem(title: "No services configured yet", action: nil, keyEquivalent: "")
            empty.isEnabled = false
            statusMenu.addItem(empty)
        } else {
            for prof in snapshot.profiles {
                let hostPreview = prof.allowedHosts.first ?? ""
                let extraHosts = prof.allowedHosts.count > 1 ? " +\(prof.allowedHosts.count - 1)" : ""
                let modeTag = prof.allowWrites ? "RW" : "RO"
                let item = NSMenuItem(
                    title: "\(prof.displayName)  ·  \(modeTag)  (\(hostPreview)\(extraHosts))",
                    action: #selector(toggleProfileEnabled(_:)),
                    keyEquivalent: ""
                )
                item.target = self
                item.representedObject = prof.id
                item.state = prof.enabled ? .on : .off

                let sub = NSMenu()
                let enableSub = NSMenuItem(
                    title: prof.enabled ? "Disable Service" : "Enable Service",
                    action: #selector(toggleProfileEnabled(_:)),
                    keyEquivalent: ""
                )
                enableSub.target = self
                enableSub.representedObject = prof.id
                sub.addItem(enableSub)

                let toggleRW = NSMenuItem(
                    title: "Allow Write Operations",
                    action: #selector(toggleProfileWritePermission(_:)),
                    keyEquivalent: ""
                )
                toggleRW.target = self
                toggleRW.representedObject = prof.id
                toggleRW.state = prof.allowWrites ? .on : .off
                sub.addItem(toggleRW)

                sub.addItem(.separator())
                let editSub = NSMenuItem(
                    title: "Edit in Preferences...",
                    action: #selector(openWhitelistPane),
                    keyEquivalent: ""
                )
                editSub.target = self
                sub.addItem(editSub)

                item.submenu = sub
                statusMenu.addItem(item)
            }
        }

        let addServiceItem = NSMenuItem(title: "+ Add Whitelist Service...", action: #selector(openAddWhitelistService), keyEquivalent: "")
        addServiceItem.target = self
        statusMenu.addItem(addServiceItem)

        statusMenu.addItem(.separator())

        // Recent Activity audit trail
        let audits = engine.recentAudits
        let auditHeader = NSMenuItem(title: "Recent Activity", action: nil, keyEquivalent: "")
        auditHeader.isEnabled = false
        statusMenu.addItem(auditHeader)

        if audits.isEmpty {
            let noneItem = NSMenuItem(title: "No requests recorded yet", action: nil, keyEquivalent: "")
            noneItem.isEnabled = false
            statusMenu.addItem(noneItem)
        } else {
            let fmt = DateFormatter()
            fmt.dateFormat = "HH:mm:ss"
            for entry in audits.prefix(5) {
                let mark: String
                switch entry.outcomeKind {
                case .succeeded: mark = "✓"
                case .failed: mark = "⚠"
                case .timedOut: mark = "⏱"
                case .blocked: mark = "✕"
                }
                let shortSummary = entry.summary.count > 44 ? String(entry.summary.prefix(41)) + "..." : entry.summary
                let line = "\(fmt.string(from: entry.timestamp))  \(mark)  \(entry.profileId) — \(shortSummary)"
                let item = NSMenuItem(title: line, action: #selector(openAuditLog), keyEquivalent: "")
                item.target = self
                statusMenu.addItem(item)
            }
        }

        let openLog = NSMenuItem(title: "Audit Log...", action: #selector(openAuditLog), keyEquivalent: "l")
        openLog.target = self
        statusMenu.addItem(openLog)

        statusMenu.addItem(.separator())

        let prefsItem = NSMenuItem(title: "Preferences... (Right-Click Icon)", action: #selector(openPreferences), keyEquivalent: ",")
        prefsItem.target = self
        statusMenu.addItem(prefsItem)

        let importItem = NSMenuItem(title: "Import Policy Proposal JSON...", action: #selector(importProposalFromFile), keyEquivalent: "")
        importItem.target = self
        statusMenu.addItem(importItem)

        let aboutItem = NSMenuItem(title: "About Sidehatch", action: #selector(showAboutPanel), keyEquivalent: "")
        aboutItem.target = self
        statusMenu.addItem(aboutItem)

        statusMenu.addItem(.separator())

        let restartItem = NSMenuItem(title: "Restart Sidehatch", action: #selector(restartApp), keyEquivalent: "")
        restartItem.target = self
        statusMenu.addItem(restartItem)

        let quitItem = NSMenuItem(title: "Quit Sidehatch", action: #selector(quitApp), keyEquivalent: "q")
        quitItem.target = self
        statusMenu.addItem(quitItem)
    }

    // MARK: - Menu & Window Actions

    @objc private func toggleMasterActive() {
        engine.masterActive.toggle()
        refreshStatusAppearance()
    }

    @objc private func setKeepAwakeOff() {
        engine.keepAwake = .off
        refreshStatusAppearance()
    }

    @objc private func setKeepAwakeMinutes(_ sender: NSMenuItem) {
        let mins = max(1, sender.tag)
        engine.keepAwake = .timed(until: Date().addingTimeInterval(Double(mins * 60)))
        refreshStatusAppearance()
    }

    @objc private func setKeepAwakeIndefinite() {
        engine.keepAwake = .indefinite
        refreshStatusAppearance()
    }

    @objc private func togglePreventDisplaySleep() {
        try? engine.updatePersistentPolicy { store in
            store.keepAwakePreventDisplaySleep.toggle()
        }
        refreshStatusAppearance()
    }

    @objc private func togglePreventSleepDuringTasks() {
        try? engine.updatePersistentPolicy { store in
            store.preventSleepDuringTasks.toggle()
        }
        refreshStatusAppearance()
    }

    @objc private func setWriteLocked() {
        engine.writeValve = .locked
        refreshStatusAppearance()
    }

    @objc private func setWrite15m() {
        engine.writeValve = .timed(until: Date().addingTimeInterval(15 * 60))
        refreshStatusAppearance()
    }

    @objc private func setWrite1h() {
        engine.writeValve = .timed(until: Date().addingTimeInterval(60 * 60))
        refreshStatusAppearance()
    }

    @objc private func setWriteIndefinite() {
        engine.writeValve = .indefinite
        refreshStatusAppearance()
    }

    @objc private func toggleProfileEnabled(_ sender: NSMenuItem) {
        guard let id = sender.representedObject as? String else { return }
        try? engine.updatePersistentPolicy { store in
            if let idx = store.profiles.firstIndex(where: { $0.id == id }) {
                store.profiles[idx].enabled.toggle()
            }
        }
    }

    @objc private func toggleProfileWritePermission(_ sender: NSMenuItem) {
        guard let id = sender.representedObject as? String else { return }
        try? engine.updatePersistentPolicy { store in
            if let idx = store.profiles.firstIndex(where: { $0.id == id }) {
                store.profiles[idx].allowWrites.toggle()
            }
        }
    }

    @objc private func openAuditLog() {
        if auditWindowController == nil {
            auditWindowController = AuditWindowController(engine: engine)
        }
        auditWindowController?.showAndFocus()
    }

    @objc private func focusAuditSearch() {
        if let auditWin = auditWindowController, auditWin.window?.isVisible == true {
            auditWin.focusSearchField()
        } else {
            openAuditLog()
            auditWindowController?.focusSearchField()
        }
    }

    private func ensurePreferencesController() -> PreferencesWindowController {
        if preferencesWindowController == nil {
            preferencesWindowController = PreferencesWindowController(engine: engine) { [weak self] in
                self?.openAuditLog()
            }
        }
        return preferencesWindowController!
    }

    @objc private func openPreferences() {
        ensurePreferencesController().showAndFocus()
    }

    @objc private func openWhitelistPane() {
        ensurePreferencesController().showAndFocus(pane: .profiles)
    }

    @objc private func openAddWhitelistService() {
        ensurePreferencesController().showAndFocus(pane: .profiles, openAddServiceSheet: true)
    }

    @objc private func showAboutPanel() {
        NSApp.activate(ignoringOtherApps: true)
        let credits = NSAttributedString(
            string: "A macOS menu-bar capability airlock & native Keep-Awake (Caffeine) controller for AI coding agents.\nZero-socket FIFO IPC · Host Vault secret isolation · Domain-pinned Git & HTTPS · Built-in IOKit Keep-Awake.",
            attributes: [
                .font: NSFont.systemFont(ofSize: 11.5),
                .foregroundColor: NSColor.secondaryLabelColor
            ]
        )
        NSApp.orderFrontStandardAboutPanel(options: [
            .applicationIcon: IconRenderer.fullColorAppIcon(dimension: 256),
            .applicationName: "Sidehatch",
            .credits: credits
        ])
    }

    @objc private func importProposalFromFile() {
        NSApp.activate(ignoringOtherApps: true)
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.message = "Select a Sidehatch PolicyProposal or CapabilityProfile JSON file"
        if panel.runModal() == .OK, let url = panel.url {
            importProposalURL(url, archiveOnFinish: false)
        }
    }

    private static func spawnDetachedDaemonExecutable(bundlePath: String) {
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

    @objc func restartApp() {
        let freshBundlePath = Bundle.main.bundlePath
        let bundleURL = URL(fileURLWithPath: freshBundlePath, isDirectory: true)
        let cfg = NSWorkspace.OpenConfiguration()
        cfg.createsNewApplicationInstance = true
        cfg.arguments = ["--replace"]
        server?.stop()

        NSWorkspace.shared.openApplication(at: bundleURL, configuration: cfg) { _, launchErr in
            if launchErr != nil {
                Self.spawnDetachedDaemonExecutable(bundlePath: freshBundlePath)
            }
            DispatchQueue.main.async {
                NSApp.terminate(nil)
            }
        }
    }

    @objc private func quitApp() {
        NSApp.terminate(nil)
    }

    // MARK: - First-Launch Bootstrap Proposal Check

    private func checkBootstrapProposalIfNeeded() {
        let snap = engine.currentPolicySnapshot()
        let bootstrapURL = engine.layout.bootstrapProposalURL
        guard snap.profiles.isEmpty, FileManager.default.fileExists(atPath: bootstrapURL.path) else {
            return
        }
        importProposalURL(bootstrapURL, archiveOnFinish: true)
    }

    private func importProposalURL(_ url: URL, archiveOnFinish: Bool) {
        guard let data = try? Data(contentsOf: url) else { return }
        let proposal: PolicyProposal
        if let p = try? JSONDecoder().decode(PolicyProposal.self, from: data) {
            proposal = p
        } else if let list = try? JSONDecoder().decode([CapabilityProfile].self, from: data) {
            proposal = PolicyProposal(reason: "Imported capability profiles from \(url.lastPathComponent)", profiles: list)
        } else if let single = try? JSONDecoder().decode(CapabilityProfile.self, from: data) {
            proposal = PolicyProposal(reason: "Imported capability profile '\(single.displayName)'", profiles: [single])
        } else {
            return
        }

        let activeEngine = self.engine!
        PosixThread.detach(name: "sh.proposal.import") {
            let resp = activeEngine.handleProposal(proposal)
            if archiveOnFinish && resp.ok {
                let archived = url.deletingLastPathComponent().appendingPathComponent("bootstrap-proposal.imported.json")
                try? FileManager.default.removeItem(at: archived)
                try? FileManager.default.moveItem(at: url, to: archived)
            }
        }
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)

let wantsReplace = CommandLine.arguments.contains("--replace")
if let bundleID = Bundle.main.bundleIdentifier {
    let others = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
        .filter { $0.processIdentifier != ProcessInfo.processInfo.processIdentifier }
    if !others.isEmpty {
        if wantsReplace {
            for other in others {
                _ = other.terminate()
            }
            let deadline = Date().addingTimeInterval(2.5)
            while Date() < deadline {
                if others.allSatisfy({ $0.isTerminated }) { break }
                Thread.sleep(forTimeInterval: 0.05)
            }
            for other in others where !other.isTerminated {
                _ = other.forceTerminate()
            }
        } else {
            exit(0)
        }
    }
}

let delegate = MainActor.assumeIsolated { SidehatchAppDelegate() }
app.delegate = delegate
app.run()
