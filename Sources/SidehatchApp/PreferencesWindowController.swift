import AppKit
import Foundation
import ServiceManagement
import SidehatchCore

public enum PreferencesPaneID: String, CaseIterable {
    case general = "general"
    case profiles = "profiles"
    case secrets = "secrets"

    var title: String {
        switch self {
        case .general: return "General"
        case .profiles: return "Whitelist"
        case .secrets: return "Secrets Vault"
        }
    }

    var symbolName: String {
        switch self {
        case .general: return "slider.horizontal.3"
        case .profiles: return "network"
        case .secrets: return "key.horizontal"
        }
    }

    var toolbarIdentifier: NSToolbarItem.Identifier {
        NSToolbarItem.Identifier(rawValue)
    }
}

@MainActor
public final class PreferencesWindowController: NSWindowController, NSToolbarDelegate, NSTableViewDataSource, NSTableViewDelegate {
    private let engine: ExecutionEngine
    private let onOpenAuditLog: () -> Void

    private var activePane: PreferencesPaneID = .general
    private let paneContainer = NSView()
    private lazy var generalPaneView: NSView = buildGeneralView()
    private lazy var profilesPaneView: NSView = buildProfilesView()
    private lazy var secretsPaneView: NSView = buildSecretsView()

    // General controls
    private let masterStatusDot = NSTextField(labelWithString: "●")
    private let masterTitleLabel = NSTextField(labelWithString: "Sidehatch Active")
    private let masterSubtitleLabel = NSTextField(labelWithString: "")
    private let masterSwitch = NSSwitch()
    private let writeModeSegment = NSSegmentedControl(
        labels: ["Read-Only", "15 Minutes", "1 Hour", "Always Open"],
        trackingMode: .selectOne,
        target: nil,
        action: nil
    )
    private let keepAwakeSegment = NSSegmentedControl(
        labels: ["Auto / Off", "30 Minutes", "1 Hour", "2 Hours", "Indefinite"],
        trackingMode: .selectOne,
        target: nil,
        action: nil
    )
    private let preventDisplaySleepCheck = NSButton(checkboxWithTitle: "Also prevent Display Sleep (keep screen awake during Keep-Awake & active tasks)", target: nil, action: nil)
    private let preventSleepDuringTasksCheck = NSButton(checkboxWithTitle: "Auto-prevent Mac sleep while Sidehatch tasks or background pipelines run", target: nil, action: nil)

    private let launchAtLoginCheck = NSButton(checkboxWithTitle: "Launch Sidehatch automatically at macOS Login", target: nil, action: nil)
    private let rememberWriteCheck = NSButton(checkboxWithTitle: "Remember Write Access Mode across app restarts & reboots", target: nil, action: nil)
    private let promptLockedWriteCheck = NSButton(checkboxWithTitle: "Show one-click approval popup when a Write hits Read-Only mode", target: nil, action: nil)
    private let standardClickRadio = NSButton(radioButtonWithTitle: "Standard: Left-click opens Menu · Right-click opens Preferences · ⌘-click toggles Keep-Awake", target: nil, action: nil)
    private let keepAwakeClickRadio = NSButton(radioButtonWithTitle: "Caffeine Replacement: Left-click toggles Keep Mac Awake · Right-click opens Menu · ⌥-click pauses", target: nil, action: nil)
    private let airlockClickRadio = NSButton(radioButtonWithTitle: "Airlock Toggle: Left-click toggles Airlock Active/Paused · Right-click opens Menu", target: nil, action: nil)
    private let envCommandField = NSTextField(labelWithString: "")
    private var copyEnvButton: NSButton!

    // Whitelist Profiles controls
    private let profilesTable = NSTableView()
    private var profilesSnapshot: [CapabilityProfile] = []
    private var editProfileBtn: NSButton!
    private var rwProfileBtn: NSButton!
    private var removeProfileBtn: NSButton!

    // Keychain Secrets controls
    private let secretsTable = NSTableView()
    private var secretNames: [String] = []
    private var deleteSecretBtn: NSButton!

    public init(engine: ExecutionEngine, onOpenAuditLog: @escaping () -> Void) {
        self.engine = engine
        self.onOpenAuditLog = onOpenAuditLog

        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 740, height: 590),
            styleMask: [.titled, .closable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        win.setContentSize(NSSize(width: 740, height: 575))
        win.title = PreferencesPaneID.general.title
        win.toolbarStyle = .preference
        win.backgroundColor = .windowBackgroundColor
        win.isReleasedWhenClosed = false
        win.center()
        super.init(window: win)

        let toolbar = NSToolbar(identifier: "SidehatchPreferencesToolbar")
        toolbar.delegate = self
        toolbar.allowsUserCustomization = false
        toolbar.displayMode = .iconAndLabel
        toolbar.selectedItemIdentifier = PreferencesPaneID.general.toolbarIdentifier
        win.toolbar = toolbar

        paneContainer.frame = win.contentView!.bounds
        paneContainer.autoresizingMask = [.width, .height]
        win.contentView?.addSubview(paneContainer)

        selectPane(.general)
        refreshAll()
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    public func showAndFocus(pane: PreferencesPaneID? = nil, openAddServiceSheet: Bool = false) {
        if let targetPane = pane {
            selectPane(targetPane)
        }
        refreshAll()
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
        if openAddServiceSheet {
            DispatchQueue.main.async { [weak self] in
                self?.presentProfileEditor(existing: nil)
            }
        }
    }

    public func selectPane(_ pane: PreferencesPaneID) {
        activePane = pane
        window?.title = "Sidehatch — \(pane.title)"
        window?.toolbar?.selectedItemIdentifier = pane.toolbarIdentifier

        paneContainer.subviews.forEach { $0.removeFromSuperview() }
        let targetView: NSView
        switch pane {
        case .general: targetView = generalPaneView
        case .profiles: targetView = profilesPaneView
        case .secrets: targetView = secretsPaneView
        }
        targetView.frame = paneContainer.bounds
        targetView.autoresizingMask = [.width, .height]
        paneContainer.addSubview(targetView)
        refreshAll()
    }

    // MARK: - NSToolbarDelegate

    public func toolbarAllowedItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        PreferencesPaneID.allCases.map(\.toolbarIdentifier)
    }

    public func toolbarDefaultItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        PreferencesPaneID.allCases.map(\.toolbarIdentifier)
    }

    public func toolbarSelectableItemIdentifiers(_ toolbar: NSToolbar) -> [NSToolbarItem.Identifier] {
        PreferencesPaneID.allCases.map(\.toolbarIdentifier)
    }

    public func toolbar(_ toolbar: NSToolbar, itemForItemIdentifier itemIdentifier: NSToolbarItem.Identifier, willBeInsertedIntoToolbar flag: Bool) -> NSToolbarItem? {
        guard let pane = PreferencesPaneID(rawValue: itemIdentifier.rawValue) else { return nil }
        let item = NSToolbarItem(itemIdentifier: itemIdentifier)
        item.label = pane.title
        item.image = NSImage(systemSymbolName: pane.symbolName, accessibilityDescription: pane.title)
        item.target = self
        item.action = #selector(toolbarPaneClicked(_:))
        return item
    }

    @objc private func toolbarPaneClicked(_ sender: NSToolbarItem) {
        if let pane = PreferencesPaneID(rawValue: sender.itemIdentifier.rawValue) {
            selectPane(pane)
        }
    }

    // MARK: - Refresh State

    public func refreshAll() {
        let snap = engine.currentPolicySnapshot()
        let active = engine.masterActive
        let valve = engine.writeValve
        let awake = engine.keepAwake

        masterSwitch.state = active ? .on : .off
        if active {
            masterStatusDot.textColor = .systemGreen
            masterTitleLabel.stringValue = "Airlock Active"
        } else {
            masterStatusDot.textColor = .tertiaryLabelColor
            masterTitleLabel.stringValue = "Airlock Paused"
        }

        switch valve {
        case .locked:
            writeModeSegment.selectedSegment = 0
            masterSubtitleLabel.stringValue = active
                ? "Read-Only mode — reads pass silently; writes prompt or wait for unlock."
                : "All requests through Sidehatch are temporarily paused."
        case .timed(let until):
            let remMins = max(1, Int(ceil(until.timeIntervalSinceNow / 60)))
            writeModeSegment.selectedSegment = (remMins > 20) ? 2 : 1
            masterSubtitleLabel.stringValue = active
                ? "Read + Write open for \(remMins)m (auto-locks when timer expires)."
                : "Paused (write timer has \(remMins)m remaining)."
        case .indefinite:
            writeModeSegment.selectedSegment = 3
            masterSubtitleLabel.stringValue = active
                ? "Read + Write always open for enabled RW profiles."
                : "Paused (will resume in Read + Write mode)."
        }

        switch awake {
        case .off:
            keepAwakeSegment.selectedSegment = 0
        case .timed(let until):
            let remMins = max(1, Int(ceil(until.timeIntervalSinceNow / 60)))
            if remMins <= 35 {
                keepAwakeSegment.selectedSegment = 1
            } else if remMins <= 75 {
                keepAwakeSegment.selectedSegment = 2
            } else {
                keepAwakeSegment.selectedSegment = 3
            }
        case .indefinite:
            keepAwakeSegment.selectedSegment = 4
        }
        preventDisplaySleepCheck.state = snap.keepAwakePreventDisplaySleep ? .on : .off
        preventSleepDuringTasksCheck.state = snap.preventSleepDuringTasks ? .on : .off

        launchAtLoginCheck.state = (SMAppService.mainApp.status == .enabled) ? .on : .off
        rememberWriteCheck.state = snap.rememberWriteModeAcrossRestarts ? .on : .off
        promptLockedWriteCheck.state = snap.promptOnLockedWrite ? .on : .off
        standardClickRadio.state = (snap.menuBarClickMode == .standardMenu) ? .on : .off
        keepAwakeClickRadio.state = (snap.menuBarClickMode == .toggleKeepAwake) ? .on : .off
        airlockClickRadio.state = (snap.menuBarClickMode == .toggleAirlock) ? .on : .off

        let rawEnvPath = engine.layout.envScriptURL.path
        let home = PathUtils.realUserHome()
        let displayPath = rawEnvPath.hasPrefix(home + "/")
            ? "~" + String(rawEnvPath.dropFirst(home.count))
            : rawEnvPath
        envCommandField.stringValue = "source \(displayPath)"
        envCommandField.toolTip = "source \(rawEnvPath)"

        let prevProfileRow = profilesTable.selectedRow
        profilesSnapshot = snap.profiles
        profilesTable.reloadData()
        if prevProfileRow >= 0 && prevProfileRow < profilesSnapshot.count {
            profilesTable.selectRowIndexes(IndexSet(integer: prevProfileRow), byExtendingSelection: false)
        }
        updateProfileButtonStates()

        let prevSecretRow = secretsTable.selectedRow
        secretNames = (try? engine.policyStore.secretBackend.listAccounts(service: KeychainSecretBackend.secretsService)) ?? []
        secretsTable.reloadData()
        if prevSecretRow >= 0 && prevSecretRow < secretNames.count {
            secretsTable.selectRowIndexes(IndexSet(integer: prevSecretRow), byExtendingSelection: false)
        }
        updateSecretButtonStates()
    }

    // MARK: - Helper Card Builder

    private func makeSectionCard() -> (box: NSBox, content: NSStackView) {
        let box = NSBox()
        box.boxType = .custom
        box.cornerRadius = 10
        box.borderWidth = 1
        box.borderColor = NSColor.separatorColor.withAlphaComponent(0.55)
        box.fillColor = NSColor.controlBackgroundColor
        box.contentViewMargins = .zero
        box.translatesAutoresizingMaskIntoConstraints = false

        let inner = NSStackView()
        inner.orientation = .vertical
        inner.alignment = .leading
        inner.spacing = 9
        inner.translatesAutoresizingMaskIntoConstraints = false
        box.contentView?.addSubview(inner)

        if let cv = box.contentView {
            NSLayoutConstraint.activate([
                inner.topAnchor.constraint(equalTo: cv.topAnchor, constant: 12),
                inner.leadingAnchor.constraint(equalTo: cv.leadingAnchor, constant: 16),
                inner.trailingAnchor.constraint(equalTo: cv.trailingAnchor, constant: -16),
                inner.bottomAnchor.constraint(equalTo: cv.bottomAnchor, constant: -12)
            ])
        }
        return (box, inner)
    }

    // MARK: - Tab 1: General

    private func buildGeneralView() -> NSView {
        let root = NSView()
        let outer = NSStackView()
        outer.orientation = .vertical
        outer.alignment = .leading
        outer.spacing = 12
        outer.translatesAutoresizingMaskIntoConstraints = false

        // Card 1: Live Status & Write Access Valve
        let (liveCard, liveStack) = makeSectionCard()

        let topRow = NSStackView()
        topRow.orientation = .horizontal
        topRow.alignment = .centerY
        topRow.spacing = 10
        topRow.translatesAutoresizingMaskIntoConstraints = false

        masterStatusDot.font = NSFont.systemFont(ofSize: 15, weight: .bold)
        masterTitleLabel.font = NSFont.systemFont(ofSize: 14, weight: .semibold)
        masterSubtitleLabel.font = NSFont.systemFont(ofSize: 12)
        masterSubtitleLabel.textColor = .secondaryLabelColor

        let titleCol = NSStackView(views: [masterTitleLabel, masterSubtitleLabel])
        titleCol.orientation = .vertical
        titleCol.alignment = .leading
        titleCol.spacing = 2

        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)

        masterSwitch.target = self
        masterSwitch.action = #selector(handleMasterSwitchToggled)

        topRow.addArrangedSubview(masterStatusDot)
        topRow.addArrangedSubview(titleCol)
        topRow.addArrangedSubview(spacer)
        topRow.addArrangedSubview(masterSwitch)

        let writeRow = NSStackView()
        writeRow.orientation = .horizontal
        writeRow.alignment = .centerY
        writeRow.spacing = 10
        let writeLabel = NSTextField(labelWithString: "Write Access:")
        writeLabel.font = NSFont.systemFont(ofSize: 12.5, weight: .medium)
        writeLabel.textColor = .secondaryLabelColor

        writeModeSegment.target = self
        writeModeSegment.action = #selector(handleWriteSegmentChanged)
        writeModeSegment.segmentStyle = .rounded

        writeRow.addArrangedSubview(writeLabel)
        writeRow.addArrangedSubview(writeModeSegment)

        liveStack.addArrangedSubview(topRow)
        liveStack.addArrangedSubview(writeRow)
        topRow.widthAnchor.constraint(equalTo: liveStack.widthAnchor).isActive = true

        // Card 2: Built-in Keep Mac Awake (Caffeine Replacement)
        let (awakeCard, awakeStack) = makeSectionCard()
        let awakeHeader = NSTextField(labelWithString: "Built-In Keep Mac Awake (Caffeine Replacement)")
        awakeHeader.font = NSFont.systemFont(ofSize: 12, weight: .semibold)
        awakeHeader.textColor = .secondaryLabelColor
        awakeStack.addArrangedSubview(awakeHeader)

        let awakeRow = NSStackView()
        awakeRow.orientation = .horizontal
        awakeRow.alignment = .centerY
        awakeRow.spacing = 10
        let awakeLabel = NSTextField(labelWithString: "Keep Awake:")
        awakeLabel.font = NSFont.systemFont(ofSize: 12.5, weight: .medium)
        awakeLabel.textColor = .secondaryLabelColor

        keepAwakeSegment.target = self
        keepAwakeSegment.action = #selector(handleKeepAwakeSegmentChanged)
        keepAwakeSegment.segmentStyle = .rounded

        awakeRow.addArrangedSubview(awakeLabel)
        awakeRow.addArrangedSubview(keepAwakeSegment)
        awakeStack.addArrangedSubview(awakeRow)

        preventDisplaySleepCheck.target = self
        preventDisplaySleepCheck.action = #selector(handleSleepPolicyToggled)
        preventSleepDuringTasksCheck.target = self
        preventSleepDuringTasksCheck.action = #selector(handleSleepPolicyToggled)
        awakeStack.addArrangedSubview(preventDisplaySleepCheck)
        awakeStack.addArrangedSubview(preventSleepDuringTasksCheck)

        // Card 3: Startup, Persistence & Click Ergonomics
        let (behaviorCard, behaviorStack) = makeSectionCard()
        let behaviorHeader = NSTextField(labelWithString: "Startup, Persistence & Menu-Bar Click")
        behaviorHeader.font = NSFont.systemFont(ofSize: 12, weight: .semibold)
        behaviorHeader.textColor = .secondaryLabelColor
        behaviorStack.addArrangedSubview(behaviorHeader)

        launchAtLoginCheck.target = self
        launchAtLoginCheck.action = #selector(handleLaunchAtLoginToggled)
        rememberWriteCheck.target = self
        rememberWriteCheck.action = #selector(handleGeneralPolicyToggled)
        promptLockedWriteCheck.target = self
        promptLockedWriteCheck.action = #selector(handleGeneralPolicyToggled)

        behaviorStack.addArrangedSubview(launchAtLoginCheck)
        behaviorStack.addArrangedSubview(rememberWriteCheck)
        behaviorStack.addArrangedSubview(promptLockedWriteCheck)

        let divider = NSBox()
        divider.boxType = .separator
        divider.translatesAutoresizingMaskIntoConstraints = false
        behaviorStack.addArrangedSubview(divider)
        divider.widthAnchor.constraint(equalTo: behaviorStack.widthAnchor).isActive = true

        standardClickRadio.target = self
        standardClickRadio.action = #selector(handleClickModeChanged(_:))
        keepAwakeClickRadio.target = self
        keepAwakeClickRadio.action = #selector(handleClickModeChanged(_:))
        airlockClickRadio.target = self
        airlockClickRadio.action = #selector(handleClickModeChanged(_:))
        behaviorStack.addArrangedSubview(standardClickRadio)
        behaviorStack.addArrangedSubview(keepAwakeClickRadio)
        behaviorStack.addArrangedSubview(airlockClickRadio)

        // Card 4: Shell & Agent Integration
        let (shellCard, shellStack) = makeSectionCard()
        let shellHeader = NSTextField(labelWithString: "Transparent Agent & Shell Shim Setup")
        shellHeader.font = NSFont.systemFont(ofSize: 12, weight: .semibold)
        shellHeader.textColor = .secondaryLabelColor
        shellStack.addArrangedSubview(shellHeader)

        let envRow = NSStackView()
        envRow.orientation = .horizontal
        envRow.alignment = .centerY
        envRow.spacing = 10
        envRow.translatesAutoresizingMaskIntoConstraints = false

        let codePill = NSBox()
        codePill.boxType = .custom
        codePill.cornerRadius = 6
        codePill.borderWidth = 1
        codePill.borderColor = NSColor.separatorColor.withAlphaComponent(0.5)
        codePill.fillColor = NSColor.windowBackgroundColor
        codePill.contentViewMargins = .zero
        codePill.translatesAutoresizingMaskIntoConstraints = false
        codePill.setContentHuggingPriority(.defaultLow, for: .horizontal)

        envCommandField.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
        envCommandField.textColor = .labelColor
        envCommandField.isSelectable = true
        envCommandField.lineBreakMode = .byTruncatingMiddle
        envCommandField.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        envCommandField.setContentHuggingPriority(.defaultLow, for: .horizontal)
        codePill.contentView?.addSubview(envCommandField)
        envCommandField.translatesAutoresizingMaskIntoConstraints = false
        if let pillCV = codePill.contentView {
            NSLayoutConstraint.activate([
                envCommandField.leadingAnchor.constraint(equalTo: pillCV.leadingAnchor, constant: 10),
                envCommandField.trailingAnchor.constraint(equalTo: pillCV.trailingAnchor, constant: -10),
                envCommandField.centerYAnchor.constraint(equalTo: pillCV.centerYAnchor),
                codePill.heightAnchor.constraint(equalToConstant: 28)
            ])
        }

        let copyBtn = NSButton(title: "Copy Command", target: self, action: #selector(copyEnvCommand))
        copyBtn.bezelStyle = .rounded
        copyBtn.setContentCompressionResistancePriority(.required, for: .horizontal)
        copyEnvButton = copyBtn

        let auditBtn = NSButton(title: "Audit Log...", target: self, action: #selector(openAuditClicked))
        auditBtn.bezelStyle = .rounded
        auditBtn.setContentCompressionResistancePriority(.required, for: .horizontal)

        envRow.addArrangedSubview(codePill)
        envRow.addArrangedSubview(copyBtn)
        envRow.addArrangedSubview(auditBtn)
        shellStack.addArrangedSubview(envRow)
        envRow.widthAnchor.constraint(equalTo: shellStack.widthAnchor).isActive = true

        for card in [liveCard, awakeCard, behaviorCard, shellCard] {
            outer.addArrangedSubview(card)
            card.widthAnchor.constraint(equalTo: outer.widthAnchor).isActive = true
        }

        root.addSubview(outer)
        NSLayoutConstraint.activate([
            outer.topAnchor.constraint(equalTo: root.topAnchor, constant: 14),
            outer.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 20),
            outer.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -20)
        ])
        return root
    }

    // MARK: - Tab 2: Whitelist Profiles

    private func buildProfilesView() -> NSView {
        let root = NSView()

        let subtitle = NSTextField(labelWithString: "Tick the checkbox to enable or pause individual services. Double-click any row to edit allowed domains, base URLs, or credentials.")
        subtitle.font = NSFont.systemFont(ofSize: 12)
        subtitle.textColor = .secondaryLabelColor
        subtitle.translatesAutoresizingMaskIntoConstraints = false

        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        scroll.translatesAutoresizingMaskIntoConstraints = false

        profilesTable.tag = 1
        profilesTable.usesAlternatingRowBackgroundColors = true
        profilesTable.rowHeight = 28
        profilesTable.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
        profilesTable.delegate = self
        profilesTable.dataSource = self
        profilesTable.target = self
        profilesTable.doubleAction = #selector(editSelectedProfile)

        let cols: [(String, String, CGFloat, CGFloat)] = [
            ("on", "On", 42, 48),
            ("name", "Service", 168, 220),
            ("kind", "Mode", 98, 120),
            ("access", "Access", 92, 110),
            ("hosts", "Allowed Domains", 240, 900)
        ]
        for (id, title, w, maxW) in cols {
            let c = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(id))
            c.title = title
            c.width = w
            c.minWidth = 38
            c.maxWidth = maxW
            profilesTable.addTableColumn(c)
        }
        scroll.documentView = profilesTable

        let btnRow = NSStackView()
        btnRow.orientation = .horizontal
        btnRow.spacing = 8
        btnRow.translatesAutoresizingMaskIntoConstraints = false

        let addBtn = NSButton(title: "+ Add Service...", target: self, action: #selector(addProfileClicked))
        addBtn.bezelStyle = .rounded

        editProfileBtn = NSButton(title: "Edit...", target: self, action: #selector(editSelectedProfile))
        editProfileBtn.bezelStyle = .rounded

        rwProfileBtn = NSButton(title: "Switch Read / Write", target: self, action: #selector(toggleSelectedProfileRW))
        rwProfileBtn.bezelStyle = .rounded

        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)

        removeProfileBtn = NSButton(title: "Remove...", target: self, action: #selector(removeSelectedProfile))
        removeProfileBtn.bezelStyle = .rounded

        btnRow.addArrangedSubview(addBtn)
        btnRow.addArrangedSubview(editProfileBtn)
        btnRow.addArrangedSubview(rwProfileBtn)
        btnRow.addArrangedSubview(spacer)
        btnRow.addArrangedSubview(removeProfileBtn)

        root.addSubview(subtitle)
        root.addSubview(scroll)
        root.addSubview(btnRow)

        NSLayoutConstraint.activate([
            subtitle.topAnchor.constraint(equalTo: root.topAnchor, constant: 14),
            subtitle.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 20),
            subtitle.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -20),

            scroll.topAnchor.constraint(equalTo: subtitle.bottomAnchor, constant: 10),
            scroll.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 20),
            scroll.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -20),
            scroll.bottomAnchor.constraint(equalTo: btnRow.topAnchor, constant: -12),

            btnRow.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 20),
            btnRow.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -20),
            btnRow.bottomAnchor.constraint(equalTo: root.bottomAnchor, constant: -14)
        ])
        return root
    }

    // MARK: - Tab 3: Keychain Secrets

    private func buildSecretsView() -> NSView {
        let root = NSView()
        let caption = NSTextField(labelWithString: "API tokens are encrypted with AES-256-GCM inside Sidehatch's host-isolated vault (0700/0600, zero Keychain popups). Sidehatch injects credentials on the host side without exposing plaintext secrets to AI agents.")
        caption.font = NSFont.systemFont(ofSize: 12)
        caption.textColor = .secondaryLabelColor
        caption.lineBreakMode = .byWordWrapping
        caption.maximumNumberOfLines = 2
        caption.translatesAutoresizingMaskIntoConstraints = false

        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        scroll.translatesAutoresizingMaskIntoConstraints = false

        secretsTable.tag = 2
        secretsTable.usesAlternatingRowBackgroundColors = true
        secretsTable.rowHeight = 28
        secretsTable.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
        secretsTable.delegate = self
        secretsTable.dataSource = self

        let c1 = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("secret_name"))
        c1.title = "Secret Name"
        c1.width = 230
        c1.minWidth = 140

        let c2 = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("secret_used_by"))
        c2.title = "Referenced By Profiles"
        c2.width = 410
        c2.minWidth = 180

        secretsTable.addTableColumn(c1)
        secretsTable.addTableColumn(c2)
        scroll.documentView = secretsTable

        let btnRow = NSStackView()
        btnRow.orientation = .horizontal
        btnRow.spacing = 8
        btnRow.translatesAutoresizingMaskIntoConstraints = false

        let addBtn = NSButton(title: "+ Add / Rotate Secret...", target: self, action: #selector(addOrRotateSecret))
        addBtn.bezelStyle = .rounded

        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)

        deleteSecretBtn = NSButton(title: "Delete Secret...", target: self, action: #selector(deleteSelectedSecret))
        deleteSecretBtn.bezelStyle = .rounded

        btnRow.addArrangedSubview(addBtn)
        btnRow.addArrangedSubview(spacer)
        btnRow.addArrangedSubview(deleteSecretBtn)

        root.addSubview(caption)
        root.addSubview(scroll)
        root.addSubview(btnRow)

        NSLayoutConstraint.activate([
            caption.topAnchor.constraint(equalTo: root.topAnchor, constant: 14),
            caption.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 20),
            caption.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -20),

            scroll.topAnchor.constraint(equalTo: caption.bottomAnchor, constant: 10),
            scroll.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 20),
            scroll.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -20),
            scroll.bottomAnchor.constraint(equalTo: btnRow.topAnchor, constant: -12),

            btnRow.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 20),
            btnRow.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -20),
            btnRow.bottomAnchor.constraint(equalTo: root.bottomAnchor, constant: -14)
        ])
        return root
    }

    // MARK: - NSTableView DataSource & Delegate

    public func numberOfRows(in tableView: NSTableView) -> Int {
        tableView.tag == 1 ? profilesSnapshot.count : secretNames.count
    }

    public func tableViewSelectionDidChange(_ notification: Notification) {
        guard let tv = notification.object as? NSTableView else { return }
        if tv.tag == 1 {
            updateProfileButtonStates()
        } else {
            updateSecretButtonStates()
        }
    }

    private func updateProfileButtonStates() {
        let hasSel = profilesTable.selectedRow >= 0 && profilesTable.selectedRow < profilesSnapshot.count
        editProfileBtn?.isEnabled = hasSel
        rwProfileBtn?.isEnabled = hasSel
        removeProfileBtn?.isEnabled = hasSel
    }

    private func updateSecretButtonStates() {
        let hasSel = secretsTable.selectedRow >= 0 && secretsTable.selectedRow < secretNames.count
        deleteSecretBtn?.isEnabled = hasSel
    }

    public func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        guard let colID = tableColumn?.identifier.rawValue else { return nil }

        if tableView.tag == 1 {
            guard row < profilesSnapshot.count else { return nil }
            let p = profilesSnapshot[row]

            if colID == "on" {
                let container = NSView()
                let cb = NSButton(checkboxWithTitle: "", target: self, action: #selector(inlineProfileCheckboxToggled(_:)))
                cb.state = p.enabled ? .on : .off
                cb.tag = row
                cb.translatesAutoresizingMaskIntoConstraints = false
                container.addSubview(cb)
                NSLayoutConstraint.activate([
                    cb.centerXAnchor.constraint(equalTo: container.centerXAnchor),
                    cb.centerYAnchor.constraint(equalTo: container.centerYAnchor)
                ])
                return container
            }

            let (wrap, cell) = makeCenteredTableCell(tableView: tableView, identifier: "p_\(colID)")
            cell.alphaValue = p.enabled ? 1.0 : 0.52

            switch colID {
            case "name":
                cell.font = NSFont.systemFont(ofSize: 12.5, weight: .medium)
                cell.stringValue = p.displayName
                wrap.toolTip = "Profile ID: \(p.id)"
            case "kind":
                cell.font = NSFont.systemFont(ofSize: 11.5, weight: .medium)
                cell.textColor = .secondaryLabelColor
                switch p.kind {
                case .git: cell.stringValue = "Git Host"
                case .http: cell.stringValue = "HTTPS API"
                case .proxiedExec: cell.stringValue = "Script Fence"
                }
            case "access":
                cell.font = NSFont.systemFont(ofSize: 11.5, weight: .semibold)
                cell.textColor = p.allowWrites ? .systemBlue : .secondaryLabelColor
                cell.stringValue = p.allowWrites ? "Read + Write" : "Read-Only"
            case "hosts":
                cell.font = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular)
                let joined = p.allowedHosts.joined(separator: ", ")
                cell.stringValue = joined
                var tip = "Allowed Domains: \(joined)"
                if let base = p.baseURL { tip += "\nBase URL: \(base)" }
                if !p.allowedDirectories.isEmpty { tip += "\nDirectories: \(p.allowedDirectories.joined(separator: ", "))" }
                wrap.toolTip = tip
            default: break
            }
            return wrap
        } else {
            guard row < secretNames.count else { return nil }
            let name = secretNames[row]
            let (wrap, cell) = makeCenteredTableCell(tableView: tableView, identifier: "s_\(colID)")
            if colID == "secret_name" {
                cell.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .medium)
                cell.stringValue = name
            } else {
                let refs = profilesSnapshot.filter { prof in
                    prof.auth?.secretName == name || prof.envSecrets.values.contains(name)
                }.map(\.displayName)
                if refs.isEmpty {
                    cell.textColor = .tertiaryLabelColor
                    cell.stringValue = "Encrypted in Host Vault (not currently bound to a profile)"
                } else {
                    cell.textColor = .secondaryLabelColor
                    cell.stringValue = refs.joined(separator: ", ")
                }
            }
            return wrap
        }
    }

    private func makeCenteredTableCell(tableView: NSTableView, identifier: String) -> (NSView, NSTextField) {
        let id = NSUserInterfaceItemIdentifier(identifier)
        if let reused = tableView.makeView(withIdentifier: id, owner: nil),
           let tf = reused.subviews.first as? NSTextField {
            tf.font = NSFont.systemFont(ofSize: 12)
            tf.textColor = .labelColor
            tf.alphaValue = 1.0
            return (reused, tf)
        }
        let wrap = NSView()
        wrap.identifier = id
        let tf = NSTextField(labelWithString: "")
        tf.lineBreakMode = .byTruncatingTail
        tf.translatesAutoresizingMaskIntoConstraints = false
        wrap.addSubview(tf)
        NSLayoutConstraint.activate([
            tf.leadingAnchor.constraint(equalTo: wrap.leadingAnchor, constant: 4),
            tf.trailingAnchor.constraint(equalTo: wrap.trailingAnchor, constant: -4),
            tf.centerYAnchor.constraint(equalTo: wrap.centerYAnchor)
        ])
        return (wrap, tf)
    }

    // MARK: - General Actions

    @objc private func handleMasterSwitchToggled() {
        engine.masterActive = (masterSwitch.state == .on)
        refreshAll()
    }

    @objc private func handleWriteSegmentChanged() {
        switch writeModeSegment.selectedSegment {
        case 0: engine.writeValve = .locked
        case 1: engine.writeValve = .timed(until: Date().addingTimeInterval(15 * 60))
        case 2: engine.writeValve = .timed(until: Date().addingTimeInterval(60 * 60))
        default: engine.writeValve = .indefinite
        }
        refreshAll()
    }

    @objc private func handleKeepAwakeSegmentChanged() {
        switch keepAwakeSegment.selectedSegment {
        case 0: engine.keepAwake = .off
        case 1: engine.keepAwake = .timed(until: Date().addingTimeInterval(30 * 60))
        case 2: engine.keepAwake = .timed(until: Date().addingTimeInterval(60 * 60))
        case 3: engine.keepAwake = .timed(until: Date().addingTimeInterval(120 * 60))
        default: engine.keepAwake = .indefinite
        }
        refreshAll()
    }

    @objc private func handleSleepPolicyToggled() {
        let preventDisp = (preventDisplaySleepCheck.state == .on)
        let preventTasks = (preventSleepDuringTasksCheck.state == .on)
        try? engine.updatePersistentPolicy { store in
            store.keepAwakePreventDisplaySleep = preventDisp
            store.preventSleepDuringTasks = preventTasks
        }
        refreshAll()
    }

    @objc private func handleLaunchAtLoginToggled() {
        do {
            if launchAtLoginCheck.state == .on {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
        } catch {
            let alert = NSAlert(error: error)
            alert.icon = IconRenderer.fullColorAppIcon(dimension: 128)
            alert.runModal()
        }
        refreshAll()
    }

    @objc private func handleGeneralPolicyToggled() {
        let remember = (rememberWriteCheck.state == .on)
        let prompt = (promptLockedWriteCheck.state == .on)
        try? engine.updatePersistentPolicy { store in
            store.rememberWriteModeAcrossRestarts = remember
            store.promptOnLockedWrite = prompt
            let rep = engine.writeValve.persistedRepresentation()
            store.persistedWriteMode = rep.mode
            store.persistedWriteUntil = rep.until
        }
        refreshAll()
    }

    @objc private func handleClickModeChanged(_ sender: NSButton) {
        let mode: MenuBarClickMode
        if sender === keepAwakeClickRadio {
            mode = .toggleKeepAwake
        } else if sender === airlockClickRadio {
            mode = .toggleAirlock
        } else {
            mode = .standardMenu
        }
        try? engine.updatePersistentPolicy { store in
            store.menuBarClickMode = mode
        }
        refreshAll()
    }

    @objc private func copyEnvCommand() {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString("source \"\(engine.layout.envScriptURL.path)\"", forType: .string)
        copyEnvButton?.title = "✓ Copied"
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
            self?.copyEnvButton?.title = "Copy Command"
        }
    }

    @objc private func openAuditClicked() {
        onOpenAuditLog()
    }

    // MARK: - Profile Actions

    @objc private func inlineProfileCheckboxToggled(_ sender: NSButton) {
        let row = sender.tag
        guard row >= 0 && row < profilesSnapshot.count else { return }
        let id = profilesSnapshot[row].id
        let newState = (sender.state == .on)
        try? engine.updatePersistentPolicy { store in
            if let idx = store.profiles.firstIndex(where: { $0.id == id }) {
                store.profiles[idx].enabled = newState
            }
        }
        refreshAll()
    }

    @objc private func addProfileClicked() {
        presentProfileEditor(existing: nil)
    }

    @objc private func editSelectedProfile() {
        let row = profilesTable.selectedRow
        guard row >= 0 && row < profilesSnapshot.count else { return }
        presentProfileEditor(existing: profilesSnapshot[row])
    }

    @objc private func toggleSelectedProfileRW() {
        let row = profilesTable.selectedRow
        guard row >= 0 && row < profilesSnapshot.count else { return }
        let id = profilesSnapshot[row].id
        try? engine.updatePersistentPolicy { store in
            if let idx = store.profiles.firstIndex(where: { $0.id == id }) {
                store.profiles[idx].allowWrites.toggle()
            }
        }
        refreshAll()
    }

    @objc private func removeSelectedProfile() {
        let row = profilesTable.selectedRow
        guard row >= 0 && row < profilesSnapshot.count else { return }
        let prof = profilesSnapshot[row]

        let confirm = NSAlert()
        confirm.alertStyle = .warning
        confirm.icon = IconRenderer.fullColorAppIcon(dimension: 128)
        confirm.messageText = "Remove '\(prof.displayName)'?"
        confirm.informativeText = "AI agents will no longer be allowed to access \(prof.allowedHosts.joined(separator: ", ")) under profile '\(prof.id)'."
        confirm.addButton(withTitle: "Remove")
        confirm.addButton(withTitle: "Cancel")
        guard confirm.runModal() == .alertFirstButtonReturn else { return }

        try? engine.updatePersistentPolicy { store in
            store.profiles.removeAll { $0.id == prof.id }
        }
        refreshAll()
    }

    private func presentProfileEditor(existing: CapabilityProfile?) {
        let isEditing = (existing != nil)
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.icon = IconRenderer.fullColorAppIcon(dimension: 128)
        alert.messageText = isEditing ? "Edit Whitelist Service" : "Add Whitelist Service"
        alert.informativeText = "Specify concrete domains (e.g. github.com or *.example.com). Bare '*' wildcards are prohibited."

        let form = NSStackView(frame: NSRect(x: 0, y: 0, width: 440, height: 250))
        form.orientation = .vertical
        form.alignment = .leading
        form.spacing = 7

        func makeCaption(_ text: String) -> NSTextField {
            let lbl = NSTextField(labelWithString: text)
            lbl.font = NSFont.systemFont(ofSize: 11.5, weight: .medium)
            lbl.textColor = .secondaryLabelColor
            return lbl
        }

        let kindPopup = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 440, height: 26), pullsDown: false)
        kindPopup.addItems(withTitles: [
            "Git Remote Host (fetch / pull / push)",
            "HTTPS API Gateway (Encrypted Vault header injection)",
            "Script Directory (proxied-exec domain fence)"
        ])

        let idField = NSTextField(frame: NSRect(x: 0, y: 0, width: 440, height: 24))
        idField.placeholderString = "Unique ID (e.g. github-git, github-api, ci-scripts)"

        let nameField = NSTextField(frame: NSRect(x: 0, y: 0, width: 440, height: 24))
        nameField.placeholderString = "Display Name (e.g. GitHub Git)"

        let hostsField = NSTextField(frame: NSRect(x: 0, y: 0, width: 440, height: 24))
        hostsField.placeholderString = "Allowed Domains, comma-separated (e.g. github.com, api.github.com)"

        let extraLabel = makeCaption("Optional Base URL (HTTPS) or Allowed Script Directory (Script Fence):")
        let extraField = NSTextField(frame: NSRect(x: 0, y: 0, width: 440, height: 24))
        extraField.placeholderString = "Leave blank for Git; e.g. api base URL or local scripts folder"

        let rwCheck = NSButton(checkboxWithTitle: "Permit Write operations (gated by Write Access Mode)", target: nil, action: nil)
        rwCheck.state = .on

        if let p = existing {
            switch p.kind {
            case .git: kindPopup.selectItem(at: 0)
            case .http: kindPopup.selectItem(at: 1)
            case .proxiedExec: kindPopup.selectItem(at: 2)
            }
            idField.stringValue = p.id
            idField.isEditable = false
            nameField.stringValue = p.displayName
            hostsField.stringValue = p.allowedHosts.joined(separator: ", ")
            if p.kind == .http {
                extraField.stringValue = p.baseURL ?? ""
            } else if p.kind == .proxiedExec {
                extraField.stringValue = p.allowedDirectories.joined(separator: ", ")
            }
            rwCheck.state = p.allowWrites ? .on : .off
        }

        for v in [
            makeCaption("Service Mode:"), kindPopup,
            makeCaption("Profile ID & Display Name:"), idField, nameField,
            makeCaption("Allowed Domains:"), hostsField,
            extraLabel, extraField,
            rwCheck
        ] {
            form.addArrangedSubview(v)
        }
        form.layoutSubtreeIfNeeded()
        form.frame.size.height = form.fittingSize.height + 6
        alert.accessoryView = form
        alert.addButton(withTitle: isEditing ? "Save Changes" : "Add Service")
        alert.addButton(withTitle: "Cancel")

        guard alert.runModal() == .alertFirstButtonReturn else { return }

        let id = idField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let name = nameField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let hosts = hostsField.stringValue
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && $0 != "*" }
        let extra = extraField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)

        guard !id.isEmpty, !hosts.isEmpty else {
            let err = NSAlert()
            err.alertStyle = .warning
            err.icon = IconRenderer.fullColorAppIcon(dimension: 128)
            err.messageText = "Profile ID and at least one concrete Allowed Domain are required."
            err.runModal()
            return
        }

        let kind: ProfileKind
        switch kindPopup.indexOfSelectedItem {
        case 0: kind = .git
        case 1: kind = .http
        default: kind = .proxiedExec
        }

        let dirs = extra
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        let updated = CapabilityProfile(
            id: id,
            displayName: name.isEmpty ? id : name,
            enabled: existing?.enabled ?? true,
            allowWrites: rwCheck.state == .on,
            kind: kind,
            allowedHosts: hosts,
            workspaceRoots: existing?.workspaceRoots ?? ["~/Documents", "/tmp"],
            baseURL: (kind == .http && !extra.isEmpty) ? extra : nil,
            auth: (kind == .http) ? existing?.auth : nil,
            readPostPathPatterns: existing?.readPostPathPatterns ?? [],
            allowedOutputRoots: existing?.allowedOutputRoots ?? ["/tmp", "~/Downloads", "~/Documents"],
            allowedDirectories: (kind == .proxiedExec) ? dirs : [],
            allowedExecutables: existing?.allowedExecutables ?? [],
            blockedFilenames: existing?.blockedFilenames ?? ["hot_reload.py"],
            envSecrets: existing?.envSecrets ?? [:],
            envFiles: existing?.envFiles ?? [],
            writeKeywords: existing?.writeKeywords ?? [
                "push", "create", "delete", "remove", "update", "merge",
                "start", "stop", "retry", "review", "upload", "publish"
            ],
            enforceChildSandbox: existing?.enforceChildSandbox ?? true
        )

        try? engine.updatePersistentPolicy { store in
            if let idx = store.profiles.firstIndex(where: { $0.id == updated.id }) {
                store.profiles[idx] = updated
            } else {
                store.profiles.append(updated)
            }
        }
        refreshAll()
    }

    // MARK: - Keychain Secret Actions

    @objc private func addOrRotateSecret() {
        NativeApprovalController.promptManualSecretEntry(policyStore: engine.policyStore)
        refreshAll()
    }

    @objc private func deleteSelectedSecret() {
        let row = secretsTable.selectedRow
        guard row >= 0 && row < secretNames.count else { return }
        let name = secretNames[row]

        let confirm = NSAlert()
        confirm.alertStyle = .warning
        confirm.icon = IconRenderer.fullColorAppIcon(dimension: 128)
        confirm.messageText = "Delete Secret '\(name)'?"
        confirm.informativeText = "This permanently removes '\(name)' from Sidehatch's encrypted Host Vault."
        confirm.addButton(withTitle: "Delete")
        confirm.addButton(withTitle: "Cancel")
        guard confirm.runModal() == .alertFirstButtonReturn else { return }

        try? engine.policyStore.secretBackend.deleteSecret(account: name, service: KeychainSecretBackend.secretsService)
        refreshAll()
    }
}
