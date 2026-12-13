import AppKit
import Foundation
import SidehatchCore

@MainActor
public final class AuditWindowController: NSWindowController, NSTableViewDataSource, NSTableViewDelegate, NSSearchFieldDelegate {
    private let engine: ExecutionEngine
    private var allEntries: [AuditEntry] = []
    private var filteredEntries: [AuditEntry] = []

    private let filterSegment = NSSegmentedControl(
        labels: ["All", "OK", "Failed", "Blocked", "Writes"],
        trackingMode: .selectOne,
        target: nil,
        action: nil
    )
    private let searchField = NSSearchField()
    private let countLabel = NSTextField(labelWithString: "0 entries")
    private let tableView = NSTableView()
    private var detailTextView: NSTextView!
    private var copyDetailButton: NSButton!
    private var clearButton: NSButton!

    private lazy var timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "MM-dd HH:mm:ss"
        return f
    }()

    public init(engine: ExecutionEngine) {
        self.engine = engine
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 900, height: 540),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        win.title = "Sidehatch Audit Log"
        win.backgroundColor = .windowBackgroundColor
        win.minSize = NSSize(width: 720, height: 390)
        win.isReleasedWhenClosed = false
        win.center()
        super.init(window: win)
        buildUI()
        reloadFromEngine()
    }

    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    public func showAndFocus() {
        reloadFromEngine()
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }

    public func focusSearchField() {
        window?.makeFirstResponder(searchField)
    }

    public func reloadFromEngine() {
        allEntries = engine.recentAudits
        applyFilter()
    }

    private func buildUI() {
        guard let content = window?.contentView else { return }

        // Top toolbar row
        let topBar = NSStackView()
        topBar.orientation = .horizontal
        topBar.alignment = .centerY
        topBar.spacing = 10
        topBar.translatesAutoresizingMaskIntoConstraints = false

        filterSegment.selectedSegment = 0
        filterSegment.segmentStyle = .rounded
        filterSegment.target = self
        filterSegment.action = #selector(filterChanged)

        searchField.placeholderString = "Filter profile, command, domain, exit code, or error (⌘F)..."
        searchField.delegate = self
        searchField.target = self
        searchField.action = #selector(filterChanged)
        searchField.translatesAutoresizingMaskIntoConstraints = false
        searchField.widthAnchor.constraint(greaterThanOrEqualToConstant: 250).isActive = true

        countLabel.font = NSFont.monospacedDigitSystemFont(ofSize: 12, weight: .medium)
        countLabel.textColor = .secondaryLabelColor

        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)

        copyDetailButton = NSButton(title: "Copy Detail", target: self, action: #selector(copySelectedDetail))
        copyDetailButton.bezelStyle = .rounded

        let revealBtn = NSButton(title: "Reveal File", target: self, action: #selector(revealLogFile))
        revealBtn.bezelStyle = .rounded

        clearButton = NSButton(title: "Clear...", target: self, action: #selector(clearLogs))
        clearButton.bezelStyle = .rounded

        topBar.addArrangedSubview(filterSegment)
        topBar.addArrangedSubview(searchField)
        topBar.addArrangedSubview(countLabel)
        topBar.addArrangedSubview(spacer)
        topBar.addArrangedSubview(copyDetailButton)
        topBar.addArrangedSubview(revealBtn)
        topBar.addArrangedSubview(clearButton)

        // TableView inside ScrollView
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        scroll.translatesAutoresizingMaskIntoConstraints = false

        tableView.usesAlternatingRowBackgroundColors = true
        tableView.rowHeight = 26
        tableView.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
        tableView.delegate = self
        tableView.dataSource = self

        let cols: [(String, String, CGFloat, CGFloat)] = [
            ("time", "Time", 108, 124),
            ("status", "Outcome", 98, 114),
            ("tier", "Tier", 58, 70),
            ("profile", "Profile", 122, 175),
            ("duration", "Latency", 76, 94),
            ("summary", "Request & Details", 360, 1400)
        ]
        for (id, title, width, maxW) in cols {
            let col = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(id))
            col.title = title
            col.width = width
            col.minWidth = 52
            col.maxWidth = maxW
            tableView.addTableColumn(col)
        }
        scroll.documentView = tableView

        // Bottom inspector pane
        let detailScroll = NSScrollView()
        detailScroll.hasVerticalScroller = true
        detailScroll.borderType = .bezelBorder
        detailScroll.translatesAutoresizingMaskIntoConstraints = false

        let tv = NSTextView(frame: NSRect(x: 0, y: 0, width: 860, height: 104))
        tv.isEditable = false
        tv.isSelectable = true
        tv.font = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular)
        tv.textContainerInset = NSSize(width: 8, height: 8)
        tv.backgroundColor = .controlBackgroundColor
        detailTextView = tv
        detailScroll.documentView = tv

        content.addSubview(topBar)
        content.addSubview(scroll)
        content.addSubview(detailScroll)

        NSLayoutConstraint.activate([
            topBar.topAnchor.constraint(equalTo: content.topAnchor, constant: 12),
            topBar.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 16),
            topBar.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -16),

            scroll.topAnchor.constraint(equalTo: topBar.bottomAnchor, constant: 10),
            scroll.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 16),
            scroll.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -16),

            detailScroll.topAnchor.constraint(equalTo: scroll.bottomAnchor, constant: 10),
            detailScroll.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 16),
            detailScroll.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -16),
            detailScroll.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -14),
            detailScroll.heightAnchor.constraint(equalToConstant: 108)
        ])
    }

    @objc private func filterChanged() {
        applyFilter()
    }

    public func controlTextDidChange(_ obj: Notification) {
        applyFilter()
    }

    private func applyFilter() {
        let query = searchField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let seg = filterSegment.selectedSegment

        filteredEntries = allEntries.filter { entry in
            let kind = entry.outcomeKind
            switch seg {
            case 1:
                if kind != .succeeded { return false }
            case 2:
                switch kind {
                case .failed, .timedOut: break
                default: return false
                }
            case 3:
                if kind != .blocked { return false }
            case 4:
                if entry.tier != .write { return false }
            default:
                break
            }
            if query.isEmpty { return true }
            let codeText = entry.exitCode.map { "exit \($0)" } ?? ""
            let hay = "\(entry.profileId) \(entry.summary) \(entry.reason ?? "") \(entry.errorExcerpt ?? "") \(codeText) \(entry.tier.rawValue)".lowercased()
            return hay.contains(query)
        }

        let blockedCount = filteredEntries.filter { $0.outcomeKind == .blocked }.count
        let failedCount = filteredEntries.filter {
            switch $0.outcomeKind {
            case .failed, .timedOut: return true
            default: return false
            }
        }.count

        var parts = ["\(filteredEntries.count) shown"]
        if failedCount > 0 { parts.append("\(failedCount) failed") }
        if blockedCount > 0 { parts.append("\(blockedCount) blocked") }
        countLabel.stringValue = parts.joined(separator: " · ")
        clearButton?.isEnabled = !allEntries.isEmpty

        let prevRow = tableView.selectedRow
        tableView.reloadData()

        if !filteredEntries.isEmpty {
            let targetRow = (prevRow >= 0 && prevRow < filteredEntries.count) ? prevRow : 0
            tableView.selectRowIndexes(IndexSet(integer: targetRow), byExtendingSelection: false)
            updateDetailPane(for: targetRow)
            copyDetailButton?.isEnabled = true
        } else {
            detailTextView.textColor = .secondaryLabelColor
            detailTextView.string = allEntries.isEmpty
                ? "No requests recorded yet. Requests routed through Sidehatch appear here live."
                : "No audit records match the current filter."
            copyDetailButton?.isEnabled = false
        }
    }

    public func numberOfRows(in tableView: NSTableView) -> Int {
        filteredEntries.count
    }

    public func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        guard row < filteredEntries.count, let colID = tableColumn?.identifier.rawValue else { return nil }
        let entry = filteredEntries[row]

        let id = NSUserInterfaceItemIdentifier("cell_\(colID)")
        let wrap: NSView
        let cell: NSTextField
        if let reused = tableView.makeView(withIdentifier: id, owner: nil),
           let tf = reused.subviews.first as? NSTextField {
            wrap = reused
            cell = tf
        } else {
            wrap = NSView()
            wrap.identifier = id
            cell = NSTextField(labelWithString: "")
            cell.lineBreakMode = .byTruncatingTail
            cell.translatesAutoresizingMaskIntoConstraints = false
            wrap.addSubview(cell)
            NSLayoutConstraint.activate([
                cell.leadingAnchor.constraint(equalTo: wrap.leadingAnchor, constant: 4),
                cell.trailingAnchor.constraint(equalTo: wrap.trailingAnchor, constant: -4),
                cell.centerYAnchor.constraint(equalTo: wrap.centerYAnchor)
            ])
        }

        cell.textColor = .labelColor
        cell.font = NSFont.systemFont(ofSize: 12)
        cell.alignment = .left

        switch colID {
        case "time":
            cell.font = NSFont.monospacedDigitSystemFont(ofSize: 11.5, weight: .regular)
            cell.textColor = .secondaryLabelColor
            cell.stringValue = timeFormatter.string(from: entry.timestamp)
        case "status":
            cell.font = NSFont.systemFont(ofSize: 11.5, weight: .semibold)
            switch entry.outcomeKind {
            case .succeeded:
                cell.textColor = .systemGreen
                cell.stringValue = "● OK"
            case .timedOut:
                cell.textColor = .systemOrange
                cell.stringValue = "⏱ Timeout"
            case .failed(let code):
                cell.textColor = .systemOrange
                cell.stringValue = entry.exitCode != nil ? "⚠ Exit \(code)" : "⚠ Non-Zero"
            case .blocked:
                cell.textColor = .systemRed
                cell.stringValue = "✕ Blocked"
            }
        case "tier":
            cell.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .semibold)
            cell.textColor = (entry.tier == .write) ? .systemOrange : .secondaryLabelColor
            cell.stringValue = entry.tier.rawValue.uppercased()
        case "profile":
            cell.font = NSFont.systemFont(ofSize: 12, weight: .medium)
            cell.stringValue = entry.profileId
        case "duration":
            cell.font = NSFont.monospacedDigitSystemFont(ofSize: 11.5, weight: .regular)
            cell.alignment = .right
            cell.textColor = .secondaryLabelColor
            cell.stringValue = "\(entry.durationMs) ms"
        case "summary":
            cell.font = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular)
            let suffix = entry.reason ?? entry.errorExcerpt
            let fullText = (suffix?.isEmpty == false)
                ? "\(entry.summary)  —  \(suffix!)"
                : entry.summary
            cell.stringValue = fullText
            wrap.toolTip = fullText
        default:
            break
        }
        return wrap
    }

    public func tableViewSelectionDidChange(_ notification: Notification) {
        let row = tableView.selectedRow
        if row >= 0 && row < filteredEntries.count {
            updateDetailPane(for: row)
        }
    }

    private func updateDetailPane(for row: Int) {
        guard row >= 0 && row < filteredEntries.count else { return }
        let e = filteredEntries[row]
        let outcomeLabel: String
        switch e.outcomeKind {
        case .succeeded: outcomeLabel = "ALLOWED (EXIT 0)"
        case .timedOut: outcomeLabel = "ALLOWED -> TIMED OUT (EXIT 124)"
        case .failed(let code): outcomeLabel = e.exitCode != nil ? "ALLOWED -> FAILED (EXIT \(code))" : "NON-ZERO EXIT (LEGACY)"
        case .blocked: outcomeLabel = "BLOCKED BY POLICY"
        }
        var lines = [
            "Time    : \(timeFormatter.string(from: e.timestamp))   |   Outcome: \(outcomeLabel)   |   Tier: \(e.tier.rawValue.uppercased())   |   Latency: \(e.durationMs) ms",
            "Profile : \(e.profileId)",
            "Request : \(e.summary)"
        ]
        if let r = e.reason, !r.isEmpty {
            lines.append("Reason  : \(r)")
        }
        if let err = e.errorExcerpt, !err.isEmpty {
            lines.append("Error   : \(err)")
        }
        detailTextView.textColor = .labelColor
        detailTextView.string = lines.joined(separator: "\n")
    }

    @objc private func copySelectedDetail() {
        let text = detailTextView.string
        guard !text.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        copyDetailButton.title = "✓ Copied"
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.4) { [weak self] in
            self?.copyDetailButton.title = "Copy Detail"
        }
    }

    @objc private func revealLogFile() {
        let url = engine.layout.auditLogURL
        if !FileManager.default.fileExists(atPath: url.path) {
            try? "".write(to: url, atomically: true, encoding: .utf8)
        }
        NSWorkspace.shared.activateFileViewerSelecting([url])
    }

    @objc private func clearLogs() {
        guard !allEntries.isEmpty else { return }
        let confirm = NSAlert()
        confirm.alertStyle = .warning
        confirm.icon = IconRenderer.fullColorAppIcon(dimension: 128)
        confirm.messageText = "Clear Audit Log History?"
        confirm.informativeText = "This clears \(allEntries.count) recorded entries from memory and truncates audit.jsonl on disk."
        confirm.addButton(withTitle: "Clear Log")
        confirm.addButton(withTitle: "Cancel")
        guard confirm.runModal() == .alertFirstButtonReturn else { return }

        engine.clearAudits()
        reloadFromEngine()
    }
}
