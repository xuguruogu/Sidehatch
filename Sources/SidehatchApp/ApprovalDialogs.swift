import AppKit
import Foundation
import SidehatchCore

public final class NativeApprovalController: ApprovalDelegate, @unchecked Sendable {
    public init() {}

    private func runOnMain<T>(_ block: @MainActor () -> T) -> T {
        if Thread.isMainThread {
            return MainActor.assumeIsolated { block() }
        }
        return DispatchQueue.main.sync {
            MainActor.assumeIsolated { block() }
        }
    }

    public func requestWriteApproval(profile: CapabilityProfile, summary: String, cwd: String?) -> WriteApprovalDecision {
        runOnMain {
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.alertStyle = .informational
            alert.icon = IconRenderer.fullColorAppIcon(dimension: 128)
            alert.messageText = "Approve Write Request?"
            var details = "Service : \(profile.displayName) (\(profile.id))\nAction  : \(summary)"
            if let dir = cwd, !dir.isEmpty {
                details += "\nFolder  : \(dir)"
            }
            details += "\n\nSidehatch is currently in Read-Only mode."
            alert.informativeText = details
            alert.addButton(withTitle: "Allow Once")
            alert.addButton(withTitle: "Unlock Writes for 15m")
            alert.addButton(withTitle: "Deny")

            let resp = alert.runModal()
            switch resp {
            case .alertFirstButtonReturn:
                return .allowOnce
            case .alertSecondButtonReturn:
                return .unlock15Minutes
            default:
                return .deny
            }
        }
    }

    public func requestPolicyApproval(proposal: PolicyProposal, existingSecretNames: Set<String>) -> ProposalApprovalDecision {
        runOnMain {
            NSApp.activate(ignoringOtherApps: true)

            let alert = NSAlert()
            alert.alertStyle = .informational
            alert.icon = IconRenderer.fullColorAppIcon(dimension: 128)
            alert.messageText = "Approve New Whitelist Capability?"
            var subtitle = proposal.reason
            if let cwd = proposal.cwd, !cwd.isEmpty {
                subtitle += "\nWorkspace: \(cwd)"
            }
            alert.informativeText = subtitle

            let container = NSStackView()
            container.orientation = .vertical
            container.alignment = .leading
            container.spacing = 10
            container.translatesAutoresizingMaskIntoConstraints = false

            var summaryLines: [String] = []
            for p in proposal.profiles {
                summaryLines.append("● \(p.displayName)  [\(p.kind.rawValue.uppercased()) · id: \(p.id)]")
                summaryLines.append("  Allowed Domains : \(p.allowedHosts.joined(separator: ", "))")
                if let base = p.baseURL {
                    summaryLines.append("  Base Endpoint   : \(base)")
                }
                if let auth = p.auth {
                    summaryLines.append("  Auth Header     : \(auth.headerName)  (Vault: \(auth.secretName))")
                }
                if !p.allowedDirectories.isEmpty {
                    summaryLines.append("  Script Folders  : \(p.allowedDirectories.joined(separator: ", "))")
                }
                if !p.allowedExecutables.isEmpty {
                    summaryLines.append("  Executables     : \(p.allowedExecutables.joined(separator: ", "))")
                }
                if !p.envSecrets.isEmpty {
                    let mappings = p.envSecrets.map { "\($0.key) <- Vault:\($0.value)" }.sorted().joined(separator: ", ")
                    summaryLines.append("  Injected Env    : \(mappings)")
                }
                summaryLines.append("  Write Support   : \(p.allowWrites ? "Read + Write (gated by Write Mode)" : "Read-Only")")
                summaryLines.append("")
            }

            let cardHeight: CGFloat = min(200, max(120, CGFloat(summaryLines.count * 16)))
            let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 510, height: cardHeight))
            scroll.hasVerticalScroller = true
            scroll.borderType = .bezelBorder
            scroll.translatesAutoresizingMaskIntoConstraints = false
            NSLayoutConstraint.activate([
                scroll.widthAnchor.constraint(equalToConstant: 510),
                scroll.heightAnchor.constraint(equalToConstant: cardHeight)
            ])

            let textView = NSTextView(frame: NSRect(x: 0, y: 0, width: 494, height: cardHeight))
            textView.isEditable = false
            textView.isSelectable = true
            textView.backgroundColor = .controlBackgroundColor
            textView.textContainerInset = NSSize(width: 10, height: 8)
            textView.font = NSFont.monospacedSystemFont(ofSize: 11.5, weight: .regular)
            textView.string = summaryLines.joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
            scroll.documentView = textView
            container.addArrangedSubview(scroll)

            struct SecretInputControl {
                let spec: ProposedSecretSpec
                let resolvedHintValue: String?
                let importCheckbox: NSButton?
                let secureField: NSSecureTextField
            }
            var secretControls: [SecretInputControl] = []

            for spec in proposal.requestedSecrets {
                let alreadyInKeychain = existingSecretNames.contains(spec.secretName)
                let hintedVal = spec.hostImportHint.flatMap { HostCredentialImporter.resolveHint($0) }

                let box = NSStackView()
                box.orientation = .vertical
                box.alignment = .leading
                box.spacing = 4

                let statusTag = alreadyInKeychain ? " (Already stored in Vault)" : ""
                let label = NSTextField(labelWithString: "Vault Secret '\(spec.secretName)'\(statusTag) — \(spec.description)")
                label.font = NSFont.systemFont(ofSize: 12, weight: .medium)
                box.addArrangedSubview(label)

                var checkbox: NSButton?
                if !alreadyInKeychain, hintedVal != nil {
                    let cb = NSButton(checkboxWithTitle: "Import existing local credential into Sidehatch Encrypted Vault automatically", target: nil, action: nil)
                    cb.state = .on
                    box.addArrangedSubview(cb)
                    checkbox = cb
                }

                let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 510, height: 24))
                field.translatesAutoresizingMaskIntoConstraints = false
                field.widthAnchor.constraint(equalToConstant: 510).isActive = true
                if alreadyInKeychain {
                    field.placeholderString = "Leave blank to keep current Vault value, or paste new token to rotate"
                } else if hintedVal != nil {
                    field.placeholderString = "Optional: paste manually here to override imported local credential"
                } else {
                    field.placeholderString = "Paste secret token here (encrypted with AES-256-GCM in Host Vault)"
                }
                box.addArrangedSubview(field)
                container.addArrangedSubview(box)

                secretControls.append(
                    SecretInputControl(
                        spec: spec,
                        resolvedHintValue: hintedVal,
                        importCheckbox: checkbox,
                        secureField: field
                    )
                )
            }

            let wrapper = NSView(frame: NSRect(x: 0, y: 0, width: 510, height: cardHeight + CGFloat(secretControls.count * 70) + 12))
            wrapper.addSubview(container)
            NSLayoutConstraint.activate([
                container.leadingAnchor.constraint(equalTo: wrapper.leadingAnchor),
                container.trailingAnchor.constraint(equalTo: wrapper.trailingAnchor),
                container.topAnchor.constraint(equalTo: wrapper.topAnchor),
                container.bottomAnchor.constraint(lessThanOrEqualTo: wrapper.bottomAnchor)
            ])
            wrapper.layoutSubtreeIfNeeded()
            wrapper.frame.size.height = container.fittingSize.height + 8
            alert.accessoryView = wrapper

            alert.addButton(withTitle: "Approve & Save")
            alert.addButton(withTitle: "Approve Read-Only")
            alert.addButton(withTitle: "Allow Once")
            alert.addButton(withTitle: "Deny")

            let modalResult = alert.runModal()

            var collectedSecrets: [String: String] = [:]
            for ctrl in secretControls {
                let typed = ctrl.secureField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
                if !typed.isEmpty {
                    collectedSecrets[ctrl.spec.secretName] = typed
                } else if ctrl.importCheckbox?.state == .on, let imported = ctrl.resolvedHintValue {
                    collectedSecrets[ctrl.spec.secretName] = imported
                }
            }

            switch modalResult {
            case .alertFirstButtonReturn:
                return .approveAndSave(savedSecrets: collectedSecrets)
            case .alertSecondButtonReturn:
                return .approveReadOnly(savedSecrets: collectedSecrets)
            case .alertThirdButtonReturn:
                return .allowOnce
            default:
                return .deny
            }
        }
    }

    @MainActor
    public static func promptManualSecretEntry(policyStore: SealedPolicyStore) {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.icon = IconRenderer.fullColorAppIcon(dimension: 128)
        alert.messageText = "Save or Rotate Vault Secret"
        alert.informativeText = "Secrets are encrypted with AES-256-GCM in Sidehatch's host-isolated vault (0700/0600, zero Keychain popups) and never exposed to AI agents."

        let stack = NSStackView(frame: NSRect(x: 0, y: 0, width: 400, height: 68))
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 8

        let nameField = NSTextField(frame: NSRect(x: 0, y: 0, width: 400, height: 24))
        nameField.placeholderString = "Secret account name (e.g. github_pat, ci_api_token)"
        let valueField = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 400, height: 24))
        valueField.placeholderString = "Secret token value"

        stack.addArrangedSubview(nameField)
        stack.addArrangedSubview(valueField)
        alert.accessoryView = stack

        alert.addButton(withTitle: "Save to Vault")
        alert.addButton(withTitle: "Cancel")

        if alert.runModal() == .alertFirstButtonReturn {
            let key = nameField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
            let val = valueField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !key.isEmpty, !val.isEmpty else { return }
            do {
                try policyStore.setStringSecret(val, name: key)
            } catch {
                let errAlert = NSAlert(error: error)
                errAlert.icon = IconRenderer.fullColorAppIcon(dimension: 128)
                errAlert.runModal()
            }
        }
    }
}
