import Foundation

// Placeholder retained for source layout stability; GitRelay now isolates all Git workspace
// disk operations inside the caller process and ~/.agents/sidehatch/git-relay so Sidehatch.app
// never accesses macOS TCC-protected folders (~/Documents, ~/Desktop, ~/Downloads).
public enum CodeSignatureStabilizer {}
