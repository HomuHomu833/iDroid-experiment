// SPDX-License-Identifier: GPL-3.0-or-later
import Darwin
import Foundation
import VphonedNative

// MARK: - Initial packages

extension GuestIrisinInstaller {
    /// What a guest installs first: the base system, apt and dpkg, the
    /// shells, OpenSSH and the OwnGoal apps, in one transaction.
    static let initialPackages = ["owngoal-bootstrap-vphone"]

    /// The first package installation, through Irisin's own command line:
    /// `irisin-cli install --bootstrap-install` from the repositories
    /// Irisin's onboarding recommends, which irisin-cli refreshes into a
    /// catalogue of its own. Bootstrap Install places every package's files
    /// before any script runs: a first installation's scripts need the shell
    /// and tools the same transaction brings. The app's catalogue is left
    /// alone; the repositories are the app's to add when it is opened.
    static func installPackages(_ packages: [String]) throws -> [String: Any] {
        guard !GuestBootstrapPlatform.isTVOS else {
            return ["packages": [String](), "skipped": "Irisin's Apple TV package has no irisin-cli"]
        }
        installLock.lock()
        defer { installLock.unlock() }
        guard let installation = try completedBootstrap() else {
            throw GuestAPIError.operationFailed("Install the bootstrap before its packages")
        }
        let cli = installation.root + "/usr/bin/irisin-cli"
        guard access(cli, X_OK) == 0 else {
            throw GuestAPIError.operationFailed("This Irisin has no irisin-cli")
        }
        let help = try run(cli, ["install", "--help"])
        guard help.output.contains("--bootstrap-install"), help.output.contains("--repository") else {
            throw GuestAPIError.operationFailed(
                "This Irisin's irisin-cli cannot install from named repositories with Bootstrap Install; a newer Irisin can"
            )
        }
        let repositories = try recommendedRepositories(root: installation.root)
        setProgress([
            "phase": "packages",
            "layout": installation.layout,
            "packages": packages,
            "detail": "Refreshing repositories…",
            "progress_permille": 15,
        ])
        let arguments = ["install", "-y", "--bootstrap-install"]
            + repositories.flatMap { ["--repository", $0] } + packages
        let tracker = PackageProgressTracker(repositoryCount: repositories.count)
        let result = try run(cli, arguments) { line in
            tracker.consume(line: line)
        }
        guard result.status == 0 else {
            let lines = (result.output + result.errors).split(separator: "\n").suffix(6).joined(separator: "\n")
            let error = "irisin-cli install exited with status \(result.status):\n\(lines)"
            setProgress(["phase": "failed", "layout": installation.layout, "packages": packages, "message": error, "error": error])
            throw GuestAPIError.operationFailed(error)
        }
        setProgress(["phase": "completed", "layout": installation.layout, "packages": packages, "progress_permille": 1000])
        return ["packages": packages, "repositories": repositories, "jbroot": installation.root]
    }

    private final class PackageProgressTracker {
        private let repoTotal: Int
        private var reposRefreshed = 0
        private var collectingPlan = false
        private var plannedCount = 0
        private var downloadedCount = 0
        private var verifiedCount = 0
        private var applyStep = 0
        private var applyTotal = 0

        init(repositoryCount: Int) {
            repoTotal = max(1, repositoryCount)
        }

        func consume(line rawLine: String) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return }

            if trimmed == "Install:" {
                collectingPlan = true
                plannedCount = 0
                return
            }
            if collectingPlan {
                if rawLine.hasPrefix("  ") {
                    plannedCount += 1
                    return
                }
                collectingPlan = false
            }

            if trimmed.hasPrefix("Refreshed ") {
                reposRefreshed += 1
                let permille = 15 + min(85, (reposRefreshed * 85) / repoTotal)
                GuestIrisinInstaller.updatePackageProgress(detail: trimmed, progressPermille: permille)
                return
            }

            if trimmed.hasPrefix("Downloading ") {
                downloadedCount += 1
                let total = max(plannedCount, downloadedCount, 1)
                let permille = 100 + min(380, (downloadedCount * 380) / total)
                let detail = plannedCount > 0 ? "\(trimmed) (\(downloadedCount)/\(plannedCount))" : trimmed
                GuestIrisinInstaller.updatePackageProgress(detail: detail, progressPermille: permille)
                return
            }

            if trimmed == "==> verifying" {
                GuestIrisinInstaller.updatePackageProgress(detail: "Verifying packages…", progressPermille: 480)
                return
            }

            if trimmed.hasPrefix("Verifying ") {
                verifiedCount += 1
                let total = max(plannedCount, verifiedCount, 1)
                let permille = 480 + min(80, (verifiedCount * 80) / total)
                let detail = plannedCount > 0 ? "\(trimmed) (\(verifiedCount)/\(plannedCount))" : trimmed
                GuestIrisinInstaller.updatePackageProgress(detail: detail, progressPermille: permille)
                return
            }

            if trimmed.hasPrefix("["), trimmed.hasSuffix("]"), let slash = trimmed.firstIndex(of: "/") {
                let left = trimmed[trimmed.index(after: trimmed.startIndex) ..< slash]
                let right = trimmed[trimmed.index(after: slash) ..< trimmed.index(before: trimmed.endIndex)]
                if let k = Int(left), let n = Int(right), n > 0 {
                    applyStep = k
                    applyTotal = n
                    let permille = 560 + min(380, (k * 380) / n)
                    GuestIrisinInstaller.updatePackageProgress(detail: nil, progressPermille: permille)
                    return
                }
            }

            if trimmed.hasPrefix("Unpacking ") || trimmed.hasPrefix("Setting up ") {
                let detail = applyTotal > 0 ? "\(trimmed) (\(applyStep)/\(applyTotal))" : trimmed
                GuestIrisinInstaller.updatePackageProgress(detail: detail, progressPermille: nil)
                return
            }

            if trimmed.hasPrefix("Processing triggers") {
                GuestIrisinInstaller.updatePackageProgress(detail: trimmed, progressPermille: 950)
                return
            }

            if trimmed.hasPrefix("[*] Registered ") {
                let path = String(trimmed.dropFirst("[*] Registered ".count))
                let name = URL(fileURLWithPath: path).lastPathComponent
                GuestIrisinInstaller.updatePackageProgress(detail: "Registered \(name)", progressPermille: 980)
                return
            }
        }
    }

    private static func recommendedRepositories(root: String) throws -> [String] {
        let app = URL(fileURLWithPath: root + "/Applications/irisin.app", isDirectory: true)
        guard let architecture = NSDictionary(contentsOf: app.appendingPathComponent("Info.plist"))?["IrisinCurrentArchitecture"] as? String else {
            throw GuestAPIError.operationFailed("Irisin's Info.plist names no bootstrap architecture")
        }
        func list(_ name: String) -> [[String: Any]]? {
            NSArray(contentsOf: app.appendingPathComponent(name + ".plist")) as? [[String: Any]]
        }
        var sources = GuestBootstrapPlatform.recommendedSources(
            managed: list("default-list-managed"),
            packaged: list("default-list-\(architecture)"),
            majorVersion: ProcessInfo.processInfo.operatingSystemVersion.majorVersion,
        )
        // BigBoss carries no iphoneos-arm64 (rootless) packages and fails
        // refresh during `irisin-cli install --bootstrap-install`.
        if architecture == "iphoneos-arm64" {
            sources.removeAll { $0.lowercased().contains("apt.thebigboss.org") }
        }
        guard !sources.isEmpty else {
            throw GuestAPIError.operationFailed("Irisin recommends no repositories for \(architecture) on this system")
        }
        return sources
    }

    private final class LineCallbackBox {
        let handler: (String) -> Void
        init(_ handler: @escaping (String) -> Void) { self.handler = handler }
    }

    private static func run(_ path: String, _ arguments: [String],
                            onLine: ((String) -> Void)? = nil) throws -> (status: Int32, output: String, errors: String) {
        let words = [path] + arguments
        var argv: [UnsafePointer<CChar>?] = words.map { UnsafePointer(strdup($0)) } + [nil]
        defer { argv.forEach { free(UnsafeMutablePointer(mutating: $0)) } }
        var status: Int32 = 0
        var output: UnsafeMutablePointer<CChar>?
        var errors: UnsafeMutablePointer<CChar>?
        defer {
            free(output)
            free(errors)
        }
        let failure: Int32
        if let onLine {
            let box = LineCallbackBox(onLine)
            let rawBox = Unmanaged.passUnretained(box).toOpaque()
            failure = vp_spawn_collect_lines(path, &argv, nil, &status, &output, &errors, { cLine, _, ctx in
                guard let ctx else { return }
                let callback = Unmanaged<LineCallbackBox>.fromOpaque(ctx).takeUnretainedValue()
                callback.handler(String(cString: cLine))
            }, rawBox)
        } else {
            failure = vp_spawn_collect(path, &argv, nil, &status, &output, &errors)
        }
        guard failure == 0 else {
            throw GuestAPIError.operationFailed("\(path): \(String(cString: strerror(failure)))")
        }
        let signal = status & 0x7F
        return (
            signal == 0 ? (status >> 8) & 0xFF : -1,
            output.map { String(cString: $0) } ?? "",
            errors.map { String(cString: $0) } ?? "",
        )
    }
}
