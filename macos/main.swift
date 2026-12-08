import Cocoa
import WebKit

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, WKUIDelegate, WKNavigationDelegate, WKScriptMessageHandler {
    private var window: NSWindow!
    private var webView: WKWebView!
    private var serverProcess: Process?
    private var dashboardURL: URL?
    private var stdoutBuffer = Data()
    private var stderrBuffer = Data()
    private var hasLoadedDashboard = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        if let iconPath = Bundle.main.path(forResource: "AppIcon", ofType: "icns"),
           let icon = NSImage(contentsOfFile: iconPath) {
            NSApp.applicationIconImage = icon
        }
        setupMenus()
        setupWindow()
        startBackend()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }

    func applicationWillTerminate(_ notification: Notification) {
        stopBackend()
    }

    private func setupMenus() {
        let mainMenu = NSMenu()

        let appItem = NSMenuItem()
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "About AI Access Monitor", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Reload Dashboard", action: #selector(reloadDashboard), keyEquivalent: "r")
        appMenu.addItem(withTitle: "Restart Python Backend", action: #selector(restartBackend), keyEquivalent: "R")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Quit AI Access Monitor", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu
        mainMenu.addItem(appItem)

        let editItem = NSMenuItem()
        let editMenu = NSMenu(title: "Edit")
        editMenu.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "Redo", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = editMenu
        mainMenu.addItem(editItem)

        let winItem = NSMenuItem()
        let winMenu = NSMenu(title: "Window")
        winMenu.addItem(withTitle: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        winMenu.addItem(withTitle: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        winItem.submenu = winMenu
        mainMenu.addItem(winItem)

        NSApp.mainMenu = mainMenu
    }

    private func setupWindow() {
        let config = WKWebViewConfiguration()
        config.userContentController.add(self, name: "badge")
        webView = WKWebView(frame: .zero, configuration: config)
        webView.uiDelegate = self
        webView.navigationDelegate = self

        let vis = NSScreen.main?.visibleFrame
        let initW = vis.map { min(1320.0, $0.width * 0.88) } ?? 1320.0
        let initH = vis.map { min(880.0, $0.height * 0.86) } ?? 880.0

        window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: initW, height: initH),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "AI Access Monitor"
        window.minSize = NSSize(width: 860, height: 580)
        window.center()
        window.setFrameAutosaveName("AIAccessMonitorMainWindowV2")
        window.contentView = webView
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func reloadDashboard() {
        if let url = dashboardURL {
            webView.load(URLRequest(url: url))
        } else {
            webView.reload()
        }
    }

    @objc private func restartBackend() {
        stopBackend()
        stdoutBuffer.removeAll()
        stderrBuffer.removeAll()
        hasLoadedDashboard = false
        dashboardURL = nil
        startBackend()
    }

    private func pickPython() -> String? {
        let candidates = [
            "/opt/homebrew/bin/python3",
            "/usr/local/bin/python3",
            "/opt/homebrew/bin/python3.15",
            "/opt/homebrew/bin/python3.14",
            "/opt/homebrew/bin/python3.13",
            "/opt/homebrew/bin/python3.12",
            "/opt/homebrew/bin/python3.11",
            "/usr/bin/python3",
        ]
        for path in candidates where FileManager.default.isExecutableFile(atPath: path) {
            let check = Process()
            check.executableURL = URL(fileURLWithPath: path)
            check.arguments = ["-c", "import tomllib"]
            check.standardOutput = FileHandle.nullDevice
            check.standardError = FileHandle.nullDevice
            do {
                try check.run()
                check.waitUntilExit()
                if check.terminationStatus == 0 {
                    return path
                }
            } catch {
                continue
            }
        }
        return nil
    }

    private func resolveScriptPath() -> String? {
        if let envPath = ProcessInfo.processInfo.environment["AI_ACCESS_MONITOR_SCRIPT"],
           !envPath.isEmpty,
           FileManager.default.isReadableFile(atPath: envPath) {
            return envPath
        }
        if let bundled = Bundle.main.path(forResource: "cc_trust", ofType: "py"),
           FileManager.default.fileExists(atPath: bundled) {
            return bundled
        }
        let appParent = Bundle.main.bundleURL.deletingLastPathComponent()
        let candidates = [
            appParent.appendingPathComponent("cc_trust.py").path,
            appParent.deletingLastPathComponent().appendingPathComponent("cc_trust.py").path,
        ]
        for path in candidates where FileManager.default.isReadableFile(atPath: path) {
            return path
        }
        return nil
    }

    private func startBackend() {
        guard let pythonPath = pickPython() else {
            showFatalError(
                title: "Python 3.11 or newer not found",
                message: "AI Access Monitor needs Python 3.11+ (with tomllib).\nInstall Homebrew Python with:\n  brew install python"
            )
            return
        }
        guard let scriptPath = resolveScriptPath() else {
            showFatalError(
                title: "Missing cc_trust.py",
                message: "Could not find cc_trust.py inside the app bundle."
            )
            return
        }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: pythonPath)
        proc.arguments = ["-u", scriptPath, "--no-browser", "--port", "0"]

        var env = ProcessInfo.processInfo.environment
        let home = NSHomeDirectory()
        let extraPath = "\(home)/.local/bin:\(home)/.opencode/bin:/opt/homebrew/bin:/usr/local/bin"
        if let existing = env["PATH"], !existing.isEmpty {
            env["PATH"] = "\(extraPath):\(existing)"
        } else {
            env["PATH"] = "\(extraPath):/usr/bin:/bin:/usr/sbin:/sbin"
        }
        env["PYTHONUNBUFFERED"] = "1"
        proc.environment = env

        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        outPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let chunk = handle.availableData
            guard !chunk.isEmpty else { return }
            DispatchQueue.main.async {
                self?.handleStdout(chunk)
            }
        }

        errPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let chunk = handle.availableData
            guard !chunk.isEmpty else { return }
            DispatchQueue.main.async {
                self?.stderrBuffer.append(chunk)
            }
        }

        proc.terminationHandler = { [weak self] terminated in
            DispatchQueue.main.async {
                outPipe.fileHandleForReading.readabilityHandler = nil
                errPipe.fileHandleForReading.readabilityHandler = nil
                guard let self, self.serverProcess === terminated else { return }
                self.serverProcess = nil
                if !self.hasLoadedDashboard {
                    let errText = String(data: self.stderrBuffer, encoding: .utf8)?
                        .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                    let detail = errText.isEmpty ? "Process exited with status \(terminated.terminationStatus)." : errText
                    self.showFatalError(title: "Failed to start AI Access Monitor", message: detail)
                }
            }
        }

        do {
            try proc.run()
            serverProcess = proc
        } catch {
            showFatalError(title: "Failed to launch Python", message: error.localizedDescription)
        }
    }

    private func handleStdout(_ chunk: Data) {
        stdoutBuffer.append(chunk)
        guard !hasLoadedDashboard,
              let text = String(data: stdoutBuffer, encoding: .utf8) else {
            return
        }
        for line in text.split(separator: "\n", omittingEmptySubsequences: true) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.hasPrefix("Dashboard: ") {
                let rawURL = String(trimmed.dropFirst("Dashboard: ".count))
                if let url = URL(string: rawURL) {
                    hasLoadedDashboard = true
                    dashboardURL = url
                    webView.load(URLRequest(url: url))
                    return
                }
            }
        }
    }

    private func stopBackend() {
        guard let proc = serverProcess else { return }
        serverProcess = nil
        guard proc.isRunning else { return }
        proc.terminate()
        let deadline = Date().addingTimeInterval(1.0)
        while proc.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.05)
        }
        if proc.isRunning {
            kill(proc.processIdentifier, SIGKILL)
        }
    }

    private func showFatalError(title: String, message: String) {
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: "Quit")
        alert.runModal()
        NSApp.terminate(nil)
    }

    func webView(
        _ webView: WKWebView,
        didFailProvisionalNavigation navigation: WKNavigation!,
        withError error: Error
    ) {
        showFatalError(title: "Failed to load dashboard", message: error.localizedDescription)
    }

    // MARK: - WKUIDelegate

    func webView(
        _ webView: WKWebView,
        runJavaScriptAlertPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping @MainActor () -> Void
    ) {
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.messageText = "AI Access Monitor"
        alert.informativeText = message
        alert.addButton(withTitle: "OK")
        alert.beginSheetModal(for: window) { _ in
            completionHandler()
        }
    }

    func webView(
        _ webView: WKWebView,
        runJavaScriptConfirmPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping @MainActor (Bool) -> Void
    ) {
        let alert = NSAlert()
        alert.alertStyle = .warning
        let parts = message.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: false)
        alert.messageText = String(parts.first ?? "Confirm")
        if parts.count > 1 {
            alert.informativeText = String(parts[1]).trimmingCharacters(in: .newlines)
        }
        alert.addButton(withTitle: "Confirm")
        alert.addButton(withTitle: "Cancel")
        alert.beginSheetModal(for: window) { response in
            completionHandler(response == .alertFirstButtonReturn)
        }
    }

    // MARK: - WKScriptMessageHandler

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == "badge" else { return }
        let count = (message.body as? NSNumber)?.intValue ?? 0
        NSApp.dockTile.badgeLabel = count > 0 ? "\(count)" : nil
    }
}

MainActor.assumeIsolated {
    let app = NSApplication.shared
    app.setActivationPolicy(.regular)
    let delegate = AppDelegate()
    app.delegate = delegate
    app.run()
}
