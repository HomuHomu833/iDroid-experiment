// SPDX-License-Identifier: GPL-3.0-or-later
extension Installer {
    static func stepB(layout: String) {
        Installer.setProgress(["phase": "failed", "layout": layout, "error": "boom", "downloaded_bytes": 0])
    }
}
