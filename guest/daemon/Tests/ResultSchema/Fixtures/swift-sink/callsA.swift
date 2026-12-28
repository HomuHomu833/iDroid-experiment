// SPDX-License-Identifier: GPL-3.0-or-later
extension Installer {
    static func stepA(layout: String, tag: String) {
        setProgress(["phase": "extracting", "layout": layout, "tag": tag])
    }
}
