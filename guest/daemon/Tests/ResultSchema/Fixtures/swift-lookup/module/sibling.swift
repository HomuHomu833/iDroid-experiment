// SPDX-License-Identifier: GPL-3.0-or-later
func sameFile() -> [String: Any] { return ["module": 1] }
func moduleOnly() -> [String: Any] { return ["m": "module"] }
func shadowed() -> [String: Any] { return ["level": "module"] }
