// SPDX-License-Identifier: GPL-3.0-or-later
// Adapted from vphone-cli's VPhoneGuestComponents/Shared/RootHideLoaderLinks.h (MIT License).
#pragma once

// Ensures that the directory holding `executable` (and any in-root @loader_path/.jbroot/
// or @rpath/ dependency directories) has a relative `.jbroot` symlink pointing to `root`.
// No-op when `root` is not a RootHide root or `executable` is outside `root`.
int idroidEnsureRootHideLoaderLink(const char *executable, const char *root);
