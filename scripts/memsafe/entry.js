/**
 * The command-line entry guard shared by the memsafe scripts.
 *
 * Comparing `import.meta.url` with a hand-built `file://` URL fails on
 * Windows drive paths, on paths that need percent-encoding such as ones with
 * a space, and on a script reached through a symlink. This compares the
 * real file path of the module with the real path of `process.argv[1]`.
 */

import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

/**
 * True when the module at `metaUrl` is the script node was started with.
 *
 * @param {string} metaUrl The calling module's `import.meta.url`
 * @returns {boolean}
 */
export function isEntryPoint(metaUrl) {
  const entry = process.argv[1];
  if (!entry) {
    return false;
  }
  try {
    return realpathSync(fileURLToPath(metaUrl)) === realpathSync(entry);
  } catch {
    return false;
  }
}
