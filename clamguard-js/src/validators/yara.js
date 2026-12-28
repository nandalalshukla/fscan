import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

const DEFAULT_RULES_PATH = "/etc/yara/yara-forge-core.yac";
const DEFAULT_TIMEOUT_MS = 10_000;

/**
 * Runs standalone YARA CLI against a file using the full YARA Forge ruleset
 * (including rules with `pe`, `math`, and `uint32be` that libclamav skips).
 *
 * @param {string} filePath - Absolute path to the quarantined file
 * @param {object} [options]
 * @param {string} [options.rulesPath] - Path to compiled (.yac) or source (.yar) rules file
 * @param {number} [options.timeoutMs] - Max execution time in ms
 * @returns {Promise<{ clean: boolean, matches: string[] }>}
 */
export async function scanWithYara(filePath, options = {}) {
  const rulesPath =
    options.rulesPath ?? process.env.YARA_RULES_PATH ?? DEFAULT_RULES_PATH;
  const timeout = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  // Pre-compiled YARA rules (.yac) require the -C flag
  const isCompiled = rulesPath.endsWith(".yac");
  const args = isCompiled
    ? ["-w", "-C", rulesPath, filePath]
    : ["-w", rulesPath, filePath];

  try {
    const { stdout } = await execFileAsync("yara", args, {
      timeout,
      maxBuffer: 1024 * 1024,
    });

    const lines = stdout
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);

    if (lines.length === 0) {
      return { clean: true, matches: [] };
    }

    // YARA CLI output format: "<RuleName> <FilePath>"
    const matches = lines.map((line) => line.split(/\s+/)[0]);
    return { clean: false, matches };
  } catch (err) {
    throw new Error(`YARA scan failed: ${err.message}`);
  }
}
