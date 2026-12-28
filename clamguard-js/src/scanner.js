import { ClamdClient, throwIfInfected } from "./clamd/client.js";
import { validateMimeTypeFromFile } from "./validators/mime.js";
import { validateFileSize } from "./validators/size.js";
import { DEFAULT_MAX_FILE_SIZE, DEFAULT_CLAMD_TIMEOUT_MS } from "./constants.js";

/**
 * FileScanner validates a file against an allow-list of MIME types and a
 * size limit, then scans it with a running clamd instance. It never
 * guesses: if clamd is unreachable, it throws rather than reporting the
 * file as safe (fail closed).
 *
 * This class makes a verdict — it does not move, delete, or quarantine
 * files itself. What happens to a rejected or accepted file is left to
 * the caller, since that's an application-level policy decision.
 */
export class FileScanner {
  /**
   * @param {object} opts
   * @param {object} opts.clamd - passed straight to ClamdClient: { socketPath } or { host, port }
   * @param {string[]} opts.allowedMimeTypes - e.g. ["image/png", "application/pdf"]
   * @param {number} [opts.maxFileSize] - bytes, defaults to 25MB
   */
  constructor({ clamd, allowedMimeTypes, maxFileSize = DEFAULT_MAX_FILE_SIZE }) {
    if (!allowedMimeTypes || allowedMimeTypes.length === 0) {
      throw new Error(
        "FileScanner requires a non-empty allowedMimeTypes list — an empty allow-list would reject every file."
      );
    }
    this.allowedMimeTypes = allowedMimeTypes;
    this.maxFileSize = maxFileSize;
    this.clamdClient = new ClamdClient({
      timeoutMs: DEFAULT_CLAMD_TIMEOUT_MS,
      ...clamd,
    });
  }

  /**
   * Confirms clamd is reachable. Call this at app startup so a misconfigured
   * scanner fails loudly before it's relied on for every upload.
   */
  async healthCheck() {
    return this.clamdClient.ping();
  }

  /**
   * Validates and scans a file already on disk.
   *
   * @param {string} filePath
   * @returns {Promise<{mime: string, size: number, scanned: true, threatsFound: []}>}
   * @throws {InvalidFileSizeError | UnsupportedMimeTypeError | InfectedFileError | ScannerUnavailableError}
   */
  async scanFile(filePath) {
    // Order matters: cheapest/fastest checks first, so an obviously
    // disallowed or oversized file never reaches the scan engine.
    const size = await validateFileSize(filePath, this.maxFileSize);
    const mime = await validateMimeTypeFromFile(filePath, this.allowedMimeTypes);

    const result = await this.clamdClient.scanFile(filePath);
    throwIfInfected(result);

    // Deliberately not `safe: true` — see THREAT_MODEL.md. This return
    // shape says what was done, not a blanket safety guarantee.
    return { mime, size, scanned: true, threatsFound: [] };
  }
}
