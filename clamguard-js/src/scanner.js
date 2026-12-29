import { ClamdClient, throwIfInfected } from "./clamd/client.js";
import { validateMimeTypeFromFile } from "./validators/mime.js";
import { validateFileSize } from "./validators/size.js";
import { scanWithYara } from "./validators/yara.js";
import { runStaticAnalysis } from "./validators/static-analysis.js";
import { InfectedFileError } from "./errors.js";
import {
  DEFAULT_MAX_FILE_SIZE,
  DEFAULT_CLAMD_TIMEOUT_MS,
} from "./constants.js";

export class FileScanner {
  /**
   * @param {object} opts
   * @param {object} opts.clamd - passed straight to ClamdClient: { socketPath } or { host, port }
   * @param {string[]} opts.allowedMimeTypes - e.g. ["image/png", "application/pdf"]
   * @param {number} [opts.maxFileSize] - bytes, defaults to 25MB
   * @param {object|false} [opts.yara] - optional standalone YARA stage: { rulesPath, timeoutMs }
   * @param {object|false} [opts.staticAnalysis] - format inspector options or false to disable
   */
  constructor({
    clamd,
    allowedMimeTypes,
    maxFileSize = DEFAULT_MAX_FILE_SIZE,
    yara = null,
    staticAnalysis = {},
  }) {
    if (!allowedMimeTypes || allowedMimeTypes.length === 0) {
      throw new Error(
        "FileScanner requires a non-empty allowedMimeTypes list — an empty allow-list would reject every file.",
      );
    }
    this.allowedMimeTypes = allowedMimeTypes;
    this.maxFileSize = maxFileSize;
    this.yara = yara;
    this.staticAnalysis = staticAnalysis;
    this.clamdClient = new ClamdClient({
      timeoutMs: DEFAULT_CLAMD_TIMEOUT_MS,
      ...clamd,
    });
  }

  async healthCheck() {
    return this.clamdClient.ping();
  }

  async scanFile(filePath) {
    const size = await validateFileSize(filePath, this.maxFileSize);
    const mime = await validateMimeTypeFromFile(
      filePath,
      this.allowedMimeTypes,
    );

    let staticResult = null;
    if (this.staticAnalysis !== false) {
      staticResult = await runStaticAnalysis(
        filePath,
        mime,
        this.staticAnalysis ?? {},
      );
      if (!staticResult.clean) {
        const rules = (staticResult.findings ?? [])
          .map((f) => f.rule)
          .filter(Boolean);
        const error = new InfectedFileError(rules[0] ?? "static_analysis_failed");
        error.message = `Static analysis rejected file: ${rules.join(", ") || error.signature}`;
        throw error;
      }
    }

    const result = await this.clamdClient.scanFile(filePath);
    throwIfInfected(result);

    if (this.yara) {
      const yaraResult = await scanWithYara(filePath, this.yara);
      if (!yaraResult.clean) {
        throw new InfectedFileError(
          `YARA rule matched: ${yaraResult.matches.join(", ")}`,
          yaraResult.matches[0],
        );
      }
    }

    return {
      mime,
      size,
      scanned: true,
      threatsFound: [],
      staticAnalysis: staticResult,
    };
  }
}
