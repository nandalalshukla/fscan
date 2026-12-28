import net from "node:net";
import { createReadStream } from "node:fs";
import { ScannerUnavailableError, InfectedFileError } from "../errors.js";

// clamd's documented chunk-size ceiling for INSTREAM. Keep well under it.
const CHUNK_SIZE = 64 * 1024;

/**
 * Low-level client for clamd's INSTREAM protocol.
 *
 * Wire format:
 *   1. Client sends "zINSTREAM\0"
 *   2. Client sends chunks, each as: <4-byte BE length><raw bytes>
 *   3. Client sends a zero-length chunk to signal end of stream
 *   4. clamd replies with a single line: "stream: OK" or "stream: <name> FOUND"
 */
export class ClamdClient {
  /**
   * @param {object} opts
   * @param {string} [opts.socketPath] - Unix socket path, e.g. /var/run/clamav/clamd.ctl
   * @param {string} [opts.host] - TCP host, used if socketPath is not given
   * @param {number} [opts.port] - TCP port
   * @param {number} [opts.timeoutMs] - connection + scan timeout
   */
  constructor({ socketPath, host, port, timeoutMs = 60_000 } = {}) {
    if (!socketPath && !(host && port)) {
      throw new Error("ClamdClient requires either socketPath or { host, port }");
    }
    this.socketPath = socketPath;
    this.host = host;
    this.port = port;
    this.timeoutMs = timeoutMs;
  }

  /** Quick liveness check — useful for health checks at app startup. */
  async ping() {
    const response = await this._exchange((socket) => {
      socket.write("zPING\0");
    });
    if (!response.includes("PONG")) {
      throw new ScannerUnavailableError(`Unexpected PING response: ${response}`);
    }
    return true;
  }

  /**
   * Scan a file on disk by streaming it to clamd.
   * @param {string} filePath
   * @returns {Promise<{clean: boolean, raw: string, signature?: string}>}
   */
  async scanFile(filePath) {
    const fileStream = createReadStream(filePath, { highWaterMark: CHUNK_SIZE });
    return this._scanStream(fileStream);
  }

  /**
   * Scan an already-open readable stream (e.g. a request body) without
   * requiring the caller to buffer it to disk first.
   * @param {NodeJS.ReadableStream} readable
   */
  async scanStream(readable) {
    return this._scanStream(readable);
  }

  async _scanStream(readable) {
    const raw = await this._exchange((socket) => {
      socket.write("zINSTREAM\0");

      readable.on("data", (chunk) => {
        const sizeBuf = Buffer.alloc(4);
        sizeBuf.writeUInt32BE(chunk.length, 0);
        socket.write(sizeBuf);
        socket.write(chunk);
      });

      readable.on("end", () => {
        socket.write(Buffer.alloc(4)); // zero-length chunk = EOF marker
      });

      readable.on("error", (err) => {
        socket.destroy(err);
      });
    });

    return this._parseScanResponse(raw);
  }

  _parseScanResponse(raw) {
    // clamd terminates INSTREAM responses with a trailing NUL byte.
    const trimmed = raw.replace(/\0/g, "").trim();

    // Typical clean response: "stream: OK"
    if (/:\s*OK$/.test(trimmed)) {
      return { clean: true, raw: trimmed };
    }

    // Typical infected response: "stream: Eicar-Test-Signature FOUND"
    const foundMatch = trimmed.match(/:\s*(.+?)\s+FOUND$/);
    if (foundMatch) {
      return { clean: false, raw: trimmed, signature: foundMatch[1] };
    }

    throw new ScannerUnavailableError(`Unrecognized clamd response: "${trimmed}"`);
  }

  /**
   * Opens a socket, lets the caller write to it, collects the full text
   * response, and guarantees the socket is closed and timeouts/errors are
   * converted into ScannerUnavailableError rather than left to bubble as
   * raw Node socket errors.
   */
  _exchange(writeFn) {
    return new Promise((resolve, reject) => {
      const socket = this.socketPath
        ? net.createConnection(this.socketPath)
        : net.createConnection({ host: this.host, port: this.port });

      let response = "";
      let settled = false;

      const fail = (err) => {
        if (settled) return;
        settled = true;
        socket.destroy();
        reject(
          err instanceof ScannerUnavailableError
            ? err
            : new ScannerUnavailableError(`Could not reach clamd: ${err.message}`, err)
        );
      };

      socket.setTimeout(this.timeoutMs, () => {
        fail(new Error(`clamd connection timed out after ${this.timeoutMs}ms`));
      });

      socket.on("connect", () => {
        try {
          writeFn(socket);
        } catch (err) {
          fail(err);
        }
      });

      socket.on("data", (chunk) => {
        response += chunk.toString("utf8");
      });

      socket.on("end", () => {
        if (settled) return;
        settled = true;
        resolve(response);
      });

      socket.on("error", fail);
    });
  }
}

/** Convenience: turn a clamd scan result into a thrown error if infected. */
export function throwIfInfected(result) {
  if (!result.clean) {
    throw new InfectedFileError(result.signature ?? "unknown");
  }
  return result;
}
