/**
 * Base class for every error this library throws.
 * Lets callers do `if (err instanceof ScanError)` to catch anything from clamguard
 * without having to know every subtype.
 */
export class ScanError extends Error {
  constructor(message) {
    super(message);
    this.name = this.constructor.name;
  }
}

/** The file matched a known-malware signature. */
export class InfectedFileError extends ScanError {
  constructor(signature) {
    super(`Malware detected: ${signature}`);
    this.signature = signature;
  }
}

/** The file's real (magic-byte-detected) MIME type isn't in the caller's allow list. */
export class UnsupportedMimeTypeError extends ScanError {
  constructor(detectedMime, allowedMimeTypes) {
    super(
      `File type "${detectedMime ?? "unknown"}" is not allowed. Allowed: ${allowedMimeTypes.join(", ")}`
    );
    this.detectedMime = detectedMime;
    this.allowedMimeTypes = allowedMimeTypes;
  }
}

/** File is empty, or exceeds the configured max size. */
export class InvalidFileSizeError extends ScanError {
  constructor(message, { size, maxSize } = {}) {
    super(message);
    this.size = size;
    this.maxSize = maxSize;
  }
}

/**
 * clamd could not be reached, timed out, or returned something the client
 * didn't understand. This is thrown rather than silently treating the file
 * as safe — clamguard fails closed by design.
 */
export class ScannerUnavailableError extends ScanError {
  constructor(message, cause) {
    super(message);
    if (cause) this.cause = cause;
  }
}
