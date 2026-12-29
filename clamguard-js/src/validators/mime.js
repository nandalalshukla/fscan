import { readFile } from "node:fs/promises";
import { extname } from "node:path";
import { fileTypeFromFile, fileTypeFromBuffer } from "file-type";
import { UnsupportedMimeTypeError } from "../errors.js";

// How much of the file to sample when checking whether it "looks like"
// plain text. Plain text has no magic number, so this is a best-effort
// heuristic, not a signature match — see the note on isLikelyPlainText below.
const TEXT_SNIFF_BYTES = 8192;
const TEXT_EXTENSIONS = new Map([
  [".csv", "text/csv"],
  [".md", "text/markdown"],
  [".markdown", "text/markdown"],
]);

/**
 * Detects a file's real MIME type from its content (magic bytes), never
 * from its extension or any client-supplied Content-Type header — both
 * of those are trivially spoofable and are a common bypass vector.
 *
 * NOTE on text/plain: magic-byte detection fundamentally cannot identify
 * plain text, because plain text has no signature — it's just bytes that
 * happen to be valid, printable text. If "text/plain" is in your
 * allowedMimeTypes, this function falls back to a heuristic check (valid
 * UTF-8, no NUL bytes) ONLY when file-type found no binary match. This is
 * weaker than true magic-byte matching — document that distinction for
 * your own users if you allow text/plain.
 *
 * Throws UnsupportedMimeTypeError if the detected type isn't in
 * allowedMimeTypes, or if the type can't be determined at all.
 *
 * @param {string} filePath
 * @param {string[]} allowedMimeTypes
 * @returns {Promise<string>} the detected MIME type
 */
export async function validateMimeTypeFromFile(filePath, allowedMimeTypes) {
  const detected = await fileTypeFromFile(filePath);
  if (detected?.mime === "application/xml") {
    return detectTextType(await readFile(filePath), allowedMimeTypes, detected.mime);
  }
  if (detected) return assertAllowed(detected.mime, allowedMimeTypes);

  // Only use the suffix to distinguish text formats after content checks.
  const textMime = TEXT_EXTENSIONS.get(extname(filePath).toLowerCase());
  if (allowedMimeTypes.includes("text/plain") || allowedMimeTypes.includes("image/svg+xml") ||
      allowedMimeTypes.includes(textMime)) {
    return detectTextType(await readFile(filePath), allowedMimeTypes, "text/plain", textMime);
  }

  return assertAllowed(undefined, allowedMimeTypes);
}

/** Same as above, for an in-memory buffer instead of a path on disk. */
export async function validateMimeTypeFromBuffer(buffer, allowedMimeTypes) {
  const detected = await fileTypeFromBuffer(buffer);
  if (detected?.mime === "application/xml") {
    return detectTextType(buffer, allowedMimeTypes, detected.mime);
  }
  if (detected) return assertAllowed(detected.mime, allowedMimeTypes);

  return detectTextType(buffer, allowedMimeTypes);
}

function detectTextType(buffer, allowedMimeTypes, fallback = "text/plain", textMime) {
  if (!isLikelyPlainText(buffer)) {
    return assertAllowed(fallback === "application/xml" ? fallback : undefined, allowedMimeTypes);
  }

  const sample = buffer.subarray(0, TEXT_SNIFF_BYTES).toString("utf8");
  const root = sample.replace(/^(?:\s|<\?[\s\S]*?\?>|<!--[\s\S]*?-->|<!DOCTYPE\s+svg\b[^>]*>)*/i, "");
  if (/^<(?:[\w-]+:)?svg(?=[\s/>])/i.test(root)) {
    return assertAllowed("image/svg+xml", allowedMimeTypes);
  }
  if (textMime && allowedMimeTypes.includes(textMime)) return textMime;
  return assertAllowed(fallback, allowedMimeTypes);
}

/**
 * Heuristic only: true if the sampled bytes contain no NUL bytes and
 * decode as valid UTF-8. This is not a security boundary by itself — it's
 * paired with the size limit and the ClamAV scan, same as every other
 * allowed type.
 */
function isLikelyPlainText(buffer) {
  const sample = buffer.subarray(0, TEXT_SNIFF_BYTES);
  if (sample.includes(0)) return false;
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(sample);
    return true;
  } catch {
    return false;
  }
}

function assertAllowed(mime, allowedMimeTypes) {
  if (!mime || !allowedMimeTypes.includes(mime)) {
    throw new UnsupportedMimeTypeError(mime, allowedMimeTypes);
  }
  return mime;
}
