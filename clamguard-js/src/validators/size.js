import { stat } from "node:fs/promises";
import { InvalidFileSizeError } from "../errors.js";

/**
 * Rejects empty files and files over maxSize. Reads size via a filesystem
 * stat (cheap, no need to read file contents) before anything touches
 * MIME detection or the scanner.
 *
 * @param {string} filePath
 * @param {number} maxSize - bytes
 */
export async function validateFileSize(filePath, maxSize) {
  const { size } = await stat(filePath);

  if (size === 0) {
    throw new InvalidFileSizeError("Rejected: file is empty", { size, maxSize });
  }

  if (size > maxSize) {
    throw new InvalidFileSizeError(
      `Rejected: file size ${size} bytes exceeds limit of ${maxSize} bytes`,
      { size, maxSize }
    );
  }

  return size;
}
