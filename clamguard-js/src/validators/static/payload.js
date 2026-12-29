import { createHash } from "node:crypto";
import { inflateSync, inflateRawSync } from "node:zlib";
import { EICAR_TEST_STRING } from "../../constants.js";

const MAX_EXPANDED_BYTES = 64 * 1024 * 1024;
const MAX_DECODE_DEPTH = 4;
const MAX_CANDIDATES = 20000;
const EICAR_DIGESTS = ["md5", "sha1", "sha256", "sha512"].map((algorithm) =>
  createHash(algorithm).update(EICAR_TEST_STRING).digest("hex"),
);
const SCRIPT_PATTERNS = [
  /<\s*script\b|<\?(?:php|=)|(?:java|vb)script\s*:/i,
  /ActiveXObject|WScript\.Shell|child_process/i,
  /\b(?:eval|Function|exec|execSync|system|shell_exec|setTimeout|setInterval|alert|atob|require|fetch)\s*\(/i,
  /\b(?:document|window|console|process)\s*\.\s*[a-z_$]/i,
  /(?:^|[\r\n])\s*#![^\r\n]*(?:python|node|bash|sh)\b/i,
  /(?:^|[\r\n])\s*(?:(?:const|let|var)\s+[\w$]+\s*=|function\s+[\w$]+\s*\()/i,
  /(?:^|[\r\n])\s*(?:from\s+[\w.]+\s+import\s+|import\s+[\w.]+\s*(?:;|$)|def\s+\w+\s*\()/i,
];
const DIGEST_BYTES = EICAR_DIGESTS.map((hex) => Buffer.from(hex, "hex").toString("latin1"));
const EICAR = /EICAR-STANDARD-ANTIVIRUS-TEST-FILE/i;
const ESCAPES = /(?:%|\\x|#)([0-9a-f]{2})|\\u([0-9a-f]{4})|&#x([0-9a-f]{1,6});|&#(\d{1,7});|\\([0-7]{3})/gi;

// Use one budget across all streams, chunks and nested encodings in a file.
export function createPayloadInspector(findings, checkFormat) {
  let remaining = MAX_EXPANDED_BYTES;
  let candidates = 0;
  let blocked = false;

  function reject(rule) {
    if (!blocked) findings.push({ rule, severity: "high" });
    blocked = true;
  }

  function reserve(bytes) {
    if (bytes > remaining || ++candidates > MAX_CANDIDATES) {
      reject("payload_inspection_limit");
      return false;
    }
    remaining -= bytes;
    return true;
  }

  function inspect(text, depth = 0) {
    if (blocked) return;
    if (checkFormat?.(text)) {
      blocked = true;
      return;
    }
    if (EICAR.test(text)) return reject("payload_eicar");
    if (SCRIPT_PATTERNS.some((pattern) => pattern.test(text))) return reject("payload_script");
    if (DIGEST_BYTES.some((digest) => text.includes(digest))) {
      return reject("payload_eicar_digest");
    }
    if (/[a-f0-9]{32}/i.test(text)) {
      const lower = text.toLowerCase();
      if (EICAR_DIGESTS.some((digest) => lower.includes(digest))) {
        return reject("payload_eicar_digest");
      }
    }
    if (depth >= MAX_DECODE_DEPTH) {
      if (/^[A-Za-z0-9+/_-]{16,}={0,2}$/.test(text.trim())) {
        reject("payload_inspection_limit");
      }
      return;
    }

    if (text.includes("\0")) {
      const wide = text.replace(/(?:[\x20-\x7e]\0){4,}|(?:\0[\x20-\x7e]){4,}/g,
        (value) => value.replace(/\0/g, ""));
      if (wide !== text && reserve(wide.length)) inspect(wide, depth + 1);
    }
    if (blocked) return;
    const unescaped = text.replace(ESCAPES, (match, byte, unicode, entity, decimal, octal) => {
      const code = decimal ? Number(decimal) : octal ? parseInt(octal, 8)
        : parseInt(byte ?? unicode ?? entity, 16);
      return code <= 0x10ffff ? String.fromCodePoint(code) : match;
    });
    if (unescaped !== text && reserve(unescaped.length)) inspect(unescaped, depth + 1);
    if (blocked) return;

    // Scan individual values first so a preceding label can't shift the decoding.
    for (const match of text.matchAll(/[A-Za-z0-9+/_-]{8,}={0,2}/g)) {
      decodeToken(match[0], depth);
      if (blocked) return;
    }
    // Also inspect wrapped values, preserving boundaries between ordinary words.
    for (const match of text.matchAll(/[A-Za-z0-9+/_-]{8,}(?:[ \t]*\r?\n[ \t]*[A-Za-z0-9+/_-]{4,})+={0,2}/g)) {
      decodeToken(match[0].replace(/\s/g, ""), depth);
      if (blocked) return;
    }
  }

  function decodeToken(token, depth) {
    if (/^[0-9a-f]+$/i.test(token) && token.length % 2 === 0) {
      decode(token, "hex", depth);
    }
    if (!blocked && token.length % 4 !== 1) decode(token, "base64", depth);
  }

  function decode(token, encoding, depth) {
    if (!reserve(token.length)) return;
    const bytes = Buffer.from(token, encoding);
    if (bytes[0] === 0x78 && bytes.length > 2 && bytes.readUInt16BE(0) % 31 === 0) {
      const output = inflate(bytes);
      if (output) inspect(output.toString("latin1"), depth + 1);
    }
    const text = bytes.toString("latin1");
    if (blocked) return;
    // Binary values still need signature checks. Only recurse into text-like data.
    if (/[^\x00-\x7f]/.test(text)) {
      inspect(text, MAX_DECODE_DEPTH);
    } else {
      inspect(text, depth + 1);
    }
  }

  function inspectLowBits(bytes, stride = 0) {
    const length = stride ? bytes.length - bytes.length / stride : bytes.length;
    const size = Math.floor(length / 8);
    if (!reserve(size)) return;
    const packed = Buffer.alloc(size);
    let bit = 0;
    for (let i = 0; i < bytes.length; i++) {
      if (stride && i % stride === 0) continue;
      packed[bit >> 3] |= (bytes[i] & 1) << (7 - (bit & 7));
      bit++;
    }
    inspect(packed.toString("latin1"));
  }

  function inflate(bytes, required = false) {
    if (blocked) return;
    if (!reserve(0)) return;
    for (const decompress of [inflateSync, inflateRawSync]) {
      try {
        const output = decompress(bytes, { maxOutputLength: Math.max(1, remaining) });
        if (reserve(output.length)) return output;
        return;
      } catch (error) {
        if (error.code === "ERR_BUFFER_TOO_LARGE") return reject("payload_inspection_limit");
      }
    }
    if (required) reject("payload_invalid_compression");
  }

  return {
    inspect,
    inspectLowBits,
    inflate,
    reserve,
    reject,
    get blocked() {
      return blocked;
    },
  };
}
