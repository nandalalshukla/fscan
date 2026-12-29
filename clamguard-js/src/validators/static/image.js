import { readFile } from "node:fs/promises";
import { createPayloadInspector } from "./payload.js";

function inspectPngText(type, data, inspector) {
  const keywordEnd = data.indexOf(0);
  if (keywordEnd < 0) return inspector.reject("png_invalid_text");
  let offset = keywordEnd + 1;
  if (type === "iTXt") {
    const compressed = data[offset];
    if (compressed !== 0 && compressed !== 1) return inspector.reject("png_invalid_text");
    offset += 2;
    for (let field = 0; field < 2; field++) {
      const end = data.indexOf(0, offset);
      if (end < 0) return inspector.reject("png_invalid_text");
      offset = end + 1;
    }
    if (!compressed) return;
  } else {
    offset++;
  }
  const output = inspector.inflate(data.subarray(offset), true);
  if (output) inspector.inspect(output.toString("latin1"));
}

function paeth(left, above, diagonal) {
  const estimate = left + above - diagonal;
  const a = Math.abs(estimate - left);
  const b = Math.abs(estimate - above);
  const c = Math.abs(estimate - diagonal);
  if (a <= b && a <= c) return left;
  return b <= c ? above : diagonal;
}

// Reconstruct non-interlaced 8-bit samples before checking packed low bits.
function inspectPixels(data, header, inspector) {
  if (!header || header[8] !== 8 || header[12] !== 0) return;
  const channels = { 0: 1, 2: 3, 4: 2, 6: 4 }[header[9]];
  if (!channels) return;
  const width = header.readUInt32BE(0);
  const height = header.readUInt32BE(4);
  const stride = width * channels + 1;
  if (!width || !height || stride * height !== data.length) {
    return inspector.reject("png_invalid_pixel_length");
  }
  for (let row = 0; row < data.length; row += stride) {
    const filter = data[row];
    if (filter > 4) return inspector.reject("png_invalid_filter");
    for (let i = row + 1; i < row + stride; i++) {
      const left = i - row > channels ? data[i - channels] : 0;
      const above = row ? data[i - stride] : 0;
      const diagonal = row && i - row > channels ? data[i - stride - channels] : 0;
      if (filter === 1) data[i] += left;
      if (filter === 2) data[i] += above;
      if (filter === 3) data[i] += (left + above) >> 1;
      if (filter === 4) data[i] += paeth(left, above, diagonal);
    }
  }
  inspector.inspectLowBits(data, stride);
}

export function inspectPngBuffer(buf, inspector) {
  const findings = [];
  const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  if (buf.length < 8 || !buf.subarray(0, 8).equals(PNG_SIG)) {
    return [{ rule: "png_invalid_signature", severity: "high" }];
  }

  let offset = 8;
  let sawIend = false;
  const imageChunks = [];
  let header;

  while (offset + 12 <= buf.length) {
    const length = buf.readUInt32BE(offset);
    const type = buf.subarray(offset + 4, offset + 8).toString("ascii");
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    const crcEnd = dataEnd + 4;

    if (crcEnd > buf.length) {
      findings.push({
        rule: "png_truncated_chunk",
        severity: "high",
        chunk: type,
      });
      break;
    }

    const chunkData = buf.subarray(dataStart, dataEnd);
    if (type === "IHDR" && length === 13) header = chunkData;
    if (type === "IDAT") imageChunks.push(chunkData);
    if (type === "zTXt" || type === "iTXt" || type === "iCCP") {
      inspectPngText(type, chunkData, inspector);
    }
    if (inspector.blocked) return findings;

    offset = crcEnd;
    if (type === "IEND") {
      sawIend = true;
      break;
    }
  }

  if (!sawIend) {
    findings.push({ rule: "png_missing_iend", severity: "high" });
  } else if (offset < buf.length) {
    findings.push({
      rule: "png_trailing_payload_after_iend",
      severity: "high",
      trailingBytes: buf.length - offset,
    });
  }

  if (imageChunks.length && !findings.length) {
    const pixels = inspector.inflate(Buffer.concat(imageChunks), true);
    if (pixels) {
      inspector.inspect(pixels.toString("latin1"));
      if (!inspector.blocked) inspectPixels(pixels, header, inspector);
    }
  }

  return findings;
}

function inspectJpegBuffer(buf) {
  const findings = [];
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) {
    return [{ rule: "jpeg_invalid_soi", severity: "high" }];
  }

  const eoiIdx = buf.lastIndexOf(Buffer.from([0xff, 0xd9]));
  if (eoiIdx === -1) {
    findings.push({ rule: "jpeg_missing_eoi", severity: "high" });
  } else if (eoiIdx + 2 < buf.length) {
    findings.push({
      rule: "jpeg_trailing_payload_after_eoi",
      severity: "high",
      trailingBytes: buf.length - (eoiIdx + 2),
    });
  }

  return findings;
}

export async function inspectImage(filePath, mime) {
  const buf = await readFile(filePath);
  const findings = [];
  const inspector = createPayloadInspector(findings);
  inspector.inspect(buf.toString("latin1"));
  if (!inspector.blocked && mime === "image/png") {
    findings.push(...inspectPngBuffer(buf, inspector));
  }
  if (!inspector.blocked && mime === "image/jpeg") {
    findings.push(...inspectJpegBuffer(buf));
  }

  const clean = !findings.some(
    (f) => f.severity === "high" || f.severity === "medium",
  );
  return { clean, findings };
}
