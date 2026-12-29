import { readFile } from "node:fs/promises";
import { inspectPngBuffer } from "./image.js";
import { createPayloadInspector } from "./payload.js";

const PDF_DANGEROUS_KEYS = [
  {
    rule: "pdf_javascript_action",
    severity: "high",
    rx: /\/(?:JavaScript|JS)\b/i,
  },
  { rule: "pdf_auto_action", severity: "high", rx: /\/(?:OpenAction|AA)\b/i },
  {
    rule: "pdf_launch_or_uri",
    severity: "high",
    rx: /\/(?:Launch|GoToR|GoToE|SubmitForm|ImportData)\b/i,
  },
  {
    rule: "pdf_embedded_file",
    severity: "high",
    rx: /\/(?:EmbeddedFile|EmbeddedFiles|Filespec)\b/i,
  },
  {
    rule: "pdf_richmedia_or_xfa",
    severity: "high",
    rx: /\/(?:RichMedia|XFA|ObjStm)\b/i,
  },
  {
    rule: "pdf_eicar_string",
    severity: "high",
    rx: /EICAR-STANDARD-ANTIVIRUS-TEST-FILE/,
  },
];

function decodeAscii85(bytes, inspector) {
  const text = bytes.toString("latin1").replace(/\s/g, "").replace(/^<~/, "");
  if (!text.endsWith("~>") || !inspector.reserve(text.length)) {
    return inspector.reject("pdf_invalid_ascii85");
  }
  let zeroGroups = 0;
  for (const char of text) if (char === "z") zeroGroups++;
  const outputSize = zeroGroups * 4 + Math.ceil((text.length - zeroGroups) / 5) * 4;
  if (!inspector.reserve(outputSize)) return;
  const output = Buffer.alloc(outputSize);
  let offset = 0;
  let count = 0;
  let value = 0;
  for (let i = 0; i < text.length - 2; i++) {
    if (text[i] === "z" && !count) {
      offset += 4;
      continue;
    }
    const digit = text.charCodeAt(i) - 33;
    if (digit < 0 || digit > 84) return inspector.reject("pdf_invalid_ascii85");
    value = value * 85 + digit;
    if (++count === 5) {
      if (value > 0xffffffff || offset + 4 > output.length) {
        return inspector.reject("pdf_invalid_ascii85");
      }
      output.writeUInt32BE(value, offset);
      offset += 4;
      value = count = 0;
    }
  }
  if (count === 1 || offset > output.length) return inspector.reject("pdf_invalid_ascii85");
  if (count) {
    for (let i = count; i < 5; i++) value = value * 85 + 84;
    if (value > 0xffffffff || offset + 4 > output.length) {
      return inspector.reject("pdf_invalid_ascii85");
    }
    output.writeUInt32BE(value, offset);
    offset += count - 1;
  }
  return output.subarray(0, offset);
}

function inspectStreams(buf, raw, inspector) {
  const stream = /\bstream(?:\r\n|\n|\r)/g;
  let match;
  while (!inspector.blocked && (match = stream.exec(raw))) {
    const start = stream.lastIndex;
    const prefix = raw.slice(Math.max(0, match.index - 4096), match.index);
    const hasDictionary = />>\s*$/.test(prefix);
    if (!hasDictionary && buf[start] !== 0x78) continue;
    const dictionary = (hasDictionary ? prefix.slice(prefix.lastIndexOf("<<")) : "")
      .replace(/#([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
    const length = /\/Length\s+(\d+)\b(?!\s+\d+\s+R)/.exec(dictionary);
    const declaredEnd = length ? start + Number(length[1]) : start;
    const end = raw.indexOf("endstream", declaredEnd);
    if (length && end - declaredEnd > 2) return inspector.reject("pdf_invalid_stream_length");
    if (end < 0) return inspector.reject("pdf_unterminated_stream");
    stream.lastIndex = end + "endstream".length;
    if (!inspector.reserve(0)) return;
    let bytes = buf.subarray(start, length ? declaredEnd : end);
    if (!length && bytes.at(-1) === 10) bytes = bytes.subarray(0, -1);
    if (!length && bytes.at(-1) === 13) bytes = bytes.subarray(0, -1);

    const compressed = /\/(?:FlateDecode|Fl)\b/.test(dictionary);
    if (/\/(?:ASCII85Decode|A85)\b/.test(dictionary)) {
      bytes = decodeAscii85(bytes, inspector);
    } else if (/\/(?:ASCIIHexDecode|AHx)\b/.test(dictionary)) {
      const hex = bytes.toString("latin1").replace(/\s/g, "").replace(/>$/, "");
      if (/[^0-9a-f]/i.test(hex)) return inspector.reject("pdf_invalid_asciihex");
      if (!inspector.reserve(hex.length)) return;
      bytes = Buffer.from(hex.length % 2 ? hex + "0" : hex, "hex");
    }
    if (!bytes) return;
    if (compressed || bytes[0] === 0x78) {
      bytes = inspector.inflate(bytes, compressed) ?? bytes;
    }
    if (inspector.blocked) return;
    inspector.inspect(bytes.toString("latin1"));
    if (inspector.blocked) return;
    if (bytes.subarray(0, 8).equals(Buffer.from("89504e470d0a1a0a", "hex"))) {
      const issues = inspectPngBuffer(bytes, inspector);
      if (issues.length) inspector.reject(issues[0].rule);
    } else if (/\/Subtype\s*\/Image\b/.test(dictionary) &&
               !/\/(?:DCTDecode|JPXDecode|CCITTFaxDecode|JBIG2Decode)\b/.test(dictionary)) {
      inspector.inspectLowBits(bytes);
    }
  }
}

export async function inspectPdf(filePath) {
  const buf = await readFile(filePath);
  const findings = [];

  if (!buf.subarray(0, 1024).toString("latin1").includes("%PDF-")) {
    findings.push({ rule: "pdf_invalid_header", severity: "high" });
    return { clean: false, findings };
  }

  const inspector = createPayloadInspector(findings, (text) => {
    for (const { rule, severity, rx } of PDF_DANGEROUS_KEYS) {
      if (rx.test(text)) findings.push({ rule, severity });
    }
    return findings.length > 0;
  });
  const raw = buf.toString("latin1");
  inspector.inspect(raw);
  inspectStreams(buf, raw, inspector);

  const clean = !findings.some(
    (f) => f.severity === "high" || f.severity === "medium",
  );
  return { clean, findings };
}
