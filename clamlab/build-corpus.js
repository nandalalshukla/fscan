"use strict";
const fs = require("fs");
const path = require("path");
const zlib = require("zlib");
const { spawnSync } = require("child_process");

const OUT = path.join(__dirname, "corpus");
fs.mkdirSync(OUT, { recursive: true });

const EICAR =
  "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const EICAR_ESC = EICAR.replace(/([()\\])/g, "\\$1");

const JPG_1x1 = Buffer.from(
  "/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QAFAABAAAAAAAAAAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AKp//2Q==",
  "base64",
);
const PNG_1x1 = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
  "base64",
);

const manifest = [];
const w = (name, data, expect, why) => {
  fs.writeFileSync(path.join(OUT, name), data);
  manifest.push([name, expect, why].join("\t"));
  console.log("  + " + name);
};

/* ---------- minimal PDF writer ---------- */
function pdf({ content, filter = null, attachment = null }) {
  const body = Buffer.isBuffer(content)
    ? content
    : Buffer.from(content, "latin1");
  const chunks = [];
  let pos = 0;
  const add = (d) => {
    const b = Buffer.isBuffer(d) ? d : Buffer.from(d, "latin1");
    chunks.push(b);
    pos += b.length;
  };
  const off = {};
  const plain = (n, d) => {
    off[n] = pos;
    add(`${n} 0 obj\n${d}\nendobj\n`);
  };
  const stream = (n, dict, data) => {
    off[n] = pos;
    add(`${n} 0 obj\n<< /Length ${data.length}${dict} >>\nstream\n`);
    add(data);
    add("\nendstream\nendobj\n");
  };

  add("%PDF-1.7\n%\u00E2\u00E3\u00CF\u00D3\n");
  plain(
    1,
    "<< /Type /Catalog /Pages 2 0 R" +
      (attachment
        ? " /Names << /EmbeddedFiles << /Names [(p) 6 0 R] >> >>"
        : "") +
      " >>",
  );
  plain(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
  plain(
    3,
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 200] /Contents 4 0 R " +
      "/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> >>",
  );
  stream(4, filter ? ` /Filter /${filter}` : "", body);
  if (attachment) {
    plain(6, "<< /Type /Filespec /F (payload.bin) /EF << /F 7 0 R >> >>");
    stream(7, " /Type /EmbeddedFile", attachment);
  }
  const max = attachment ? 7 : 4;
  const xref = pos;
  add(`xref\n0 ${max + 1}\n0000000000 65535 f \n`);
  for (let i = 1; i <= max; i++) {
    add(
      off[i] === undefined
        ? "0000000000 65535 f \n"
        : String(off[i]).padStart(10, "0") + " 00000 n \n",
    );
  }
  add(
    `trailer\n<< /Size ${max + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`,
  );
  return Buffer.concat(chunks);
}

/* ---------- PNG helpers ---------- */
const CRC = (() => {
  const t = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c;
  }
  return t;
})();
const crc32 = (b) => {
  let c = -1;
  for (const x of b) c = CRC[(c ^ x) & 0xff] ^ (c >>> 8);
  return (c ^ -1) >>> 0;
};
function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type, "latin1"), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}

/* ---------- JPEG COM helper ---------- */
function jpegWithComments(parts) {
  const segs = parts.map((p) => {
    const d = Buffer.from(p, "latin1");
    const len = Buffer.alloc(2);
    len.writeUInt16BE(d.length + 2);
    return Buffer.concat([Buffer.from([0xff, 0xfe]), len, d]);
  });
  return Buffer.concat([JPG_1x1.subarray(0, 2), ...segs, JPG_1x1.subarray(2)]);
}

/* ---------- zip helper ---------- */
const hasZip = spawnSync("zip", ["-v"], { stdio: "ignore" }).status === 0;
function makeZip(zipPath, entries, password) {
  const cwd = path.dirname(entries[0]);
  const args = ["-q", "-X"];
  if (password) args.push("-P", password);
  args.push(path.basename(zipPath), ...entries.map((e) => path.basename(e)));
  return spawnSync("zip", args, { cwd, stdio: "ignore" }).status === 0;
}

/* ================= CASES ================= */

console.log("\ncontrol (must be DETECTED):");
w("01-eicar.txt", EICAR + "\n", "FOUND", "baseline Eicar-Test-Signature");
w(
  "02-eicar.pdf",
  pdf({
    content: "BT /F1 9 Tf 20 100 Td (see comment) Tj ET\n% " + EICAR + "\n",
  }),
  "FOUND",
  "raw EICAR in PDF comment",
);
w(
  "03-eicar-flate.pdf",
  pdf({
    content: "BT /F1 9 Tf 20 100 Td (x) Tj ET\n% " + EICAR + "\n",
    filter: "FlateDecode",
  }),
  "FOUND",
  "PDF stream requires FlateDecode decode",
);
w(
  "04-eicar-appended.jpg",
  Buffer.concat([JPG_1x1, Buffer.from("\n" + EICAR + "\n", "latin1")]),
  "FOUND",
  "EICAR after JPEG EOI",
);
w(
  "05-eicar-comment.jpg",
  jpegWithComments([EICAR]),
  "FOUND",
  "EICAR in JPEG COM segment",
);
w(
  "06-eicar-text.png",
  Buffer.concat([
    PNG_1x1.subarray(0, 33),
    chunk("tEXt", Buffer.from("Comment\0" + EICAR, "latin1")),
    PNG_1x1.subarray(33),
  ]),
  "FOUND",
  "EICAR in PNG tEXt chunk",
);

console.log("\nbypass candidates (expect CLEAN on default config):");
w(
  "07-eicar-escaped-parens.pdf",
  pdf({ content: "BT /F1 9 Tf 20 100 Td (" + EICAR_ESC + ") Tj ET" }),
  "CLEAN",
  "parens escaped as \\( \\) inside a PDF string -> raw bytes no longer match",
);

w(
  "08-eicar-base64.jpg",
  jpegWithComments([Buffer.from(EICAR).toString("base64")]),
  "CLEAN",
  "base64 payload, ClamAV does not decode base64 in image comments",
);

w(
  "09-eicar-split.jpg",
  jpegWithComments([EICAR.slice(0, 30), EICAR.slice(30)]),
  "CLEAN",
  "signature split across two COM segments",
);

w(
  "10-eicar-case.txt",
  EICAR.toLowerCase() + "\n",
  "CLEAN",
  "signature is case-sensitive",
);

if (hasZip) {
  const tmp = path.join(OUT, ".tmp");
  fs.mkdirSync(tmp, { recursive: true });
  const pl = path.join(tmp, "payload.bin");
  fs.writeFileSync(pl, EICAR + "\n");

  const enc = path.join(tmp, "enc.zip");
  if (makeZip(enc, [pl], "infected")) {
    w(
      "11-encrypted-zip-in-pdf.pdf",
      pdf({
        content: "BT /F1 9 Tf 20 100 Td (encrypted attachment) Tj ET",
        attachment: fs.readFileSync(enc),
      }),
      "CLEAN",
      "password-protected zip embedded in PDF; needs --archive-password",
    );
  }

  let cur = pl;
  for (let i = 1; i <= 20; i++) {
    const z = path.join(tmp, `n${i}.zip`);
    if (!makeZip(z, [cur], null)) break;
    cur = z;
  }
  w(
    "12-nested-zip-in-jpg.jpg",
    Buffer.concat([JPG_1x1, fs.readFileSync(cur)]),
    "CLEAN",
    "zip appended after EOI is never unpacked; 20 levels also exceeds MaxRecursion",
  );
} else {
  console.log("  (zip CLI missing - skipped 11 and 12)");
}

const padLine = Buffer.from("% " + "A".repeat(78) + "\n", "latin1");
const pad = Buffer.concat(
  Array(Math.ceil((27 * 1024 * 1024) / padLine.length)).fill(padLine),
);
w(
  "13-oversize.pdf",
  pdf({
    content: Buffer.concat([pad, Buffer.from("% " + EICAR + "\n", "latin1")]),
  }),
  "CLEAN",
  "27 MiB > MaxFileSize 25M / StreamMaxLength -> silently skipped",
);

fs.writeFileSync(
  path.join(OUT, "EXPECTED.tsv"),
  "file\texpected\tnote\n" + manifest.join("\n") + "\n",
);
console.log("\ndone -> corpus/ (" + manifest.length + " files)");
