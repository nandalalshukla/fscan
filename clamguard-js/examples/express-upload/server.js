import express from "express";
import multer from "multer";
import { mkdir, rename, unlink } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  FileScanner,
  InfectedFileError,
  UnsupportedMimeTypeError,
  InvalidFileSizeError,
  ScannerUnavailableError,
} from "clamguard";


const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, "../..");

const STORAGE_DIR =
  process.env.CLAMGUARD_STORAGE_DIR ?? path.join(PROJECT_ROOT, "storage");
const QUARANTINE_DIR =
  process.env.CLAMGUARD_QUARANTINE_DIR ?? path.join(STORAGE_DIR, "quarantine");
const CLEAN_DIR =
  process.env.CLAMGUARD_CLEAN_DIR ?? path.join(STORAGE_DIR, "clean");

await mkdir(QUARANTINE_DIR, { recursive: true });
await mkdir(CLEAN_DIR, { recursive: true });

// Files land here first — never served, never trusted, until scanned.
const upload = multer({ dest: QUARANTINE_DIR });

// --- Layer 1: extension allow-list ---
// This is a CHEAP, FAST pre-filter only — it instantly rejects obvious
// junk (.exe, .bat, .sh, wrong-category uploads) before the file is even
// opened for content inspection. It is NOT a security boundary by itself:
// an extension is just text in a filename, trivially renamed by anyone.
// The real boundary is the magic-byte MIME check below, which looks at
// actual file content and can't be fooled by a renamed file.
const LEGACY_OFFICE_EXTENSIONS = new Set([".doc", ".ppt", ".xls"]);
const ALLOWED_EXTENSIONS = new Set([
  ".png", ".jpg", ".jpeg", ".pdf",
]);

function hasAllowedExtension(filename) {
  return ALLOWED_EXTENSIONS.has(path.extname(filename).toLowerCase());
}

const scanner = new FileScanner({
  // Unix socket takes priority if set (e.g. native Ubuntu/WSL clamav-daemon
  // default). Otherwise falls back to TCP host/port (e.g. the Docker setup).
  clamd: process.env.CLAMD_SOCKET
    ? { socketPath: process.env.CLAMD_SOCKET }
    : {
        host: process.env.CLAMD_HOST ?? "127.0.0.1",
        port: Number(process.env.CLAMD_PORT ?? 3310),
      },
  // --- Layer 2: real MIME type allow-list, enforced via magic bytes ---
  // This is the check that actually can't be faked by renaming a file or
  // lying about its extension/Content-Type — it reads the file's real
  // content signature. Keep this list in sync with ALLOWED_EXTENSIONS
  // above (same categories of file, just checked two different ways).
  allowedMimeTypes: [
    "image/png",
    "image/jpeg",
    "application/pdf",
  ],
  maxFileSize: 10 * 1024 * 1024, // 10 MB
});

const app = express();

function page(body) {
  return `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8" />
  <title>clamguard upload test</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 640px; margin: 60px auto; padding: 0 20px; color: #1a1a1a; }
    h2 { margin-bottom: 4px; }
    .sub { color: #666; margin-top: 0; margin-bottom: 28px; }
    form { border: 1px solid #ddd; border-radius: 10px; padding: 24px; }
    input[type="file"] { display: block; margin-bottom: 16px; }
    button { background: #1a1a1a; color: white; border: none; padding: 10px 18px; border-radius: 6px; cursor: pointer; font-size: 14px; }
    button:hover { background: #333; }
    .result { margin-top: 28px; padding: 20px; border-radius: 10px; }
    .ok { background: #eafaf0; border: 1px solid #bfe8cf; }
    .rejected { background: #fdecec; border: 1px solid #f3c2c2; }
    .verdict.ok { color: #0a7a3d; margin-bottom: 10px; font-size: 18px; font-weight: 600; }
    .verdict.rejected { color: #b3261e; margin-bottom: 10px; font-size: 18px; font-weight: 600; }
    dl { margin: 0; }
    dt { font-weight: 600; font-size: 13px; color: #555; margin-top: 8px; }
    dd { margin: 0; font-family: ui-monospace, monospace; font-size: 13px; }
    a.again { display: inline-block; margin-top: 20px; color: #1a1a1a; }
  </style>
</head>
<body>
  <h2>clamguard upload test</h2>
  <p class="sub">Pick any file — try a real photo, and separately try an EICAR test file.</p>
  <form method="POST" action="/upload" enctype="multipart/form-data">
    <input type="file" name="file" required />
    <button type="submit">Upload &amp; scan</button>
  </form>
  ${body}
</body>
</html>`;
}

app.get("/", (req, res) => {
  res.send(page(""));
});

app.post("/upload", upload.single("file"), async (req, res) => {
  if (!req.file) {
    return res
      .status(400)
      .send(
        page(
          `<div class="result rejected"><div class="verdict rejected">No file provided</div></div>`,
        ),
      );
  }

  // --- Layer 1 runs first: instant reject on extension, no file reading,
  // no MIME detection, no scan — cheapest possible check goes first.
  if (!hasAllowedExtension(req.file.originalname)) {
    console.log(`[REJECTED] ${req.file.originalname}: disallowed extension`);
    await unlink(req.file.path).catch(() => {}); // clean up quarantine, ignore if already gone

    return res.send(
      page(`
        <div class="result rejected">
          <div class="verdict rejected">🚫 Rejected — disallowed file extension</div>
          <dl>
            <dt>File</dt><dd>${escapeHtml(req.file.originalname)}</dd>
            <dt>Allowed extensions</dt><dd>${[...ALLOWED_EXTENSIONS].join(", ")}</dd>
          </dl>
        </div>
        <a class="again" href="/">&larr; upload another file</a>
      `),
    );
  }

  try {
    // --- Layer 2: magic-byte MIME check + ClamAV scan. This is the real
    // security boundary — it reads actual file content, so renaming a
    // file to pass Layer 1 does not help an attacker get past this.
    const result = await scanner.scanFile(req.file.path);
    const extension = path.extname(req.file.originalname).toLowerCase();
    if (result.mime === "application/x-cfb" && !LEGACY_OFFICE_EXTENSIONS.has(extension)) {
      throw new UnsupportedMimeTypeError(
        result.mime,
        scanner.allowedMimeTypes.filter((mime) => mime !== "application/x-cfb"),
      );
    }

    // Only now, after a clean verdict, does the file get promoted to
    // real storage.
    const finalPath = path.join(
      CLEAN_DIR,
      `${Date.now()}-${req.file.originalname}`,
    );
    await rename(req.file.path, finalPath);

    console.log(`[ACCEPTED] ${req.file.originalname} -> ${finalPath}`, result);

    return res.send(
      page(`
        <div class="result ok">
          <div class="verdict ok">✅ Accepted — no threats found</div>
          <dl>
            <dt>File</dt><dd>${escapeHtml(req.file.originalname)}</dd>
            <dt>Detected MIME type</dt><dd>${result.mime}</dd>
            <dt>Size</dt><dd>${result.size} bytes</dd>
            <dt>Stored at</dt><dd>${escapeHtml(finalPath)}</dd>
          </dl>
        </div>
        <a class="again" href="/">&larr; upload another file</a>
      `),
    );
  } catch (err) {
    console.log(
      `[REJECTED] ${req.file.originalname}:`,
      err.constructor.name,
      "-",
      err.message,
    );

    const details = {};
    let title = "❌ Rejected";

    if (err instanceof InfectedFileError) {
      title = "☣️ Rejected — malware detected";
      details.Signature = err.signature;
    } else if (err instanceof UnsupportedMimeTypeError) {
      title = "🚫 Rejected — disallowed file type";
      details["Detected type"] = err.detectedMime ?? "unknown";
      details["Allowed types"] = err.allowedMimeTypes.join(", ");
    } else if (err instanceof InvalidFileSizeError) {
      title = "📏 Rejected — invalid size";
      details.Reason = err.message;
    } else if (err instanceof ScannerUnavailableError) {
      title = "⚠️ Scanner unavailable";
      details.Reason = "clamd could not be reached — check it's running.";
      console.error("Scanner unavailable:", err.message);
    } else {
      console.error("Unexpected error:", err);
      details.Reason = "Unexpected server error — check server logs.";
    }

    const rows = Object.entries(details)
      .map(
        ([k, v]) =>
          `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(String(v))}</dd>`,
      )
      .join("");

    return res.status(200).send(
      page(`
        <div class="result rejected">
          <div class="verdict rejected">${title}</div>
          <dl>
            <dt>File</dt><dd>${escapeHtml(req.file.originalname)}</dd>
            ${rows}
          </dl>
        </div>
        <a class="again" href="/">&larr; upload another file</a>
      `),
    );
  }
});

function escapeHtml(str) {
  return str.replace(
    /[&<>"']/g,
    (c) =>
      ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      })[c],
  );
}

const port = process.env.PORT ?? 3000;
app.listen(port, () => {
  console.log(`clamguard example server listening on http://localhost:${port}`);
  console.log(`Quarantine dir: ${QUARANTINE_DIR}`);
  console.log(`Clean dir:      ${CLEAN_DIR}`);
});
