# clamguard

A simple, safe-by-default file scanning wrapper around [ClamAV](https://www.clamav.net/)
for upload pipelines. Validates MIME type and size, then scans content via
a running `clamd` daemon — and fails closed if the scanner can't be reached.

> ⚠️ clamguard is a **client** for clamd. You still need ClamAV's `clamd`
> daemon running and its signatures kept up to date (`freshclam`).
> See [Prerequisites](#prerequisites).

Read [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) before relying on this
in production — it explains exactly what this library does and does not
protect against.

## Install

```bash
npm install clamguard
```

## Prerequisites: a running clamd

The fastest way to get one locally, via Docker:

```bash
docker run -d --name clamd -p 3310:3310 clamav/clamav:stable
# first boot downloads signatures — wait ~30-60s before scanning
```

## Usage

```javascript
import { FileScanner, InfectedFileError, UnsupportedMimeTypeError } from "clamguard";

const scanner = new FileScanner({
  clamd: { host: "127.0.0.1", port: 3310 }, // or { socketPath: "/var/run/clamav/clamd.ctl" }
  allowedMimeTypes: ["image/png", "image/jpeg", "application/pdf"],
  maxFileSize: 25 * 1024 * 1024, // 25 MB
});

// Do this once at startup — fail loudly if clamd isn't reachable
// before you rely on it for every upload.
await scanner.healthCheck();

try {
  const result = await scanner.scanFile("/path/to/uploaded-file.pdf");
  console.log("clean:", result); // { mime, size, scanned: true, threatsFound: [] }
} catch (err) {
  if (err instanceof InfectedFileError) {
    console.error("Malware found:", err.signature);
  } else if (err instanceof UnsupportedMimeTypeError) {
    console.error("Disallowed file type:", err.detectedMime);
  } else {
    throw err; // InvalidFileSizeError, ScannerUnavailableError, or unexpected
  }
}
```

## Verify your setup with EICAR

Don't test with real malware. The [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/)
is a harmless string every real AV engine, including ClamAV, is designed
to flag as infected — it's the standard way to prove a scanning pipeline
actually works.

> This repo does **not** ship a static `eicar.txt` file. Most AV scanners
> (including whatever scans your own downloads/git clones) will flag that
> file on sight, which breaks a plain `git clone` or zip download for
> anyone who hasn't explicitly allowed it. Instead, generate it yourself
> at the moment you need it, from the library's own exported constant —
> see below, and see `test/integration/scanner.test.js` for how the test
> suite does the same thing.

```javascript
import { EICAR_TEST_STRING, FileScanner, InfectedFileError } from "clamguard";
import { writeFileSync } from "node:fs";

writeFileSync("/tmp/eicar-test.txt", EICAR_TEST_STRING);

const scanner = new FileScanner({
  clamd: { host: "127.0.0.1", port: 3310 },
  allowedMimeTypes: ["text/plain"],
});

try {
  await scanner.scanFile("/tmp/eicar-test.txt");
  console.error("❌ EICAR was not caught — something is misconfigured");
} catch (err) {
  if (err instanceof InfectedFileError) {
    console.log("✅ clamguard is wired up correctly:", err.signature);
  } else {
    throw err;
  }
}
```

## Express example

```javascript
import express from "express";
import multer from "multer";
import { FileScanner, InfectedFileError, UnsupportedMimeTypeError } from "clamguard";

const upload = multer({ dest: "/var/quarantine/" }); // never your real storage path
const scanner = new FileScanner({
  clamd: { host: "127.0.0.1", port: 3310 },
  allowedMimeTypes: ["image/png", "image/jpeg", "application/pdf"],
});

const app = express();

app.post("/upload", upload.single("file"), async (req, res) => {
  try {
    const result = await scanner.scanFile(req.file.path);
    // Promote req.file.path to real storage here — clamguard doesn't
    // move files itself, that's your application's call.
    res.json({ status: "ok", ...result });
  } catch (err) {
    res.status(400).json({ status: "rejected", reason: err.message });
  }
});
```

## API

### `new FileScanner(options)`

| Option             | Type       | Required | Description                                             |
|---------------------|------------|----------|----------------------------------------------------------|
| `clamd`             | object     | yes      | `{ socketPath }` or `{ host, port }`                     |
| `allowedMimeTypes`  | string[]   | yes      | Non-empty allow-list, e.g. `["image/png"]`               |
| `maxFileSize`       | number     | no       | Bytes, defaults to 25 MB                                 |

### `scanner.healthCheck()`
Pings clamd. Resolves `true` or throws `ScannerUnavailableError`.

### `scanner.scanFile(filePath)`
Validates size, validates MIME type, then scans. Resolves
`{ mime, size, scanned: true, threatsFound: [] }` or throws one of:
`InvalidFileSizeError`, `UnsupportedMimeTypeError`, `InfectedFileError`,
`ScannerUnavailableError`.

## Testing this library locally

```bash
npm install
npm test                 # unit tests, no clamd required

docker run -d --name clamd-test -p 3310:3310 clamav/clamav:stable
sleep 45                 # let signatures load
CLAMD_HOST=127.0.0.1 CLAMD_PORT=3310 npm run test:integration
```

## License

MIT
