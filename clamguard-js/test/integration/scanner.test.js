// These tests require a real, running clamd reachable at the socket/host
// below. They are the tests that actually prove the library works end to
// end — unit tests alone cannot verify that, since they mock the socket.
//
// Run locally with Docker:
//   docker run -d --name clamd-test -p 3310:3310 clamav/clamav:stable
//   # wait ~30-60s for signatures to load, then:
//   CLAMD_HOST=127.0.0.1 CLAMD_PORT=3310 node --test test/integration

import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { writeFile, rm } from "node:fs/promises";
import {
  FileScanner,
  InfectedFileError,
  UnsupportedMimeTypeError,
  InvalidFileSizeError,
  EICAR_TEST_STRING,
} from "../../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixturesDir = path.join(__dirname, "..", "fixtures");

// We deliberately do NOT ship eicar.txt as a static file in the repo/zip —
// AV scanners and some download/clone tools treat it as a real threat on
// sight, which breaks `git clone` or a zip download for anyone who hasn't
// gone out of their way to allow it. Instead we write it fresh, from the
// library's own exported constant, right before the tests that need it,
// and delete it again afterwards.
const eicarPath = path.join(fixturesDir, "eicar.generated.txt");

test.before(async () => {
  await writeFile(eicarPath, EICAR_TEST_STRING);
});

test.after(async () => {
  await rm(eicarPath, { force: true });
});

function makeScanner(overrides = {}) {
  const clamd = process.env.CLAMD_SOCKET
    ? { socketPath: process.env.CLAMD_SOCKET }
    : { host: process.env.CLAMD_HOST ?? "127.0.0.1", port: Number(process.env.CLAMD_PORT ?? 3310) };

  return new FileScanner({
    clamd,
    allowedMimeTypes: ["image/png", "text/plain"],
    maxFileSize: 10 * 1024 * 1024,
    ...overrides,
  });
}

test("healthCheck succeeds against a running clamd", async () => {
  const scanner = makeScanner();
  await assert.doesNotReject(() => scanner.healthCheck());
});

test("rejects the EICAR test file as infected", async () => {
  const scanner = makeScanner();

  await assert.rejects(() => scanner.scanFile(eicarPath), InfectedFileError);
});

test("accepts a clean, allowed file", async () => {
  const scanner = makeScanner();
  const cleanPath = path.join(fixturesDir, "clean-sample.png");

  const result = await scanner.scanFile(cleanPath);
  assert.equal(result.scanned, true);
  assert.equal(result.mime, "image/png");
  assert.deepEqual(result.threatsFound, []);
});

test("rejects a disallowed MIME type before ever reaching the scanner", async () => {
  const scanner = makeScanner({ allowedMimeTypes: ["application/pdf"] });
  const cleanPath = path.join(fixturesDir, "clean-sample.png");

  await assert.rejects(() => scanner.scanFile(cleanPath), UnsupportedMimeTypeError);
});

test("rejects a file over the configured size limit", async () => {
  const scanner = makeScanner({ maxFileSize: 10 }); // 10 bytes, smaller than any fixture
  const cleanPath = path.join(fixturesDir, "clean-sample.png");

  await assert.rejects(() => scanner.scanFile(cleanPath), InvalidFileSizeError);
});
