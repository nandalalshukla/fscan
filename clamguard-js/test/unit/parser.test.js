import test from "node:test";
import assert from "node:assert/strict";
import { ClamdClient } from "../../src/clamd/client.js";
import { ScannerUnavailableError } from "../../src/errors.js";

// We only need a client instance to call the private parser method on —
// no socket is opened for these tests.
const client = new ClamdClient({ socketPath: "/dev/null/unused-in-this-test" });

test("parses a clean response", () => {
  const result = client._parseScanResponse("stream: OK");
  assert.equal(result.clean, true);
});

test("parses an infected response and extracts the signature name", () => {
  const result = client._parseScanResponse("stream: Eicar-Test-Signature FOUND");
  assert.equal(result.clean, false);
  assert.equal(result.signature, "Eicar-Test-Signature");
});

test("throws ScannerUnavailableError on an unrecognized response", () => {
  assert.throws(
    () => client._parseScanResponse("stream: something weird happened"),
    ScannerUnavailableError
  );
});
