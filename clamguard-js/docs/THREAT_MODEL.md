# Threat Model

Read this before relying on clamguard in production. It describes exactly
what clamguard does and does not protect against.

## What clamguard does

- Detects the **real** MIME type of a file from its content (magic bytes),
  not its extension or any client-supplied header, and rejects anything
  not on your explicit allow-list.
- Rejects empty files and files over a configured size limit.
- Scans file content against ClamAV's signature database via `clamd`.
- Fails closed: if `clamd` is unreachable or returns something unexpected,
  clamguard throws rather than reporting the file as safe.

## What clamguard does NOT do

- **It is not a guarantee of safety.** ClamAV is a signature-based engine.
  A `scanned: true, threatsFound: []` result means "no known-malware
  signature matched" — not "this file cannot cause harm." Novel malware,
  zero-days, and anything sufficiently obfuscated to evade signatures will
  pass through undetected.
- **It does not execute or sandbox anything.** There is no behavioral
  analysis. A file that is syntactically valid but logically malicious
  (e.g. a spreadsheet macro designed to exfiltrate data when opened in a
  specific application) is outside what static scanning can catch.
- **It is not a replacement for output encoding or CSP.** If you serve
  user-uploaded files back to other users, you still need correct
  `Content-Type`/`Content-Disposition` headers, a restrictive CSP, and to
  never serve uploads from the same origin as your main application.
- **It does not protect against zip bombs beyond what clamd's own limits
  enforce.** Configure `MaxScanSize` / `MaxFileSize` / `MaxRecursion` in
  `clamd.conf` directly — clamguard does not currently second-guess
  clamd's own resource limits.
- **It does not do data-loss-prevention (DLP).** It won't flag a PDF that
  contains leaked credentials or PII — that's a different problem and a
  different tool.

## Recommended defense in depth

Pair clamguard with, not instead of:
- A quarantine storage location that's never directly web-accessible
  until a file has passed scanning.
- Strict `Content-Security-Policy` and cookie flags on any app that
  serves user content.
- A second detection layer for anything high-stakes (e.g. hash
  reputation lookups, or a second AV engine) — no single signature-based
  engine has full coverage.
- Sandboxed detonation for files from untrusted sources where the stakes
  justify the cost.

## Fail-closed behavior

If `clamd` is down, times out, or returns a response clamguard doesn't
recognize, `scanFile()` throws `ScannerUnavailableError`. It never
substitutes a default "clean" result. Your application code must treat
this as "scan could not be completed" and should reject the upload (or
queue it for retry) — never treat a thrown `ScannerUnavailableError` as
equivalent to a clean scan.
