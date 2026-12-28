/**
 * The EICAR Standard Anti-Virus Test File string.
 *
 * This is NOT malware. It's an industry-standard, harmless string that
 * every real antivirus engine (including ClamAV) is designed to flag as
 * "infected" so you can test your scanning pipeline end-to-end without
 * needing an actual malicious sample.
 *
 * See: https://www.eicar.org/download-anti-malware-testfile/
 */
export const EICAR_TEST_STRING =
  "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

export const DEFAULT_MAX_FILE_SIZE = 25 * 1024 * 1024; // 25 MB
export const DEFAULT_CLAMD_TIMEOUT_MS = 60_000;
