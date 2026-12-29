import yauzl from "yauzl";

const BLOCKED_INNER_EXT =
  /\.(exe|dll|bat|cmd|ps1|vbs|js|scr|hta|jar|php|jsp|aspx|sh)$/i;

export function inspectArchive(
  filePath,
  {
    maxEntries = 500,
    maxUncompressedBytes = 100 * 1024 * 1024,
    maxRatio = 100,
  } = {},
) {
  return new Promise((resolve, reject) => {
    const findings = [];
    let totalUncompressed = 0;
    let entryCount = 0;
    let hasOfficeParts = false;

    yauzl.open(filePath, { lazyEntries: true }, (err, zipfile) => {
      if (err) return reject(new Error(`Corrupt archive: ${err.message}`));

      zipfile.readEntry();
      zipfile.on("entry", (entry) => {
        entryCount++;
        if (/^(word|xl|ppt)\//i.test(entry.fileName)) hasOfficeParts = true;
        totalUncompressed += entry.uncompressedSize;

        if (entryCount > maxEntries) {
          findings.push({ rule: "zip_too_many_entries", count: entryCount });
          zipfile.close();
          return;
        }

        if (totalUncompressed > maxUncompressedBytes) {
          findings.push({
            rule: "zip_bomb_size_exceeded",
            bytes: totalUncompressed,
          });
          zipfile.close();
          return;
        }

        if (
          entry.compressedSize > 0 &&
          entry.uncompressedSize / entry.compressedSize > maxRatio
        ) {
          findings.push({ rule: "zip_bomb_high_ratio", entry: entry.fileName });
        }

        if (entry.fileName.includes("..") || entry.fileName.startsWith("/")) {
          findings.push({
            rule: "zip_slip_path_traversal",
            entry: entry.fileName,
          });
        }

        if (BLOCKED_INNER_EXT.test(entry.fileName)) {
          findings.push({
            rule: "zip_dangerous_inner_extension",
            entry: entry.fileName,
          });
        }

        zipfile.readEntry();
      });

      zipfile.on("end", () =>
        resolve({ clean: findings.length === 0, findings, hasOfficeParts }),
      );
      zipfile.on("close", () =>
        resolve({ clean: findings.length === 0, findings, hasOfficeParts }),
      );
      zipfile.on("error", reject);
    });
  });
}
