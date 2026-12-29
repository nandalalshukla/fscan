import yauzl from "yauzl";

export function inspectOfficeXml(filePath, { allowMacros = false } = {}) {
  return new Promise((resolve, reject) => {
    const findings = [];

    yauzl.open(filePath, { lazyEntries: true }, (err, zipfile) => {
      if (err) return reject(new Error(`Invalid Office ZIP: ${err.message}`));

      zipfile.readEntry();
      zipfile.on("entry", (entry) => {
        const name = entry.fileName.toLowerCase();

        // 1. Zip Slip check
        if (name.includes("..") || name.startsWith("/")) {
          findings.push({ rule: "office_zip_slip", entry: entry.fileName });
        }

        // 2. Embedded VBA macro project (even inside a renamed .docx)
        if (!allowMacros && name.endsWith("vbaproject.bin")) {
          findings.push({
            rule: "office_embedded_vba_macro",
            entry: entry.fileName,
          });
        }

        // 3. Embedded OLE objects / ActiveX controls
        if (
          name.includes("embeddings/oleobject") ||
          name.includes("activex/")
        ) {
          findings.push({
            rule: "office_embedded_ole_or_activex",
            entry: entry.fileName,
          });
        }

        // 4. Inspect .rels and document.xml for remote templates / DDE
        if (name.endsWith(".rels") || name.endsWith("document.xml")) {
          if (entry.uncompressedSize > 2 * 1024 * 1024) {
            findings.push({
              rule: "office_oversized_xml",
              entry: entry.fileName,
            });
            zipfile.readEntry();
            return;
          }
          zipfile.openReadStream(entry, (streamErr, stream) => {
            if (streamErr) return reject(streamErr);
            const chunks = [];
            stream.on("error", reject);
            stream.on("data", (c) => chunks.push(c));
            stream.on("end", () => {
              const xml = Buffer.concat(chunks).toString("utf8");
              if (/TargetMode\s*=\s*["']External["']/i.test(xml)) {
                findings.push({
                  rule: "office_external_relationship",
                  entry: entry.fileName,
                });
              }
              if (/DDEAUTO\b|fldSimple[^>]+DDE/i.test(xml)) {
                findings.push({
                  rule: "office_dde_field",
                  entry: entry.fileName,
                });
              }
              zipfile.readEntry();
            });
          });
        } else {
          zipfile.readEntry();
        }
      });

      zipfile.on("end", () =>
        resolve({ clean: findings.length === 0, findings }),
      );
      zipfile.on("error", reject);
    });
  });
}
