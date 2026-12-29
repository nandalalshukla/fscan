import { inspectPdf } from "./static/pdf.js";
import { inspectOfficeXml } from "./static/office.js";
import { inspectArchive } from "./static/archive.js";
import { inspectImage } from "./static/image.js";
import { inspectPlainText } from "./static/text.js";
import { inspectSvg } from "./static/svg.js";

export async function runStaticAnalysis(filePath, mime, options = {}) {
  switch (mime) {
    case "application/pdf":
      return inspectPdf(filePath, options);

    case "application/vnd.openxmlformats-officedocument.wordprocessingml.document":
    case "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":
    case "application/vnd.openxmlformats-officedocument.presentationml.presentation":
    case "application/zip": {
      // Office packages are ZIP archives. Enforce archive limits before reading XML.
      const { hasOfficeParts, ...archive } = await inspectArchive(filePath, options);
      if (!archive.clean || (mime === "application/zip" && !hasOfficeParts)) {
        return archive;
      }
      return inspectOfficeXml(filePath, options);
    }

    case "image/png":
    case "image/jpeg":
    case "image/gif":
    case "image/webp":
      return inspectImage(filePath, mime, options);

    case "image/svg+xml":
      return inspectSvg(filePath, options);

    case "text/plain":
    case "text/csv":
    case "text/markdown":
      return inspectPlainText(filePath, options);

    default:
      return { clean: true, skipped: true, findings: [] };
  }
}
