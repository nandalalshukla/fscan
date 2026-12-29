import { readFile } from "node:fs/promises";
import { createPayloadInspector } from "./payload.js";

const DEFAULT_MAX_BYTES = 2 * 1024 * 1024; // 2 MB cap for SVG XML inspection

const SVG_DANGEROUS_PATTERNS = [
  {
    rule: "svg_script_tag",
    severity: "high",
    rx: /<\s*(?:[a-z0-9_-]+:)?script\b/i,
  },
  {
    rule: "svg_inline_event_handler",
    severity: "high",
    rx: /\bon[a-z]{2,24}\s*=/i,
  },
  {
    rule: "svg_dangerous_uri_scheme",
    severity: "high",
    rx: /\b(?:href|xlink:href|src|action|formaction|data|from|to|values)\s*=\s*["']?\s*(?:javascript|vbscript|data\s*:\s*(?:text\/html|application\/xhtml\+xml|image\/svg\+xml))/i,
  },
  {
    rule: "svg_foreign_object",
    severity: "high",
    rx: /<\s*(?:[a-z0-9_-]+:)?foreignObject\b/i,
  },
  {
    rule: "svg_xxe_entity_declaration",
    severity: "high",
    rx: /<!ENTITY\b/i,
  },
  {
    rule: "svg_external_stylesheet_pi",
    severity: "medium",
    rx: /<\?xml-stylesheet\b/i,
  },
  {
    rule: "svg_smil_set_attribute",
    severity: "medium",
    rx: /<\s*(?:[a-z0-9_-]+:)?(?:set|animate)\b[^>]*\battributeName\s*=\s*["']?\s*(?:href|xlink:href|on[a-z]+)/i,
  },
];

/**
 * Inspects an SVG file statically without rendering it.
 *
 * @param {string} filePath
 * @param {object} [options]
 * @param {number} [options.maxBytes] - Reject oversized SVG files above this byte limit
 * @param {boolean} [options.allowExternalRefs] - Allow external http(s) href/use references (default: false)
 * @returns {Promise<{ clean: boolean, findings: Array<{ rule: string, severity: string }> }>}
 */
export async function inspectSvg(filePath, options = {}) {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const allowExternalRefs = options.allowExternalRefs ?? false;

  const buf = await readFile(filePath);
  const findings = [];

  if (buf.length > maxBytes) {
    findings.push({ rule: "svg_exceeds_max_size", severity: "high" });
    return { clean: false, findings };
  }

  // Reject null bytes (binary polyglot disguised as SVG)
  if (buf.includes(0x00)) {
    findings.push({ rule: "svg_contains_null_bytes", severity: "high" });
    return { clean: false, findings };
  }

  const raw = buf.toString("utf8");

  // Confirm an <svg root tag is present
  if (!/<\s*(?:[a-z0-9_-]+:)?svg\b/i.test(raw)) {
    findings.push({ rule: "svg_missing_root_element", severity: "high" });
    return { clean: false, findings };
  }

  // Unwrap CDATA sections and decode basic numeric XML entities so obfuscated tags are caught
  const normalized = raw
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/gi, "$1")
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => {
      const code = parseInt(hex, 16);
      return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
    })
    .replace(/&#([0-9]+);/g, (_, dec) => {
      const code = parseInt(dec, 10);
      return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
    });

  for (const { rule, severity, rx } of SVG_DANGEROUS_PATTERNS) {
    if (rx.test(normalized)) {
      findings.push({ rule, severity });
    }
  }

  if (!findings.length) createPayloadInspector(findings).inspect(normalized);

  if (!allowExternalRefs) {
    if (
      /\b(?:href|xlink:href)\s*=\s*["']\s*(?:https?:|\/\/)/i.test(normalized)
    ) {
      findings.push({ rule: "svg_external_reference", severity: "medium" });
    }
  }

  const hasBlockingFinding = findings.some(
    (f) => f.severity === "high" || f.severity === "medium",
  );

  return {
    clean: !hasBlockingFinding,
    findings,
  };
}
