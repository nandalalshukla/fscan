import { readFile } from "node:fs/promises";
import vm from "node:vm";

const DEFAULT_MAX_BYTES = 1024 * 1024;

let acornParser = null;
try {
  // Optional: install `acorn` in the root package for real JS/ESM/JSX AST parsing
  const mod = await import("acorn");
  acornParser = mod.Parser ?? null;
} catch {
  acornParser = null;
}

const DANGEROUS_PATTERNS = [
  {
    rule: "text_shebang",
    severity: "high",
    rx: /^\s*#!\s*\/(?:usr\/bin\/env\s+|bin\/|usr\/bin\/)(?:node|bun|deno|bash|sh|zsh|python\d*|perl|ruby|php|pwsh|powershell)\b/im,
  },
  { rule: "text_php_tag", severity: "high", rx: /<\?(?:php|=)?[\s\r\n]/i },
  {
    rule: "text_c_include_or_macro",
    severity: "high",
    rx: /^\s*#\s*(?:include\s*[<"][^>"]+[>"]|define\s+[A-Za-z_]\w*|pragma\s+|ifdef\b|ifndef\b)/m,
  },
  {
    rule: "text_windows_scripting",
    severity: "high",
    rx: /\b(?:ActiveXObject|WScript\.Shell|Shell\.Application|RegWrite|CreateObject)\b/i,
  },
  {
    rule: "text_node_exec",
    severity: "high",
    rx: /\b(?:child_process|execSync|spawnSync|execFileSync|process\.binding)\b/,
  },
  {
    rule: "text_eval_or_function",
    severity: "high",
    rx: /\b(?:eval|new\s+Function)\s*\(/,
  },
  {
    rule: "text_shell_pipe",
    severity: "high",
    rx: /\b(?:curl|wget)\s+[^\r\n|]+\|\s*(?:ba)?sh\b/i,
  },
  {
    rule: "text_ps_encoded",
    severity: "high",
    rx: /(?:-(?:enc|EncodedCommand)\s+[A-Za-z0-9+/=]{12,}|\b(?:IEX|Invoke-Expression)\b)/i,
  },
  {
    rule: "text_c_syscalls",
    severity: "high",
    rx: /\b(?:_popen|popen|CreateProcess[AW]?|WinExec|ShellExecute[AW]?|VirtualAlloc|WriteProcessMemory|CreateRemoteThread|dlopen|dlsym)\s*\(/,
  },
];

function decodeTextBuffer(buf) {
  // UTF-16 LE BOM
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    return {
      text: buf.subarray(2).toString("utf16le"),
      encoding: "utf16le",
      hasNulls: false,
    };
  }
  // UTF-16 BE BOM
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const swapped = Buffer.allocUnsafe(buf.length - 2);
    for (let i = 2; i + 1 < buf.length; i += 2) {
      swapped[i - 2] = buf[i + 1];
      swapped[i - 1] = buf[i];
    }
    return {
      text: swapped.toString("utf16le"),
      encoding: "utf16be",
      hasNulls: false,
    };
  }
  // UTF-8 BOM
  let start = 0;
  if (
    buf.length >= 3 &&
    buf[0] === 0xef &&
    buf[1] === 0xbb &&
    buf[2] === 0xbf
  ) {
    start = 3;
  }
  const slice = buf.subarray(start);
  const hasNulls = slice.includes(0x00);
  return { text: slice.toString("utf8"), encoding: "utf8", hasNulls };
}

function tryParseJs(content) {
  if (acornParser) {
    for (const sourceType of ["module", "script"]) {
      try {
        acornParser.parse(content, {
          ecmaVersion: "latest",
          sourceType,
          allowHashBang: true,
          allowReturnOutsideFunction: true,
          allowAwaitOutsideFunction: true,
        });
        return { parsed: true, mode: `acorn_${sourceType}` };
      } catch {
        // try next mode
      }
    }
  }

  try {
    new vm.Script(content);
    return { parsed: true, mode: "vm_script" };
  } catch {
    return { parsed: false, mode: null };
  }
}

function computeLexicalMetrics(text) {
  const normalized = text.replace(/\r\n?/g, "\n");
  const length = normalized.length || 1;

  const tokens = {
    cLike: (
      normalized.match(
        /\b(?:int|char|void|float|double|long|short|unsigned|signed|struct|typedef|enum|sizeof|return|printf|scanf|malloc|free)\b/g,
      ) ?? []
    ).length,
    phpLike: (
      normalized.match(
        /(?:\$[A-Za-z_]\w*|\b(?:echo|print_r|var_dump|function|namespace|use|require_once|include_once)\b|->|::)/g,
      ) ?? []
    ).length,
    jsLike: (
      normalized.match(
        /\b(?:const|let|var|function|async|await|export|import|from|default|class|console|require|module)\b|=>|===|!==/g,
      ) ?? []
    ).length,
    pyLike: (
      normalized.match(
        /^\s*(?:def|async\s+def|class|elif|except|finally|from\s+\w+\s+import)\b/gm,
      ) ?? []
    ).length,
    jvmGoRustLike: (
      normalized.match(
        /\b(?:package|public|private|protected|static|final|fn|impl|pub|struct|enum|trait|interface|System\.out)\b/g,
      ) ?? []
    ).length,
    sqlLike: (
      normalized.match(
        /\b(?:SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|FROM|WHERE|JOIN|TABLE)\b/gi,
      ) ?? []
    ).length,
    shellLike: (
      normalized.match(
        /(?:^\s*(?:fi|esac|done|export|local|readonly)\b|\$\(|\$\{)/gm,
      ) ?? []
    ).length,
    psLike: (
      normalized.match(
        /(?:\b(?:param|Begin|Process|End|CmdletBinding|Write-Host|Invoke-WebRequest|Get-ChildItem)\b|\[System\.|-\w+\s+\$)/gi,
      ) ?? []
    ).length,
  };

  const codePunct = (normalized.match(/[{}();[\]]/g) ?? []).length;
  const codeOps = (
    normalized.match(
      /(?:===|!==|==|!=|<=|>=|&&|\|\||<<|>>|->|::|\+=|-=|\*=|\/=)/g,
    ) ?? []
  ).length;
  const words = (normalized.match(/\b[A-Za-z_]\w*\b/g) ?? []).length || 1;
  const punctuationRatio = (codePunct + codeOps) / words;

  const lines = normalized.split("\n").filter((l) => l.trim().length > 0);
  const codeLines = lines.filter((l) => {
    const t = l.trim();
    return (
      /^(?:\/\/|\/\*|\*\/|#\s*include|#\s*define|<\?|--\s)/.test(t) ||
      /[{};]\s*$/.test(t) ||
      /\b(?:return|import|export|function|def|class|package|SELECT)\b/.test(t)
    );
  }).length;
  const lineRatio = lines.length ? codeLines / lines.length : 0;

  return { length, tokens, punctuationRatio, lineRatio };
}

export async function inspectPlainText(filePath, options = {}) {
  const blockAllCode = options.blockAllCode ?? true;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;

  const rawBuf = await readFile(filePath);
  const cappedBuf =
    rawBuf.length > maxBytes ? rawBuf.subarray(0, maxBytes) : rawBuf;
  const { text, encoding, hasNulls } = decodeTextBuffer(cappedBuf);

  const findings = [];

  if (hasNulls) {
    findings.push({
      rule: "text_binary_null_bytes",
      severity: "high",
      encoding,
    });
    return { clean: false, findings };
  }

  for (const { rule, severity, rx } of DANGEROUS_PATTERNS) {
    if (rx.test(text)) {
      findings.push({ rule, severity, encoding });
    }
  }

  const metrics = computeLexicalMetrics(text);
  const { tokens, punctuationRatio, lineRatio } = metrics;

  // 1. JS / ESM / TS-like syntax check
  const jsSignal =
    tokens.jsLike >= 2 ||
    /\b(?:console\.log|document\.|window\.|process\.env)\b/.test(text);
  if (blockAllCode && jsSignal) {
    const jsParse = tryParseJs(text);
    if (jsParse.parsed && (tokens.jsLike >= 2 || punctuationRatio >= 0.15)) {
      findings.push({
        rule: "text_disguised_js_parser",
        severity: "high",
        language: "javascript",
        parser: jsParse.mode,
      });
    }
  }

  // 2. Language-specific token thresholds (catches minified/reformatted code)
  const langChecks = [
    {
      lang: "c_cpp",
      triggered:
        tokens.cLike >= 3 || (tokens.cLike >= 2 && punctuationRatio >= 0.25),
    },
    {
      lang: "php",
      triggered: tokens.phpLike >= 3 || /<\?(?:php|=)/i.test(text),
    },
    { lang: "python", triggered: tokens.pyLike >= 2 && lineRatio >= 0.35 },
    { lang: "jvm_go_rust", triggered: tokens.jvmGoRustLike >= 3 },
    { lang: "sql", triggered: tokens.sqlLike >= 4 },
    { lang: "shell", triggered: tokens.shellLike >= 2 && lineRatio >= 0.3 },
    { lang: "powershell", triggered: tokens.psLike >= 2 },
  ];

  if (blockAllCode) {
    for (const { lang, triggered } of langChecks) {
      if (triggered) {
        findings.push({
          rule: `text_disguised_code_${lang}`,
          severity: "high",
          language: lang,
          punctuationRatio: Number(punctuationRatio.toFixed(3)),
          lineRatio: Number(lineRatio.toFixed(3)),
        });
      }
    }

    // 3. Generic fallback for other code languages
    const totalLangTokens = Object.values(tokens).reduce((a, b) => a + b, 0);
    if (totalLangTokens >= 4 && punctuationRatio >= 0.35 && lineRatio >= 0.5) {
      findings.push({
        rule: "text_high_code_structure",
        severity: "high",
        punctuationRatio: Number(punctuationRatio.toFixed(3)),
        lineRatio: Number(lineRatio.toFixed(3)),
      });
    }
  }

  const clean = !findings.some(
    (f) => f.severity === "high" || f.severity === "medium",
  );
  return { clean, findings };
}
