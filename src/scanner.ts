import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low";

export interface ToolAuditFinding {
  ruleId: string;
  severity: Severity;
  file: string;
  line: number;
  snippet: string;
  message: string;
  fix: string;
}

export interface ToolAuditReport {
  rootDir: string;
  filesScanned: number;
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  findings: ToolAuditFinding[];
}

interface RuleDef {
  id: string;
  severity: Severity;
  regex: RegExp;
  message: string;
  fix: string;
  skipIf?: RegExp;
}

const RULES: RuleDef[] = [
  {
    id: "TA001-SHELL-EXEC",
    severity: "critical",
    regex: /\b(?:child_process\.exec\s*\(|execSync\s*\(|os\.system\s*\(|subprocess\.(?:run|Popen|call)\s*\([^)]*shell\s*=\s*True)/,
    message: "Tool handler invokes a shell interpreter directly, risking command injection from LLM-controlled arguments.",
    fix: "Use execFile/spawn with an explicit argument array and shell: false; validate args against an allowlist.",
  },
  {
    id: "TA002-DYNAMIC-EVAL",
    severity: "critical",
    regex: /\b(?:eval\s*\(|new\s+Function\s*\(|vm\.runInNewContext\s*\()/,
    message: "Dynamic code execution inside a tool handler enables arbitrary RCE if untrusted inputs reach it.",
    fix: "Remove eval/new Function; use a safe parser or sandboxed expression evaluator.",
  },
  {
    id: "TA003-UNSAFE-FS-PATH",
    severity: "high",
    regex: /\b(?:fs\.readFile(?:Sync)?|fs\.writeFile(?:Sync)?|fs\.rm(?:Sync)?|open)\s*\([^)]*(?:args\.|params\.|input\.|req\.|path)/,
    message: "File I/O uses dynamic tool arguments without obvious path containment check (path traversal risk).",
    fix: "Resolve with path.resolve(baseDir, userPath) and verify it starts with baseDir + path.sep before accessing.",
  },
  {
    id: "TA004-FETCH-NO-TIMEOUT",
    severity: "medium",
    regex: /\bfetch\s*\([^)]+\)/,
    skipIf: /signal\s*:|AbortSignal\.timeout/,
    message: "Outbound fetch() call in tool handler lacks an explicit AbortSignal timeout (can hang agent loops).",
    fix: "Pass `signal: AbortSignal.timeout(10_000)` to prevent indefinite hangs.",
  },
  {
    id: "TA005-HARDCODED-SECRET",
    severity: "critical",
    regex: /\b(?:sk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|npm_[A-Za-z0-9]{20,})\b/,
    message: "Hardcoded API key or access token found in tool/MCP source code.",
    fix: "Load credentials from process.env / secret manager and rotate the exposed token immediately.",
  },
  {
    id: "TA006-SQL-INTERPOLATION",
    severity: "critical",
    regex: /\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"'`\n]{0,80}\$\{|\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"'`\n]{0,80}["']\s*\+/i,
    message: "SQL query appears to interpolate dynamic variables directly, risking SQL injection via tool arguments.",
    fix: "Use parameterized queries / prepared statements ($1, ?).",
  },
  {
    id: "TA007-SSRF-DYNAMIC-URL",
    severity: "high",
    regex: /\b(?:fetch|axios\.(?:get|post|request)|requests\.(?:get|post))\s*\(\s*(?:args\.|params\.|input\.|req\.query\.|req\.body\.)/,
    message: "Outbound HTTP call passes unvalidated tool arguments directly as the target URL (SSRF risk).",
    fix: "Allowlist hostnames/schemes and block private/link-local IPs (e.g. 169.254.169.254, 127.0.0.1, 10.0.0.0/8).",
  },
  {
    id: "TA008-UNSAFE-DESERIALIZATION",
    severity: "critical",
    regex: /\b(?:pickle\.loads?\s*\(|yaml\.load\s*\([^,)]*\)|marshal\.loads?\s*\(|node-serialize)/,
    message: "Unsafe deserialization inside a tool handler can lead to arbitrary code execution.",
    fix: "Use json.loads() or yaml.safe_load() instead of pickle/unsafe yaml.load.",
  },
  {
    id: "TA009-SYSTEM-PROMPT-CONCAT",
    severity: "medium",
    regex: /role\s*:\s*["']system["'][^}\n]{0,120}\$\{/,
    message: "Dynamic variable interpolated directly into a system prompt message (indirect prompt injection risk).",
    fix: "Keep system instructions strictly static and pass untrusted dynamic data in user/tool messages with clear delimiters.",
  },
];

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".next", "coverage", ".venv", "__pycache__"]);
const SOURCE_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py"]);

function walkFiles(dir: string, out: string[] = [], limit = 2000): string[] {
  if (out.length >= limit) return out;
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const ent of entries) {
    if (out.length >= limit) break;
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      if (!SKIP_DIRS.has(ent.name)) walkFiles(full, out, limit);
    } else if (ent.isFile()) {
      out.push(full);
    }
  }
  return out;
}

export function scanToolSource(
  rootDir: string,
  options: { includeTests?: boolean; ignoreRules?: string[] } = {}
): ToolAuditReport {
  const ignoredPrefixes = (options.ignoreRules ?? []).map((r) => r.trim().toUpperCase()).filter(Boolean);
  const absRoot = path.resolve(rootDir);
  const allFiles = walkFiles(absRoot);
  const files = allFiles.filter((f) => {
    const ext = path.extname(f).toLowerCase();
    if (!SOURCE_EXTS.has(ext)) return false;
    const rel = path.relative(absRoot, f).replace(/\\/g, "/");
    if (!options.includeTests && /(?:^|\/)(?:tests?|__tests__|fixtures?)\/|\.test\.|\.spec\./i.test(rel)) {
      return false;
    }
    return true;
  });

  const findings: ToolAuditFinding[] = [];

  for (const full of files) {
    const rel = path.relative(absRoot, full).replace(/\\/g, "/");
    let content: string;
    try {
      const stat = fs.statSync(full);
      if (stat.size > 512 * 1024) continue;
      content = fs.readFileSync(full, "utf8");
    } catch {
      continue;
    }

    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("*")) continue;
      if (/toolaudit-ignore/.test(line)) continue;

      for (const rule of RULES) {
        if (ignoredPrefixes.some((p) => rule.id.toUpperCase() === p || rule.id.toUpperCase().startsWith(p + "-"))) {
          continue;
        }
        if (!rule.regex.test(line)) continue;
        if (rule.skipIf && rule.skipIf.test(lines.slice(i, i + 4).join(" "))) continue;
        findings.push({
          ruleId: rule.id,
          severity: rule.severity,
          file: rel,
          line: i + 1,
          snippet: trimmed.slice(0, 100),
          message: rule.message,
          fix: rule.fix,
        });
      }
    }
  }

  let penalty = 0;
  for (const f of findings) {
    penalty += f.severity === "critical" ? 25 : f.severity === "high" ? 15 : f.severity === "medium" ? 8 : 3;
  }
  const score = Math.max(0, 100 - penalty);
  const grade: ToolAuditReport["grade"] =
    score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";

  return {
    rootDir: absRoot,
    filesScanned: files.length,
    score,
    grade,
    findings,
  };
}

export function toSarif(report: ToolAuditReport): Record<string, unknown> {
  const rulesMap = new Map<string, { id: string; shortDescription: { text: string } }>();
  for (const f of report.findings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, { id: f.ruleId, shortDescription: { text: f.message } });
    }
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "toolaudit",
            version: "0.1.0",
            informationUri: "https://github.com/farryq/toolaudit",
            rules: [...rulesMap.values()],
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === "critical" || f.severity === "high" ? "error" : f.severity === "medium" ? "warning" : "note",
          message: { text: `${f.message} Fix: ${f.fix}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line },
              },
            },
          ],
        })),
      },
    ],
  };
}

export function renderToolAudit(report: ToolAuditReport): string {
  const lines = [
    `toolaudit — Tool Security Score: ${report.score}/100 (Grade ${report.grade}) | ${report.filesScanned} file(s) scanned`,
  ];
  if (report.findings.length === 0) {
    lines.push("", "  ✓ Zero unsafe tool-handler patterns detected.");
    return lines.join("\n");
  }
  lines.push("", `  Findings (${report.findings.length}):`);
  for (const f of report.findings) {
    lines.push(`  [${f.severity.toUpperCase().padEnd(8)}] ${f.ruleId} (${f.file}:${f.line}) — ${f.message}`);
    lines.push(`             Code: ${f.snippet}`);
    lines.push(`             Fix : ${f.fix}`);
  }
  return lines.join("\n");
}

export function renderToolAuditMarkdown(report: ToolAuditReport): string {
  const lines = [
    `### 🔬 toolaudit Security Report — **${report.score}/100 (Grade ${report.grade})**`,
    "",
    `Scanned **${report.filesScanned}** source file(s) · **${report.findings.length}** finding(s).`,
    "",
  ];
  if (report.findings.length === 0) {
    lines.push("Zero unsafe tool-handler patterns detected.");
    return lines.join("\n");
  }
  lines.push("| Severity | Rule | Location | Issue |", "| :---: | :--- | :--- | :--- |");
  for (const f of report.findings) {
    lines.push(`| \`${f.severity.toUpperCase()}\` | \`${f.ruleId}\` | \`${f.file}:${f.line}\` | ${f.message} |`);
  }
  return lines.join("\n");
}
