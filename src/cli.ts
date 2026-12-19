import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { renderToolAudit, renderToolAuditMarkdown, scanToolSource, toSarif } from "./scanner.js";

const CI_TEMPLATE = `name: toolaudit
on:
  pull_request:
  push:
    branches: [main]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: npx -y @farryq/toolaudit . --ci --min-score 80
`;

function argVal(args: string[], flag: string): string | undefined {
  const i = args.indexOf(flag);
  return i >= 0 ? args[i + 1] : undefined;
}

function parseIgnoreRules(args: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--ignore-rule" && args[i + 1]) {
      for (const p of args[i + 1].split(",")) {
        const trimmed = p.trim();
        if (trimmed) out.push(trimmed);
      }
    }
  }
  return out;
}

function writeOrPrint(content: string, outPath?: string): void {
  if (outPath) {
    const dest = path.resolve(outPath);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, content + "\n", "utf8");
    console.log(`Wrote toolaudit report to ${outPath}`);
  } else {
    console.log(content);
  }
}

function runDemo(isJson: boolean, isSarif: boolean, isMarkdown = false, outPath?: string): void {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "toolaudit-demo-"));
  try {
    fs.writeFileSync(
      path.join(tmp, "tools.ts"),
      [
        'import { execSync } from "node:child_process";',
        'import fs from "node:fs";',
        "export function runTool(args: { cmd: string; path: string; url: string }) {",
        "  const out = execSync(args.cmd);",
        '  const file = fs.readFileSync(args.path, "utf8");',
        "  const res = fetch(args.url);",
        "  return { out, file, res };",
        "}",
      ].join("\n"),
      "utf8"
    );
    const report = scanToolSource(tmp);
    report.rootDir = "<demo-tools>";
    writeOrPrint(
      isSarif
        ? JSON.stringify(toSarif(report), null, 2)
        : isJson
          ? JSON.stringify(report, null, 2)
          : isMarkdown
            ? renderToolAuditMarkdown(report)
            : renderToolAudit(report),
      outPath
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function main(): void {
  const args = process.argv.slice(2);
  if (args.includes("-h") || args.includes("--help")) {
    console.log(`toolaudit v0.3.0 — Static security analyzer for AI Agent tool handlers & MCP servers

Usage:
  toolaudit [dir] [--include-tests] [--ignore-rule TA004] [--min-score 80] [--ci] [--sarif] [--markdown] [--out <file>] [--json]
  toolaudit --init-ci [dir]
  toolaudit --demo [--sarif] [--markdown] [--out <file>] [--json]`);
    return;
  }

  const isJson = args.includes("--json");
  const isSarif = args.includes("--sarif");
  const isMarkdown = args.includes("--markdown");
  const outPath = argVal(args, "--out");
  if (args.includes("--demo")) {
    runDemo(isJson, isSarif, isMarkdown, outPath);
    return;
  }

  const flagsWithValues = new Set(["--min-score", "--ignore-rule", "--out"]);
  const targetDir = args.find((a, i) => !a.startsWith("-") && !flagsWithValues.has(args[i - 1] ?? "")) ?? ".";

  if (args.includes("--init-ci")) {
    const dest = path.resolve(targetDir, ".github", "workflows", "toolaudit.yml");
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, CI_TEMPLATE, "utf8");
    console.log(`Created ${path.relative(process.cwd(), dest)}`);
    return;
  }

  const minScoreRaw = argVal(args, "--min-score");
  const minScore = minScoreRaw && Number.isFinite(Number(minScoreRaw)) ? Number(minScoreRaw) : 80;

  const report = scanToolSource(targetDir, {
    includeTests: args.includes("--include-tests"),
    ignoreRules: parseIgnoreRules(args),
  });
  writeOrPrint(
    isSarif
      ? JSON.stringify(toSarif(report), null, 2)
      : isJson
        ? JSON.stringify(report, null, 2)
        : isMarkdown
          ? renderToolAuditMarkdown(report)
          : renderToolAudit(report),
    outPath
  );

  if (args.includes("--ci") && report.score < minScore) {
    process.exitCode = 1;
  }
}

main();
