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

function runDemo(isJson: boolean, isSarif: boolean, isMarkdown = false): void {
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
    console.log(
      isSarif
        ? JSON.stringify(toSarif(report), null, 2)
        : isJson
          ? JSON.stringify(report, null, 2)
          : isMarkdown
            ? renderToolAuditMarkdown(report)
            : renderToolAudit(report)
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function main(): void {
  const args = process.argv.slice(2);
  if (args.includes("-h") || args.includes("--help")) {
    console.log(`toolaudit v0.2.0 — Static security analyzer for AI Agent tool handlers & MCP servers

Usage:
  toolaudit [dir] [--include-tests] [--min-score 80] [--ci] [--sarif] [--markdown] [--json]
  toolaudit --init-ci [dir]
  toolaudit --demo [--sarif] [--markdown] [--json]`);
    return;
  }

  const isJson = args.includes("--json");
  const isSarif = args.includes("--sarif");
  const isMarkdown = args.includes("--markdown");
  if (args.includes("--demo")) {
    runDemo(isJson, isSarif, isMarkdown);
    return;
  }

  const flagsWithValues = new Set(["--min-score"]);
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

  const report = scanToolSource(targetDir, { includeTests: args.includes("--include-tests") });
  console.log(
    isSarif
      ? JSON.stringify(toSarif(report), null, 2)
      : isJson
        ? JSON.stringify(report, null, 2)
        : isMarkdown
          ? renderToolAuditMarkdown(report)
          : renderToolAudit(report)
  );

  if (args.includes("--ci") && report.score < minScore) {
    process.exitCode = 1;
  }
}

main();
