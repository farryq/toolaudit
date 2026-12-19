import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { renderToolAuditMarkdown, scanToolSource } from "../src/index.js";

describe("toolaudit v0.2.0 — SSRF, unsafe deserialization, system-prompt interpolation & Markdown", () => {
  it("flags TA007, TA008, TA009 and renders Markdown PR table", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "toolaudit-v020-"));
    try {
      fs.writeFileSync(
        path.join(tmp, "py_tool.py"),
        "import pickle\ndef load_data(raw):\n    return pickle.loads(raw)\n",
        "utf8"
      );
      fs.writeFileSync(
        path.join(tmp, "web_tool.ts"),
        [
          "export async function run(args: { url: string; note: string }) {",
          "  const r = await fetch(args.url, { signal: AbortSignal.timeout(5000) });",
          "  const msg = { role: 'system', content: `You are helpful. ${args.note}` };",
          "  return { r, msg };",
          "}",
        ].join("\n"),
        "utf8"
      );

      const report = scanToolSource(tmp);
      expect(report.findings.some((f) => f.ruleId === "TA007-SSRF-DYNAMIC-URL")).toBe(true);
      expect(report.findings.some((f) => f.ruleId === "TA008-UNSAFE-DESERIALIZATION")).toBe(true);
      expect(report.findings.some((f) => f.ruleId === "TA009-SYSTEM-PROMPT-CONCAT")).toBe(true);

      const md = renderToolAuditMarkdown(report);
      expect(md).toContain("### 🔬 toolaudit Security Report");
      expect(md).toContain("TA008-UNSAFE-DESERIALIZATION");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
