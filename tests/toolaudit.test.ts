import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { scanToolSource, toSarif } from "../src/index.js";

describe("toolaudit v0.1.0", () => {
  it("catches shell exec, eval, unsafe fs path, fetch without timeout & SQL interpolation and emits SARIF 2.1.0", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "toolaudit-test-"));
    try {
      fs.writeFileSync(
        path.join(tmp, "handler.ts"),
        [
          "export function bad(args: any) {",
          "  execSync(args.cmd);",
          "  eval(args.expr);",
          '  fs.readFileSync(args.path, "utf8");',
          "  fetch(args.url);",
          '  const sql = `SELECT * FROM users WHERE id = ${args.id}`;',
          "  return sql;",
          "}",
        ].join("\n"),
        "utf8"
      );

      const report = scanToolSource(tmp);
      expect(report.findings.some((f) => f.ruleId === "TA001-SHELL-EXEC")).toBe(true);
      expect(report.findings.some((f) => f.ruleId === "TA002-DYNAMIC-EVAL")).toBe(true);
      expect(report.findings.some((f) => f.ruleId === "TA003-UNSAFE-FS-PATH")).toBe(true);
      expect(report.findings.some((f) => f.ruleId === "TA004-FETCH-NO-TIMEOUT")).toBe(true);
      expect(report.findings.some((f) => f.ruleId === "TA006-SQL-INTERPOLATION")).toBe(true);

      const sarif = toSarif(report);
      expect(sarif.version).toBe("2.1.0");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
