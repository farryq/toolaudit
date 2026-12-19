import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { scanToolSource } from "../src/scanner.js";

describe("toolaudit v0.3.0 ignoreRules", () => {
  it("suppresses matching rule IDs by prefix or full ID", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "toolaudit-v030-"));
    try {
      fs.writeFileSync(path.join(dir, "tool.ts"), "export const run = (u: string) => fetch(u);\n", "utf8");
      const full = scanToolSource(dir);
      expect(full.findings.some((f) => f.ruleId === "TA004-FETCH-NO-TIMEOUT")).toBe(true);

      const suppressed = scanToolSource(dir, { ignoreRules: ["TA004"] });
      expect(suppressed.findings.some((f) => f.ruleId === "TA004-FETCH-NO-TIMEOUT")).toBe(false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
