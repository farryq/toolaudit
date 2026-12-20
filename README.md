# toolaudit

[![npm version](https://img.shields.io/npm/v/@farryq/toolaudit.svg)](https://www.npmjs.com/package/@farryq/toolaudit)
[![CI](https://github.com/farryq/toolaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/farryq/toolaudit/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency **static security analyzer for AI Agent tool handlers & MCP server source code** (TypeScript, JavaScript, Python) — catches shell injection (`execSync`/`os.system`/`shell=True`), `eval`/`new Function`, unsafe file path traversal, missing `fetch()` timeouts, hardcoded API keys & SQL interpolation with **SARIF 2.1.0** output.

## Quick Start

```bash
# Audit MCP server or tool handler source code in 1 second
npx @farryq/toolaudit . --ci --min-score 80

# Export SARIF 2.1.0, Markdown PR table, or scaffold GitHub Actions CI
npx @farryq/toolaudit . --sarif
npx @farryq/toolaudit . --markdown
npx @farryq/toolaudit --init-ci

# Run built-in demo
npx @farryq/toolaudit --demo
```

## GitHub Actions

```yaml
- uses: farryq/toolaudit@v0.4.0
  with:
    directory: .
    min-score: "80"
    markdown-summary: "true"
```

## License

MIT © farryq
