#!/usr/bin/env node
// Pure-Node zero-commercial-dependency UI builder for OneSay Desktop (`ui/dist`).
//
// Invariants:
// - Zero external or commercial UI library imports (safe for standalone public repo export).
// - Zero inline `<script>` tags or `on*=` attributes (strictly compliant with `script-src 'self'` CSP).
// - Trilingual (`en`, `zh-CN`, `ja`) parity with zero retired zh-CN wording and zero legacy `.io` hosts.
// - Zero hardcoded regions, hosts, buckets, registries, or secrets.
// - Upstream check: emits static web assets consumed by stock Tauri v2 `frontendDist`; LiveKit untouched.
// - Region/Production readiness: ok (all runtime endpoints come from Rust IPC / multi-region catalog).

import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { APP_BUNDLE_ID, PRODUCT_NAME, SUPPORTED_LOCALES } from "../ui/contracts.mjs";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_DESKTOP_ROOT = resolve(SCRIPT_DIR, "..");

const RETIRED_ZH_TERM = String.fromCharCode(0x51c0, 0x5ba4);
const FORBIDDEN_ZH_HONORIFIC = String.fromCharCode(0x60a8);
const LEGACY_DOMAIN_PATTERN = new RegExp(
  `(?:^|[^a-z0-9-])${["onesay", "io"].join("\\.")}(?:$|[^a-z0-9-])`,
  "iu",
);
const COMMERCIAL_UI_REF_PATTERN = new RegExp(
  `${["@onesay", "ui"].join("\\/")}|${["packages", "ui"].join("\\/")}`,
  "iu",
);

const BRAND_ICON_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">' +
  '<path d="M 43.63 34.24 Q 42.26 18.95 65.05 16.20" fill="none" stroke-width="11" stroke-linecap="round" stroke="#1a5cff"/>' +
  '<path d="M 60.47 36.60 Q 73.02 27.77 86.80 46.13" fill="none" stroke-width="11" stroke-linecap="round" stroke="#1aa6a0"/>' +
  '<path d="M 66.83 52.37 Q 80.76 58.82 71.75 79.93" fill="none" stroke-width="11" stroke-linecap="round" stroke="#1a5cff"/>' +
  '<path d="M 56.37 65.76 Q 57.74 81.05 34.95 83.80" fill="none" stroke-width="11" stroke-linecap="round" stroke="#1aa6a0"/>' +
  '<path d="M 39.53 63.40 Q 26.98 72.23 13.20 53.87" fill="none" stroke-width="11" stroke-linecap="round" stroke="#1a5cff"/>' +
  '<path d="M 33.17 47.63 Q 19.24 41.18 28.25 20.07" fill="none" stroke-width="11" stroke-linecap="round" stroke="#1aa6a0"/>' +
  "</svg>\n";

const GENERATED_APP_CSS = `:root {
  color-scheme: light dark;
  --bg: #f6f8fb;
  --surface: #ffffff;
  --surface-subtle: #f1f5f9;
  --border: #e2e8f0;
  --text: #0f172a;
  --muted: #475569;
  --accent: #1a5cff;
  --accent-hover: #1449d6;
  --teal: #1aa6a0;
  --ok-bg: #ecfdf5;
  --ok-fg: #047857;
  --warn-bg: #fffbeb;
  --warn-fg: #b45309;
  --danger-bg: #fef2f2;
  --danger-fg: #b91c1c;
  --shadow: 0 1px 2px rgba(15, 23, 42, 0.05), 0 8px 24px rgba(15, 23, 42, 0.04);
}

@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0b1120;
    --surface: #111827;
    --surface-subtle: #1e293b;
    --border: #263244;
    --text: #f8fafc;
    --muted: #94a3b8;
    --accent: #4d7dff;
    --accent-hover: #3b6bf5;
    --teal: #2dd4bf;
    --ok-bg: #052e2b;
    --ok-fg: #5eead4;
    --warn-bg: #3b2606;
    --warn-fg: #fcd34d;
    --danger-bg: #3b0d14;
    --danger-fg: #fca5a5;
    --shadow: 0 1px 2px rgba(0, 0, 0, 0.35), 0 10px 28px rgba(0, 0, 0, 0.25);
  }
}

* {
  box-sizing: border-box;
}

html,
body {
  margin: 0;
  padding: 0;
  min-height: 100%;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Hiragino Kaku Gothic ProN", "Yu Gothic", sans-serif;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}

.shell {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
}

.topbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 14px 24px;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
}

.brand {
  display: flex;
  align-items: center;
  gap: 12px;
}

.brand-logo {
  display: block;
  border-radius: 8px;
}

.brand-title-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.brand-title {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  letter-spacing: -0.01em;
}

.brand-subtitle {
  margin: 2px 0 0;
  font-size: 12px;
  color: var(--muted);
}

.topbar-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.main-content {
  width: 100%;
  max-width: 1120px;
  margin: 0 auto;
  padding: 24px;
  display: flex;
  flex-direction: column;
  gap: 18px;
}

.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 20px;
  box-shadow: var(--shadow);
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.hero-card {
  border-top: 3px solid var(--accent);
}

.hero-header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}

.hero-title {
  margin: 0 0 4px;
  font-size: 20px;
  font-weight: 700;
}

.cards-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: 16px;
}

.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.card-head h3 {
  margin: 0;
  font-size: 15px;
  font-weight: 650;
}

.muted {
  margin: 0;
  color: var(--muted);
  font-size: 13px;
}

.small {
  font-size: 12px;
}

.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
  word-break: break-all;
}

.pill {
  display: inline-flex;
  align-items: center;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  white-space: nowrap;
}

.pill-accent {
  background: rgba(26, 92, 255, 0.12);
  color: var(--accent);
}

.pill-muted {
  background: var(--surface-subtle);
  color: var(--muted);
}

.pill-ok {
  background: var(--ok-bg);
  color: var(--ok-fg);
}

.pill-warn {
  background: var(--warn-bg);
  color: var(--warn-fg);
}

.pill-danger {
  background: var(--danger-bg);
  color: var(--danger-fg);
}

.segmented {
  display: inline-flex;
  padding: 2px;
  border-radius: 8px;
  background: var(--surface-subtle);
  border: 1px solid var(--border);
}

.seg-btn {
  border: 0;
  background: transparent;
  color: var(--muted);
  font-size: 12px;
  font-weight: 600;
  padding: 4px 9px;
  border-radius: 6px;
  cursor: pointer;
}

.seg-btn.active {
  background: var(--surface);
  color: var(--text);
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.08);
}

.region-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}

.field-label {
  font-size: 12px;
  font-weight: 600;
  color: var(--muted);
}

.region-pills {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.region-pill {
  border: 1px solid var(--border);
  background: var(--surface-subtle);
  color: var(--text);
  font-size: 12px;
  font-weight: 600;
  padding: 6px 12px;
  border-radius: 999px;
  cursor: pointer;
}

.region-pill.active {
  background: var(--accent);
  border-color: var(--accent);
  color: #ffffff;
}

.meta-grid {
  margin: 0;
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 10px;
  padding: 12px;
  border-radius: 10px;
  background: var(--surface-subtle);
}

.meta-grid.single-col {
  grid-template-columns: 1fr;
}

.meta-item dt,
.kv-row dt {
  font-size: 11px;
  font-weight: 600;
  color: var(--muted);
  margin-bottom: 2px;
}

.meta-item dd,
.kv-row dd {
  margin: 0;
}

.kv-row {
  margin: 0;
  display: grid;
  grid-template-columns: 1fr;
  gap: 10px;
  padding: 10px 12px;
  border-radius: 10px;
  background: var(--surface-subtle);
}

.kv-row .mono {
  word-break: normal;
  overflow-wrap: anywhere;
}

.btn {
  border: 1px solid transparent;
  border-radius: 9px;
  padding: 7px 14px;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
  transition: background-color 0.15s ease, opacity 0.15s ease;
}

.btn:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.btn-lg {
  padding: 10px 18px;
  font-size: 14px;
}

.btn-primary {
  background: var(--accent);
  color: #ffffff;
}

.btn-primary:hover:not(:disabled) {
  background: var(--accent-hover);
}

.btn-secondary {
  background: var(--surface-subtle);
  border-color: var(--border);
  color: var(--text);
}

.btn-ghost {
  background: transparent;
  border-color: var(--border);
  color: var(--text);
}

.btn-danger {
  background: var(--danger-fg);
  color: #ffffff;
}

.btn-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.stack {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.stack-sm {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.subcard,
.approval-item,
.empty-box {
  padding: 12px;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: var(--surface-subtle);
}

.empty-box {
  font-size: 13px;
  color: var(--muted);
}

.approval-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 6px;
}

.approval-summary {
  margin: 0 0 4px;
  font-size: 13px;
  font-weight: 600;
}

.checkbox-row {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  line-height: 1.45;
  cursor: pointer;
}

.checkbox-row input[type="checkbox"] {
  margin: 3px 0 0;
  flex-shrink: 0;
}

.banner {
  padding: 10px 14px;
  border-radius: 10px;
  font-size: 13px;
  font-weight: 500;
  border: 1px solid var(--border);
}

.banner-info {
  background: rgba(26, 92, 255, 0.08);
  color: var(--text);
}

.banner-success {
  background: var(--ok-bg);
  color: var(--ok-fg);
}

.banner-danger {
  background: var(--danger-bg);
  color: var(--danger-fg);
}
`;

/**
 * Generates the deterministic map of relative file paths -> UTF-8 contents for `ui/dist`.
 */
export function compileDesktopUiAssets({ desktopRoot = DEFAULT_DESKTOP_ROOT } = {}) {
  const errors = [];
  const uiDir = join(desktopRoot, "ui");
  const tauriConfPath = join(desktopRoot, "src-tauri", "tauri.conf.json");
  const indexTemplatePath = join(uiDir, "index.html");
  const appScriptPath = join(uiDir, "app.mjs");
  const contractsPath = join(uiDir, "contracts.mjs");
  const regionsTemplatePath = join(desktopRoot, "config", "regions.template.json");

  for (const required of [tauriConfPath, indexTemplatePath, appScriptPath, contractsPath, regionsTemplatePath]) {
    if (!existsSync(required)) {
      errors.push(`missing required UI build input: ${required}`);
    }
  }
  if (errors.length > 0) {
    return { ok: false, errors, files: new Map() };
  }

  const tauriConf = JSON.parse(readFileSync(tauriConfPath, "utf8"));
  const indexTemplate = readFileSync(indexTemplatePath, "utf8");
  const appSource = readFileSync(appScriptPath, "utf8");
  const contractsSource = readFileSync(contractsPath, "utf8");
  const regionsTemplate = readFileSync(regionsTemplatePath, "utf8");

  const i18nCatalogs = {};
  for (const locale of SUPPORTED_LOCALES) {
    const localePath = join(uiDir, "i18n", `${locale}.json`);
    if (!existsSync(localePath)) {
      errors.push(`missing locale catalog: ${localePath}`);
      continue;
    }
    const raw = readFileSync(localePath, "utf8");
    if (raw.includes(RETIRED_ZH_TERM)) {
      errors.push(`ui/i18n/${locale}.json contains retired zh-CN wording`);
    }
    if (locale === "zh-CN" && raw.includes(FORBIDDEN_ZH_HONORIFIC)) {
      errors.push("ui/i18n/zh-CN.json contains disallowed second-person honorific");
    }
    if (LEGACY_DOMAIN_PATTERN.test(raw)) {
      errors.push(`ui/i18n/${locale}.json contains forbidden legacy domain`);
    }
    i18nCatalogs[locale] = JSON.parse(raw);
  }

  if (i18nCatalogs.en) {
    const enKeys = Object.keys(i18nCatalogs.en).sort();
    for (const locale of SUPPORTED_LOCALES) {
      if (!i18nCatalogs[locale]) continue;
      const keys = Object.keys(i18nCatalogs[locale]).sort();
      if (JSON.stringify(keys) !== JSON.stringify(enKeys)) {
        errors.push(`ui/i18n/${locale}.json keys diverge from en.json`);
      }
    }
  }

  // Build strict CSP-safe index.html from tracked ui/index.html template (zero inline scripts).
  let builtHtml = indexTemplate;
  if (!builtHtml.includes("</head>") || !builtHtml.includes("</body>")) {
    errors.push("ui/index.html must include </head> and </body> tags");
  } else {
    builtHtml = builtHtml
      .replace(
        "</head>",
        '    <link rel="icon" type="image/svg+xml" href="./brand-icon.svg" />\n' +
          '    <link rel="stylesheet" href="./app.css" />\n' +
          "  </head>",
      )
      .replace(
        "</body>",
        '    <script type="module" src="./app.mjs"></script>\n  </body>',
      );
    if (!builtHtml.endsWith("\n")) builtHtml += "\n";
  }

  const buildMeta = {
    productName: String(tauriConf.productName || PRODUCT_NAME),
    bundleId: String(tauriConf.identifier || APP_BUNDLE_ID),
    version: String(tauriConf.version || "0.1.0"),
  };

  const files = new Map([
    ["index.html", builtHtml],
    ["app.css", GENERATED_APP_CSS],
    ["app.mjs", appSource.endsWith("\n") ? appSource : `${appSource}\n`],
    ["contracts.mjs", contractsSource.endsWith("\n") ? contractsSource : `${contractsSource}\n`],
    ["i18n.json", `${JSON.stringify(i18nCatalogs, null, 2)}\n`],
    ["brand-icon.svg", BRAND_ICON_SVG],
    ["regions.fallback.json", regionsTemplate.endsWith("\n") ? regionsTemplate : `${regionsTemplate}\n`],
    ["build-meta.json", `${JSON.stringify(buildMeta, null, 2)}\n`],
  ]);

  for (const [relPath, content] of files) {
    if (COMMERCIAL_UI_REF_PATTERN.test(content)) {
      errors.push(`dist/${relPath} contains forbidden commercial UI library reference`);
    }
    if (LEGACY_DOMAIN_PATTERN.test(content)) {
      errors.push(`dist/${relPath} contains forbidden legacy domain reference`);
    }
    if (content.includes(RETIRED_ZH_TERM)) {
      errors.push(`dist/${relPath} contains retired zh-CN wording`);
    }
    if (relPath.endsWith(".html")) {
      const scriptTags = [...content.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/giu)];
      for (const [, attrs, body] of scriptTags) {
        if (!/\bsrc\s*=\s*["']\.\/[^"']+["']/iu.test(attrs) || body.trim().length > 0) {
          errors.push(`dist/${relPath} contains inline or external <script> violating script-src 'self' CSP`);
        }
      }
      if (/\son[a-z]+\s*=/iu.test(content)) {
        errors.push(`dist/${relPath} contains inline HTML event handler violating script-src 'self' CSP`);
      }
      if (/<style\b/iu.test(content) || /\sstyle\s*=/iu.test(content)) {
        errors.push(`dist/${relPath} contains inline <style> or style= attribute violating style-src 'self' CSP`);
      }
    }
  }

  return { ok: errors.length === 0, errors, files };
}

/**
 * Verifies an existing `ui/dist` directory against strict CSP, zero-commercial-UI, and parity rules.
 */
export function verifyBuiltDesktopUi({ desktopRoot = DEFAULT_DESKTOP_ROOT, outDir = null } = {}) {
  const targetDir = outDir ? resolve(outDir) : join(desktopRoot, "ui", "dist");
  const compiled = compileDesktopUiAssets({ desktopRoot });
  const errors = [...compiled.errors];

  if (!existsSync(targetDir)) {
    errors.push(`built UI directory does not exist: ${targetDir}`);
    return { ok: false, outDir: targetDir, errors };
  }

  const actualFiles = new Set();
  for (const entry of readdirSync(targetDir)) {
    const full = join(targetDir, entry);
    if (statSync(full).isFile()) actualFiles.add(entry);
  }

  for (const [relPath, expectedContent] of compiled.files) {
    const full = join(targetDir, relPath);
    if (!existsSync(full)) {
      errors.push(`missing built UI asset: ${relPath}`);
      continue;
    }
    const actual = readFileSync(full, "utf8");
    if (actual !== expectedContent) {
      errors.push(`built UI asset drift detected in ${relPath}; re-run node scripts/build-ui.mjs`);
    }
  }

  for (const file of actualFiles) {
    if (!compiled.files.has(file)) {
      errors.push(`unexpected extraneous file in built UI directory: ${file}`);
    }
  }

  return { ok: errors.length === 0, outDir: targetDir, files: [...compiled.files.keys()], errors };
}

/**
 * Emits the clean zero-commercial-dependency `ui/dist` bundle.
 */
export function buildDesktopUi({ desktopRoot = DEFAULT_DESKTOP_ROOT, outDir = null } = {}) {
  const targetDir = outDir ? resolve(outDir) : join(desktopRoot, "ui", "dist");
  const compiled = compileDesktopUiAssets({ desktopRoot });
  if (!compiled.ok) {
    return { ok: false, outDir: targetDir, files: [], errors: compiled.errors };
  }

  rmSync(targetDir, { recursive: true, force: true });
  mkdirSync(targetDir, { recursive: true });
  for (const [relPath, content] of compiled.files) {
    writeFileSync(join(targetDir, relPath), content, "utf8");
  }

  return verifyBuiltDesktopUi({ desktopRoot, outDir: targetDir });
}

function parseCliArgs(argv) {
  const opts = { check: false, requireDist: false, outDir: null, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--check") opts.check = true;
    else if (arg === "--require-dist") opts.requireDist = true;
    else if (arg === "--out") {
      const next = argv[i + 1];
      if (!next || next.startsWith("-")) throw new Error("--out requires a directory path");
      opts.outDir = next;
      i += 1;
    } else if (arg === "--help" || arg === "-h") opts.help = true;
    else throw new Error(`unknown argument: ${arg}`);
  }
  return opts;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  let opts;
  try {
    opts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`OneSay Desktop UI builder CLI error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
  if (opts.help) {
    console.log(
      [
        "Usage: node scripts/build-ui.mjs [options]",
        "",
        "Options:",
        "  --check          Validate UI sources (and existing dist if present) without writing",
        "  --require-dist   With --check, fail if ui/dist does not exist",
        "  --out <dir>      Output directory (defaults to ui/dist)",
      ].join("\n"),
    );
    process.exit(0);
  }

  const targetDir = opts.outDir ? resolve(opts.outDir) : join(DEFAULT_DESKTOP_ROOT, "ui", "dist");
  if (opts.check) {
    const compiled = compileDesktopUiAssets({ desktopRoot: DEFAULT_DESKTOP_ROOT });
    if (!compiled.ok) {
      console.error(`OneSay Desktop UI check FAIL:\n- ${compiled.errors.join("\n- ")}`);
      process.exit(1);
    }
    if (existsSync(targetDir) || opts.requireDist) {
      const verified = verifyBuiltDesktopUi({ desktopRoot: DEFAULT_DESKTOP_ROOT, outDir: targetDir });
      if (!verified.ok) {
        console.error(`OneSay Desktop UI dist check FAIL:\n- ${verified.errors.join("\n- ")}`);
        process.exit(1);
      }
      console.log(`OneSay Desktop UI check PASS (${verified.files.length} verified assets in ${verified.outDir})`);
    } else {
      console.log(`OneSay Desktop UI source check PASS (${compiled.files.size} deterministic assets ready to emit)`);
    }
    process.exit(0);
  }

  const result = buildDesktopUi({ desktopRoot: DEFAULT_DESKTOP_ROOT, outDir: targetDir });
  if (!result.ok) {
    console.error(`OneSay Desktop UI build FAIL:\n- ${result.errors.join("\n- ")}`);
    process.exit(1);
  }
  console.log(`OneSay Desktop UI build PASS (${result.files.length} zero-commercial-dep assets -> ${result.outDir})`);
}
