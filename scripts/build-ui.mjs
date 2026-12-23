#!/usr/bin/env node
// Deterministic zero-commercial-dependency UI builder for OneSay Desktop (`ui/dist`).
//
// Modes:
// - TSX source mode (when `ui/main.tsx` and `ui/tsconfig.json` are present): compiles the single
//   React + MIT shadcn/ui + Radix UI TypeScript source tree with the installed Webpack 5 +
//   TypeScript + Tailwind CSS v4 toolchain into strict-CSP `ui/dist/{app.js,app.css,...}`.
// - Standalone export mode (when `ui/main.tsx` is absent and pre-bundled `ui/app.js` + `ui/app.css`
//   exist): assembles and validates `ui/dist/` with zero Node package dependencies.
//
// Invariants:
// - Zero commercial/proprietary UI library code or references in emitted `ui/dist` assets.
// - Zero inline `<script>` tags, `on*=` attributes, `<style>` tags, `style=` attributes, `eval`,
//   or `new Function` calls (strictly compliant with `script-src 'self'; style-src 'self'` CSP).
// - Trilingual (`en`, `zh-CN`, `ja`) parity with zero retired zh-CN wording and zero legacy `.io` hosts.
// - Zero hardcoded regions, hosts, buckets, registries, or secrets.
// - Upstream check: emits static web assets consumed by stock Tauri v2 `frontendDist`; LiveKit untouched.
// - Region/Production readiness: ok (all runtime endpoints come from Rust IPC / multi-region catalog).

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { APP_BUNDLE_ID, PRODUCT_NAME, SUPPORTED_LOCALES } from "../ui/contracts.mjs";

const SCRIPT_PATH = fileURLToPath(import.meta.url);
const SCRIPT_DIR = dirname(SCRIPT_PATH);
export const DEFAULT_DESKTOP_ROOT = resolve(SCRIPT_DIR, "..");

const RETIRED_ZH_TERM = String.fromCharCode(0x51c0, 0x5ba4);
const FORBIDDEN_ZH_HONORIFIC = String.fromCharCode(0x60a8);
const LEGACY_DOMAIN_PATTERN = new RegExp(
  `(?:^|[^a-z0-9-])${["onesay", "io"].join("\\.")}(?:$|[^a-z0-9-])`,
  "iu",
);
const COMMERCIAL_UI_REF_PATTERN = new RegExp(
  [
    ["@onesay", "ui"].join("\\/"),
    ["packages", "ui"].join("\\/"),
    ["Shadcn", "blocks"].join(""),
    ["Board", "UI"].join(""),
    ["be", "UI"].join(""),
    ["chat", "cn"].join(""),
  ].join("|"),
  "iu",
);
const UNSAFE_EVAL_PATTERN = /\beval\s*\(|\bnew\s+Function\s*\(/u;
const LEGACY_STYLE_SINGLETON_PATTERN = /\bmakeStyleTag\b|\bgetNonce\b/u;
const INLINE_STYLE_JSX_PATTERN =
  /data-radix-select-viewport|["']style["']\s*,\s*\{[^}]{0,120}\bdangerouslySetInnerHTML\b/u;

const BRAND_ICON_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">' +
  '<path d="M 43.63 34.24 Q 42.26 18.95 65.05 16.20" fill="none" stroke-width="11" stroke-linecap="round" stroke="#1a5cff"/>' +
  '<path d="M 60.47 36.60 Q 73.02 27.77 86.80 46.13" fill="none" stroke-width="11" stroke-linecap="round" stroke="#1aa6a0"/>' +
  '<path d="M 66.83 52.37 Q 80.76 58.82 71.75 79.93" fill="none" stroke-width="11" stroke-linecap="round" stroke="#1a5cff"/>' +
  '<path d="M 56.37 65.76 Q 57.74 81.05 34.95 83.80" fill="none" stroke-width="11" stroke-linecap="round" stroke="#1aa6a0"/>' +
  '<path d="M 39.53 63.40 Q 26.98 72.23 13.20 53.87" fill="none" stroke-width="11" stroke-linecap="round" stroke="#1a5cff"/>' +
  '<path d="M 33.17 47.63 Q 19.24 41.18 28.25 20.07" fill="none" stroke-width="11" stroke-linecap="round" stroke="#1aa6a0"/>' +
  "</svg>\n";

const BUNDLE_LICENSE_BANNER =
  "/* OneSay Desktop UI Bundle (Apache-2.0; bundles MIT/Apache-2.0/ISC dependencies) */\n";

// Sleek thin rounded pill scrollbar matching workspace light/dark tokens under strict CSP.
const SLEEK_SCROLLBAR_CSS = `:root {
  --scrollbar-thumb: oklch(0 0 0 / 0.14);
  --scrollbar-thumb-hover: oklch(0 0 0 / 0.2);
}

@media (prefers-color-scheme: dark) {
  :root {
    --scrollbar-thumb: oklch(1 0 0 / 0.16);
    --scrollbar-thumb-hover: oklch(1 0 0 / 0.24);
  }
}

html,
body,
* {
  scrollbar-width: thin;
  scrollbar-color: var(--scrollbar-thumb) transparent;
}

*:hover {
  scrollbar-color: var(--scrollbar-thumb-hover) transparent;
}

*::-webkit-scrollbar {
  width: 10px;
  height: 10px;
}

*::-webkit-scrollbar-track,
*::-webkit-scrollbar-corner {
  background: transparent;
}

*::-webkit-scrollbar-thumb {
  background-color: var(--scrollbar-thumb);
  background-clip: content-box;
  border: 3px solid transparent;
  border-radius: 9999px;
}

*::-webkit-scrollbar-thumb:hover {
  background-color: var(--scrollbar-thumb-hover);
}

@media (forced-colors: active) {
  html,
  body,
  *,
  *:hover {
    scrollbar-color: auto;
  }
}
`;

// Semantic OneSay light/dark theme tokens mapped onto Tailwind v4 + shadcn/ui variables.
const DESKTOP_THEME_TAILWIND_INPUT = `@import "tailwindcss";

@custom-variant dark (&:where(.dark, .dark *, [data-theme="dark"], [data-theme="dark"] *));

:root {
  color-scheme: light dark;
  --os-page: #f6f8fa;
  --os-surface: #ffffff;
  --os-surface-2: #f1f5f9;
  --os-fg: #131415;
  --os-fg-2: #475569;
  --os-line: #e2e8f0;
  --os-line-strong: #cbd5e1;
  --os-brand: #2420c5;
  --os-brand-hover: #1d1aa6;
  --os-on-brand: #ffffff;
  --os-brand-soft: #eeedff;
  --os-brand-soft-text: #2420c5;
  --os-focus: #2420c5;
  --os-danger: #b91c1c;
  --os-success: #166534;
  --os-font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Hiragino Kaku Gothic ProN", "Yu Gothic", sans-serif;
  --os-font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --background: var(--os-page);
  --foreground: var(--os-fg);
  --card: var(--os-surface);
  --card-foreground: var(--os-fg);
  --popover: var(--os-surface);
  --popover-foreground: var(--os-fg);
  --primary: var(--os-brand);
  --primary-foreground: var(--os-on-brand);
  --secondary: var(--os-brand-soft);
  --secondary-foreground: var(--os-brand-soft-text);
  --muted: var(--os-surface-2);
  --muted-foreground: var(--os-fg-2);
  --accent: var(--os-brand-soft);
  --accent-foreground: var(--os-brand-soft-text);
  --destructive: var(--os-danger);
  --border: var(--os-line);
  --input: var(--os-line-strong);
  --ring: var(--os-focus);
  --radius-sm: 0.375rem;
  --radius-md: 0.5rem;
  --radius-lg: 0.75rem;
  --radius-xl: 1rem;
  --radius-4xl: 9999px;
}

@media (prefers-color-scheme: dark) {
  :root {
    --os-page: #0b1120;
    --os-surface: #111827;
    --os-surface-2: #1e293b;
    --os-fg: #f8fafc;
    --os-fg-2: #94a3b8;
    --os-line: #263244;
    --os-line-strong: #334155;
    --os-brand: #5f59f0;
    --os-brand-hover: #5650eb;
    --os-on-brand: #ffffff;
    --os-brand-soft: #1f1c5c;
    --os-brand-soft-text: #bab5ff;
    --os-focus: #bab5ff;
    --os-danger: #f87171;
    --os-success: #5eead4;
  }
}

:root.dark,
:root[data-theme="dark"] {
  color-scheme: dark;
  --os-page: #0b1120;
  --os-surface: #111827;
  --os-surface-2: #1e293b;
  --os-fg: #f8fafc;
  --os-fg-2: #94a3b8;
  --os-line: #263244;
  --os-line-strong: #334155;
  --os-brand: #5f59f0;
  --os-brand-hover: #5650eb;
  --os-on-brand: #ffffff;
  --os-brand-soft: #1f1c5c;
  --os-brand-soft-text: #bab5ff;
  --os-focus: #bab5ff;
  --os-danger: #f87171;
  --os-success: #5eead4;
}

@theme inline {
  --color-background: var(--background);
  --color-foreground: var(--foreground);
  --color-card: var(--card);
  --color-card-foreground: var(--card-foreground);
  --color-popover: var(--popover);
  --color-popover-foreground: var(--popover-foreground);
  --color-primary: var(--primary);
  --color-primary-foreground: var(--primary-foreground);
  --color-secondary: var(--secondary);
  --color-secondary-foreground: var(--secondary-foreground);
  --color-muted: var(--muted);
  --color-muted-foreground: var(--muted-foreground);
  --color-accent: var(--accent);
  --color-accent-foreground: var(--accent-foreground);
  --color-destructive: var(--destructive);
  --color-border: var(--border);
  --color-input: var(--input);
  --color-ring: var(--ring);
  --radius-sm: var(--radius-sm);
  --radius-md: var(--radius-md);
  --radius-lg: var(--radius-lg);
  --radius-xl: var(--radius-xl);
  --radius-4xl: var(--radius-4xl);
  --font-sans: var(--os-font-sans);
  --font-mono: var(--os-font-mono);
}

@layer base {
  html,
  body {
    margin: 0;
    padding: 0;
    min-height: 100%;
    background: var(--background);
    color: var(--foreground);
    font-family: var(--os-font-sans);
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }

  /* DR-17 (desktop-vendoring r1): zh-CN and ja catalogs type no space between CJK and Latin text; the gap is drawn
     (docs/web/i18n/ZH_CN_STYLE_GUIDE.md, JA_STYLE_GUIDE.md), as the website and the Portal draw it. main.tsx sets <html lang>. */
  :root:lang(zh-CN),
  :root:lang(ja) {
    line-break: strict;
    text-autospace: normal;
  }

  button:not(:disabled),
  [role="button"]:not([aria-disabled="true"]),
  [role="radio"]:not(:disabled),
  [role="checkbox"]:not(:disabled),
  [role="switch"]:not(:disabled) {
    cursor: pointer;
  }
}
`;

// Process-local compilation cache keyed by deterministic input content digest.
const TSX_BUNDLE_CACHE = new Map();

// DR-222 r2: the license notices of the npm packages the UI bundle contains, generated by license-webpack-plugin (a root
// devDependency) from the modules webpack actually bundles and the packages' own license files. Committed at
// NPM_NOTICES_PATH (the installer bundles it, the public export ships it); a TSX build fails when the committed file differs,
// and `--write-notices` regenerates it.
export const NPM_NOTICES_PATH = "licenses/npm-dependencies.txt";
const NPM_NOTICES_ASSET = "npm-dependencies.txt";
// The licenses the bundled packages may carry (the policy of LICENSE-THIRD-PARTY.md: permissive licenses only).
const ACCEPTED_NPM_LICENSES = new Set(["0BSD", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MIT", "MIT-0"]);

// Packages that publish no license file: their own repository's LICENSE, byte for byte (the git blob named here). Checked by
// tests/specs/agent-desktop-third-party-licenses.test.mjs.
export const NPM_LICENSE_TEXT_OVERRIDES = Object.freeze({
  // react-remove-scroll-bar 2.3.8 ships no LICENSE file (package.json "license": "MIT"); github.com/theKashey/react-remove-scroll-bar
  // LICENSE, blob 7c08c3990396ecefd90f99ff5d9a34f26f5b5616.
  "react-remove-scroll-bar": "scripts/license-text-overrides/react-remove-scroll-bar.txt",
});
// OneSay's own workspace packages are not third parties.
const isOneSayPackage = (name) => name.startsWith("@onesay/");

const byName = (a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);

function repositoryUrl(packageJson) {
  const repo = packageJson?.repository;
  const url = typeof repo === "string" ? repo : repo?.url;
  return typeof url === "string" && url.length > 0 ? url : null;
}

/** license-webpack-plugin's renderLicenses: the notices text, deterministic (packages by name, LF line ends). */
export function renderNpmNotices(modules) {
  const rows = modules
    .map((m) => ({
      name: m.name,
      license: m.licenseId ?? "UNKNOWN",
      repository: repositoryUrl(m.packageJson),
      text: String(m.licenseText ?? "").replaceAll("\r\n", "\n").trimEnd(),
    }))
    .sort(byName);
  const counts = new Map();
  for (const row of rows) counts.set(row.license, (counts.get(row.license) ?? 0) + 1);
  const lines = [
    "OneSay Desktop - third-party license notices: npm packages",
    "",
    "The OneSay Desktop interface bundles the npm packages listed below, each under the license shown with it.",
    "Generated by license-webpack-plugin from the modules the UI build bundles (scripts/build-ui.mjs --write-notices);",
    "do not edit by hand. Each package's source code is available at the npm address given with it.",
    "",
    "Overview:",
    ...[...counts].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([id, n]) => `  ${id}: ${n} package(s)`),
  ];
  for (const row of rows) {
    lines.push(
      "",
      "=".repeat(80),
      `${row.name} (${row.license})  https://www.npmjs.com/package/${row.name}`,
      ...(row.repository ? [`Repository: ${row.repository}`] : []),
      "",
      row.text,
    );
  }
  lines.push("");
  return lines.join("\n");
}

function readTsconfigAliasInfo(uiDir) {
  const tsconfigPath = join(uiDir, "tsconfig.json");
  if (!existsSync(tsconfigPath)) return null;
  const tsconfig = JSON.parse(readFileSync(tsconfigPath, "utf8"));
  const paths = tsconfig?.compilerOptions?.paths ?? {};
  const webpackAliases = {};
  // Other `@onesay/<name>/*` source directories the UI imports (for example the shared redaction rules in
  // `apps/agent-workspace/src/security`); bundled like the shared UI source root, and hashed into the bundle cache key.
  const sharedSourceDirs = [];
  let sharedUiSrcRoot = null;

  for (const [pattern, targets] of Object.entries(paths)) {
    if (!Array.isArray(targets) || targets.length === 0) continue;
    const firstTarget = String(targets[0]);
    if (pattern.endsWith("/*") && firstTarget.endsWith("/*")) {
      const aliasKey = pattern.slice(0, -2);
      const relDir = firstTarget.slice(0, -2);
      let resolvedDir = resolve(uiDir, relDir);
      if (!existsSync(resolvedDir)) {
        resolvedDir = resolve(join(DEFAULT_DESKTOP_ROOT, "ui"), relDir);
      }
      if (!existsSync(resolvedDir)) continue;
      if (resolvedDir.endsWith(join("src")) || existsSync(join(resolvedDir, "shadcn", "ui"))) {
        sharedUiSrcRoot = resolvedDir;
        webpackAliases[aliasKey] = resolvedDir;
      } else if (aliasKey.startsWith("@onesay/")) {
        sharedSourceDirs.push(resolvedDir);
        webpackAliases[aliasKey] = resolvedDir;
      }
    }
  }

  if (!sharedUiSrcRoot) return null;
  const sharedUiPkgDir = dirname(sharedUiSrcRoot);
  return { sharedUiSrcRoot, sharedUiPkgDir, sharedSourceDirs, webpackAliases };
}

function collectSourceDigest(uiDir, sharedUiSrcRoot, sharedSourceDirs = []) {
  const hash = createHash("sha256");
  const hashFile = (filePath) => {
    hash.update(filePath);
    hash.update("\0");
    hash.update(readFileSync(filePath));
    hash.update("\0");
  };
  const walk = (dir) => {
    if (!existsSync(dir)) return;
    for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
    )) {
      if (entry.name === "dist" || entry.name === "node_modules") continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) hashFile(full);
    }
  };
  walk(uiDir);
  if (sharedUiSrcRoot) {
    walk(join(sharedUiSrcRoot, "shadcn", "ui"));
    const styleSingleton = join(sharedUiSrcRoot, "onesay", "style-singleton-cssom.ts");
    if (existsSync(styleSingleton)) hashFile(styleSingleton);
  }
  for (const dir of sharedSourceDirs) walk(dir);
  hashFile(SCRIPT_PATH);
  return hash.digest("hex");
}

function stripCssBlockComments(css) {
  return css
    .replace(/\/\*[\s\S]*?\*\//gu, "")
    .replaceAll("\r\n", "\n")
    .replace(/\n{3,}/gu, "\n\n")
    .trim();
}

async function runInternalTsxBundler(desktopRoot) {
  const uiDir = join(desktopRoot, "ui");
  const entryPath = join(uiDir, "main.tsx");
  const aliasInfo = readTsconfigAliasInfo(uiDir);
  if (!aliasInfo) {
    throw new Error(`unable to resolve UI package alias root from ${join(uiDir, "tsconfig.json")}`);
  }

  const { sharedUiSrcRoot, sharedUiPkgDir, webpackAliases } = aliasInfo;
  const uiPkgReq = createRequire(join(sharedUiPkgDir, "package.json"));
  const webpackPath = uiPkgReq.resolve("next/dist/compiled/webpack/bundle5.js");
  const terser = uiPkgReq("next/dist/compiled/terser");
  const typescriptPath = uiPkgReq.resolve("typescript");
  const twPostcssPath = uiPkgReq.resolve("@tailwindcss/postcss");
  const twPostcssReq = createRequire(twPostcssPath);
  const twNodeMod = twPostcssReq("@tailwindcss/node");
  const twOxideMod = twPostcssReq("@tailwindcss/oxide");
  const { webpack } = uiPkgReq(webpackPath)();

  const uiNodeModules = join(sharedUiPkgDir, "node_modules");
  const workspaceRoot = dirname(dirname(sharedUiPkgDir));
  const { LicenseWebpackPlugin } = createRequire(join(workspaceRoot, "package.json"))("license-webpack-plugin");
  const licenseProblems = [];
  const rootNodeModules = join(workspaceRoot, "node_modules");
  const styleSingletonCssom = join(sharedUiSrcRoot, "onesay", "style-singleton-cssom.ts");

  // 1. Compile Tailwind CSS v4 across desktop TSX sources + only imported MIT shadcn primitives.
  const shadcnUiDir = join(sharedUiSrcRoot, "shadcn", "ui");
  const importedShadcn = new Set();
  const pendingShadcn = [];
  const collectShadcnImports = (sourceText) => {
    for (const match of sourceText.matchAll(/\/shadcn\/ui\/([a-z0-9-]+)(?:\.tsx)?["']/gu)) {
      const name = `${match[1]}.tsx`;
      if (!importedShadcn.has(name) && existsSync(join(shadcnUiDir, name))) {
        importedShadcn.add(name);
        pendingShadcn.push(name);
      }
    }
  };
  const scanUiTree = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === "dist" || entry.name === "node_modules") continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) scanUiTree(full);
      else if (entry.isFile() && /\.(?:tsx|ts)$/u.test(entry.name)) {
        collectShadcnImports(readFileSync(full, "utf8"));
      }
    }
  };
  scanUiTree(uiDir);
  while (pendingShadcn.length > 0) {
    const file = pendingShadcn.pop();
    collectShadcnImports(readFileSync(join(shadcnUiDir, file), "utf8"));
  }
  const scannerSources = [
    { base: uiDir, pattern: "**/*.tsx", negated: false },
    ...[...importedShadcn].sort().map((file) => ({ base: shadcnUiDir, pattern: file, negated: false })),
  ];
  const scanner = new twOxideMod.Scanner({ sources: scannerSources });
  const candidates = scanner.scan();

  const twCompiler = await twNodeMod.compile(DESKTOP_THEME_TAILWIND_INPUT, {
    base: sharedUiPkgDir,
    onDependency: () => {},
  });
  const compiledTwCss = stripCssBlockComments(twCompiler.build(candidates));
  const appCss = `${compiledTwCss}\n\n${SLEEK_SCROLLBAR_CSS}`;

  // 2. Bundle TSX + MIT React/Radix/shadcn dependencies with Webpack 5 in strict CSP production mode.
  const workDir = mkdtempSync(join(tmpdir(), "onesay-desktop-tsx-bundle-"));
  try {
    const loaderPath = join(workDir, "ts-transpile-loader.cjs");
    const outDir = join(workDir, "out");
    mkdirSync(outDir, { recursive: true });
    writeFileSync(
      loaderPath,
      [
        `const ts = require(${JSON.stringify(typescriptPath)});`,
        "module.exports = function tsTranspileLoader(source) {",
        "  const result = ts.transpileModule(source, {",
        "    fileName: this.resourcePath,",
        "    compilerOptions: {",
        "      target: ts.ScriptTarget.ES2022,",
        "      module: ts.ModuleKind.ESNext,",
        "      jsx: ts.JsxEmit.ReactJSX,",
        "      esModuleInterop: true,",
        "      isolatedModules: true,",
        "      sourceMap: false,",
        "    },",
        "  });",
        "  return result.outputText;",
        "};",
        "",
      ].join("\n"),
      "utf8",
    );

    const resolveAlias = {
      ...webpackAliases,
      react: dirname(uiPkgReq.resolve("react/package.json")),
      "react-dom": dirname(uiPkgReq.resolve("react-dom/package.json")),
      ...(existsSync(styleSingletonCssom) ? { "react-style-singleton": styleSingletonCssom } : {}),
    };

    const compiler = webpack({
      mode: "production",
      context: desktopRoot,
      entry: entryPath,
      target: ["web", "es2022"],
      devtool: false,
      output: {
        path: outDir,
        filename: "app.js",
        iife: true,
        clean: true,
      },
      resolve: {
        extensions: [".tsx", ".ts", ".mjs", ".js", ".json"],
        alias: resolveAlias,
        modules: [uiNodeModules, rootNodeModules, "node_modules"],
      },
      module: {
        rules: [
          {
            test: /\.(?:tsx?|mts)$/u,
            use: [{ loader: loaderPath }],
          },
          {
            test: /\.css$/u,
            type: "asset/source",
          },
        ],
      },
      optimization: {
        moduleIds: "deterministic",
        chunkIds: "deterministic",
        minimize: false,
        splitChunks: false,
        runtimeChunk: false,
        // license-webpack-plugin 4.0.2 does not look inside webpack 5's concatenated modules, so with scope hoisting every ES
        // module package (Radix UI and others) disappears into OneSay's own module and its license goes unlisted (DR-222 r2).
        concatenateModules: false,
      },
      performance: {
        hints: false,
      },
      plugins: [
        new LicenseWebpackPlugin({
          outputFilename: NPM_NOTICES_ASSET,
          perChunkOutput: false,
          addBanner: false,
          stats: { warnings: false, errors: false },
          excludedPackageTest: isOneSayPackage,
          licenseTextOverrides: Object.fromEntries(
            Object.entries(NPM_LICENSE_TEXT_OVERRIDES).map(([name, rel]) => [name, readFileSync(join(desktopRoot, rel), "utf8")]),
          ),
          unacceptableLicenseTest: (type) => !ACCEPTED_NPM_LICENSES.has(type),
          handleUnacceptableLicense: (name, type) => licenseProblems.push(`${name}: license ${type} is not accepted`),
          handleMissingLicenseType: (name) => {
            licenseProblems.push(`${name}: no license type in its package.json`);
            return null;
          },
          handleMissingLicenseText: (name, type) => {
            licenseProblems.push(`${name}: no license file (${type})`);
            return null;
          },
          renderLicenses: renderNpmNotices,
        }),
      ],
    });

    const stats = await new Promise((resolvePromise, rejectPromise) => {
      compiler.run((err, res) => {
        compiler.close((closeErr) => {
          if (err) rejectPromise(err);
          else if (closeErr) rejectPromise(closeErr);
          else resolvePromise(res);
        });
      });
    });

    if (!stats || stats.hasErrors()) {
      const details = stats
        ? stats.toJson({ errors: true, warnings: false }).errors.map((e) => e.message).join("\n")
        : "unknown webpack error";
      throw new Error(`TSX webpack bundle failed:\n${details}`);
    }

    const rawJs = readFileSync(join(outDir, "app.js"), "utf8").replaceAll("\r\n", "\n");
    const minified = await terser.minify(rawJs, {
      ecma: 2022,
      compress: { passes: 2 },
      mangle: true,
      // Legal comments the bundled packages carry in their own code stay in the bundle (DR-222 r3); every other comment goes.
      format: { comments: /@license|@preserve|^!/u },
    });
    if (!minified || typeof minified.code !== "string") {
      throw new Error("terser minification failed to produce output code");
    }
    const cleanJs = minified.code.replaceAll("\r\n", "\n");
    const appJs = `${BUNDLE_LICENSE_BANNER}${cleanJs.endsWith("\n") ? cleanJs : `${cleanJs}\n`}`;
    if (licenseProblems.length > 0) {
      throw new Error(`bundled npm packages without acceptable license notices:\n${licenseProblems.join("\n")}`);
    }
    const npmNotices = readFileSync(join(outDir, NPM_NOTICES_ASSET), "utf8");
    return { appJs, appCss, npmNotices };
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

function compileTsxBundleSync(desktopRoot) {
  const uiDir = join(desktopRoot, "ui");
  const aliasInfo = readTsconfigAliasInfo(uiDir);
  if (!aliasInfo) {
    return {
      ok: false,
      errors: [`cannot resolve TypeScript path aliases from ${join(uiDir, "tsconfig.json")}`],
    };
  }
  const cacheKey = `${resolve(desktopRoot)}:${collectSourceDigest(uiDir, aliasInfo.sharedUiSrcRoot, aliasInfo.sharedSourceDirs)}`;
  const cached = TSX_BUNDLE_CACHE.get(cacheKey);
  if (cached) {
    return { ok: true, ...cached };
  }

  const outTmp = mkdtempSync(join(tmpdir(), "onesay-desktop-tsx-ipc-"));
  const resultFile = join(outTmp, "bundle.json");
  try {
    const child = spawnSync(
      process.execPath,
      [SCRIPT_PATH, "--internal-bundle-tsx", desktopRoot, resultFile],
      {
        cwd: desktopRoot,
        encoding: "utf8",
        windowsHide: true,
        timeout: 120_000,
        maxBuffer: 32 * 1024 * 1024,
      },
    );
    if (child.status !== 0) {
      const msg = (child.stderr || child.stdout || `exit code ${child.status}`).trim();
      return { ok: false, errors: [`TSX UI bundle subprocess failed: ${msg}`] };
    }
    const payload = JSON.parse(readFileSync(resultFile, "utf8"));
    TSX_BUNDLE_CACHE.set(cacheKey, payload);
    return { ok: true, ...payload };
  } finally {
    rmSync(outTmp, { recursive: true, force: true });
  }
}

/**
 * Generates the deterministic map of relative file paths -> UTF-8 contents for `ui/dist`. In TSX source mode it also returns
 * the bundled npm packages' license notices (`npmNotices`) and, unless `checkNotices` is false, fails when the committed
 * NPM_NOTICES_PATH differs from them.
 */
export function compileDesktopUiAssets({ desktopRoot = DEFAULT_DESKTOP_ROOT, checkNotices = true } = {}) {
  const errors = [];
  const uiDir = join(desktopRoot, "ui");
  const tauriConfPath = join(desktopRoot, "src-tauri", "tauri.conf.json");
  const indexTemplatePath = join(uiDir, "index.html");
  const contractsPath = join(uiDir, "contracts.mjs");
  const regionsTemplatePath = join(desktopRoot, "config", "regions.template.json");

  const mainTsxPath = join(uiDir, "main.tsx");
  const prebuiltJsPath = join(uiDir, "app.js");
  const prebuiltCssPath = join(uiDir, "app.css");
  const tsxMode = existsSync(mainTsxPath) && existsSync(join(uiDir, "tsconfig.json"));

  const requiredInputs = [tauriConfPath, indexTemplatePath, contractsPath, regionsTemplatePath];
  if (tsxMode) {
    requiredInputs.push(mainTsxPath);
  } else {
    requiredInputs.push(prebuiltJsPath, prebuiltCssPath);
  }

  for (const required of requiredInputs) {
    if (!existsSync(required)) {
      errors.push(`missing required UI build input: ${required}`);
    }
  }
  if (errors.length > 0) {
    return { ok: false, errors, files: new Map() };
  }

  const tauriConf = JSON.parse(readFileSync(tauriConfPath, "utf8"));
  const indexTemplate = readFileSync(indexTemplatePath, "utf8");
  const contractsSource = readFileSync(contractsPath, "utf8");
  const regionsTemplate = readFileSync(regionsTemplatePath, "utf8");

  let appJs = "";
  let appCss = "";
  let npmNotices = null;
  if (tsxMode) {
    const bundled = compileTsxBundleSync(desktopRoot);
    if (!bundled.ok) {
      return { ok: false, errors: bundled.errors, files: new Map() };
    }
    appJs = bundled.appJs;
    appCss = bundled.appCss;
    npmNotices = bundled.npmNotices;
    const committedPath = join(desktopRoot, NPM_NOTICES_PATH);
    if (checkNotices && (!existsSync(committedPath) || readFileSync(committedPath, "utf8") !== npmNotices)) {
      errors.push(
        `${NPM_NOTICES_PATH} does not match the npm packages the UI bundles: regenerate it (node scripts/build-ui.mjs --write-notices) and commit it`,
      );
    }
  } else {
    appJs = readFileSync(prebuiltJsPath, "utf8").replaceAll("\r\n", "\n");
    appCss = readFileSync(prebuiltCssPath, "utf8").replaceAll("\r\n", "\n");
    if (!appJs.endsWith("\n")) appJs += "\n";
    if (!appCss.endsWith("\n")) appCss += "\n";
  }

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
  let builtHtml = indexTemplate.replaceAll("\r\n", "\n");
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
        '    <script type="module" src="./app.js"></script>\n  </body>',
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
    ["app.css", appCss],
    ["app.js", appJs],
    [
      "contracts.mjs",
      contractsSource.replaceAll("\r\n", "\n").endsWith("\n")
        ? contractsSource.replaceAll("\r\n", "\n")
        : `${contractsSource.replaceAll("\r\n", "\n")}\n`,
    ],
    ["i18n.json", `${JSON.stringify(i18nCatalogs, null, 2)}\n`],
    ["brand-icon.svg", BRAND_ICON_SVG],
    [
      "regions.fallback.json",
      regionsTemplate.replaceAll("\r\n", "\n").endsWith("\n")
        ? regionsTemplate.replaceAll("\r\n", "\n")
        : `${regionsTemplate.replaceAll("\r\n", "\n")}\n`,
    ],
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
    if (relPath.endsWith(".js") || relPath.endsWith(".mjs")) {
      if (UNSAFE_EVAL_PATTERN.test(content)) {
        errors.push(`dist/${relPath} contains eval/new Function violating script-src 'self' CSP`);
      }
      if (LEGACY_STYLE_SINGLETON_PATTERN.test(content)) {
        errors.push(`dist/${relPath} bundles unaliased style-tag injector violating style-src 'self' CSP`);
      }
      if (INLINE_STYLE_JSX_PATTERN.test(content)) {
        errors.push(`dist/${relPath} bundles inline JSX <style> injector violating style-src 'self' CSP`);
      }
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

  return { ok: errors.length === 0, errors, files, npmNotices };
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
    } else if (arg === "--write-notices") opts.writeNotices = true;
    else if (arg === "--help" || arg === "-h") opts.help = true;
    else throw new Error(`unknown argument: ${arg}`);
  }
  return opts;
}

// DR-580 r5a (found by tests/specs/desktop-tools-entry-through-links.test.mjs): real paths on both sides, so a start through a symlink
// or a junction runs the command line instead of exiting 0 without building anything.
if (process.argv[1] && realpathSync(resolve(process.argv[1])) === realpathSync(SCRIPT_PATH)) {
  if (process.argv[2] === "--internal-bundle-tsx") {
    const desktopRootArg = process.argv[3];
    const resultFileArg = process.argv[4];
    if (!desktopRootArg || !resultFileArg) {
      console.error("internal bundler requires <desktopRoot> <resultFile>");
      process.exit(2);
    }
    try {
      const payload = await runInternalTsxBundler(resolve(desktopRootArg));
      writeFileSync(resolve(resultFileArg), JSON.stringify(payload), "utf8");
      process.exit(0);
    } catch (err) {
      console.error(err instanceof Error ? err.stack || err.message : String(err));
      process.exit(1);
    }
  }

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
        "  --check          Verify tracked UI inputs (and existing ui/dist when --require-dist is set)",
        "  --require-dist   Fail if ui/dist is missing or drifted from tracked UI inputs",
        "  --out <dir>      Target output directory (defaults to ui/dist)",
        `  --write-notices  Regenerate ${NPM_NOTICES_PATH} from the npm packages the UI bundles`,
      ].join("\n"),
    );
    process.exit(0);
  }

  if (opts.writeNotices) {
    const compiled = compileDesktopUiAssets({ desktopRoot: DEFAULT_DESKTOP_ROOT, checkNotices: false });
    if (!compiled.ok || typeof compiled.npmNotices !== "string") {
      for (const e of compiled.errors.length > 0 ? compiled.errors : ["no TSX sources: nothing to generate"]) console.error(`  FAIL: ${e}`);
      process.exit(1);
    }
    mkdirSync(join(DEFAULT_DESKTOP_ROOT, "licenses"), { recursive: true });
    writeFileSync(join(DEFAULT_DESKTOP_ROOT, NPM_NOTICES_PATH), compiled.npmNotices, "utf8");
    console.log(`OneSay Desktop UI: wrote ${NPM_NOTICES_PATH}`);
    process.exit(0);
  }

  const targetDir = opts.outDir ? resolve(opts.outDir) : join(DEFAULT_DESKTOP_ROOT, "ui", "dist");

  if (opts.check) {
    const compiled = compileDesktopUiAssets({ desktopRoot: DEFAULT_DESKTOP_ROOT });
    if (!compiled.ok) {
      for (const e of compiled.errors) console.error(`  FAIL: ${e}`);
      process.exit(1);
    }
    if (opts.requireDist || existsSync(targetDir)) {
      const verified = verifyBuiltDesktopUi({ desktopRoot: DEFAULT_DESKTOP_ROOT, outDir: targetDir });
      if (!verified.ok) {
        for (const e of verified.errors) console.error(`  FAIL: ${e}`);
        process.exit(1);
      }
      console.log(`OneSay Desktop UI check: PASS (${verified.files.length} files verified in ${verified.outDir})`);
    } else {
      console.log(`OneSay Desktop UI check: PASS (${compiled.files.size} compiled assets validated)`);
    }
    process.exit(0);
  }

  const result = buildDesktopUi({ desktopRoot: DEFAULT_DESKTOP_ROOT, outDir: targetDir });
  if (!result.ok) {
    console.error("OneSay Desktop UI build: FAIL");
    for (const e of result.errors) console.error(`  FAIL: ${e}`);
    process.exit(1);
  }
  console.log(`OneSay Desktop UI build: PASS (${result.files.length} files written to ${result.outDir})`);
}
