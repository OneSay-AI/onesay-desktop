#!/usr/bin/env node
// Stages the Computer Use helper for the Windows installer: builds it in release and copies it into the Tauri resource folder
// that src-tauri/tauri.windows.conf.json bundles (binaries/onesay-computer-use/), where the desktop host looks for it.
//
// The upstream desktop packaging script does the same step (cargo build --release of the helper bin, honouring
// CARGO_TARGET_DIR, then a copy into the resource folder before `tauri build`); this is that step for OneSay's build, which
// has no Python backend to pack. Tauri's own bundler then ships the folder (stock `bundle.resources`); a missing file fails
// `tauri build`, so an unstaged installer cannot be produced.
//
// Usage (from the repository or export root): node scripts/stage-computer-use-helper.mjs [--target <rust triple>] [--offline]
// On other platforms it checks its arguments (an unknown one exits 2) and stages nothing: the helper ships on Windows only for now.

import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const HELPER_PACKAGE = "onesay-computer-use-helper";
export const HELPER_FILE = "onesay-computer-use-helper.exe";
export const RESOURCE_DIR = "binaries/onesay-computer-use";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const TAURI_DIR = resolve(SCRIPT_DIR, "..", "src-tauri");

/** The release executable's path for a target dir and optional Rust target triple. */
export function releaseExecutable(targetDir, triple) {
  return triple ? join(targetDir, triple, "release", HELPER_FILE) : join(targetDir, "release", HELPER_FILE);
}

/** The Cargo target dir, as Cargo resolves it: CARGO_TARGET_DIR (relative to the manifest folder) or `target`. */
export function cargoTargetDir(env = process.env, tauriDir = TAURI_DIR) {
  const configured = env.CARGO_TARGET_DIR;
  if (!configured) return join(tauriDir, "target");
  return isAbsolute(configured) ? configured : join(tauriDir, configured);
}

/** Parses CLI arguments into the Cargo build invocation options. */
export function parseStageArgs(argv) {
  let triple = null;
  let offline = false;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--target" && argv[i + 1]) {
      triple = argv[i + 1];
      i += 1;
    } else if (argv[i] === "--offline") {
      offline = true;
    } else {
      return { ok: false, error: `stage-computer-use-helper: unknown argument ${argv[i]}` };
    }
  }
  const cargoArgs = [
    "build",
    "--release",
    "--locked",
    ...(offline ? ["--offline"] : []),
    "-p",
    HELPER_PACKAGE,
    ...(triple ? ["--target", triple] : []),
  ];
  return { ok: true, triple, offline, cargoArgs };
}

// DR-665 (desktop-specs-linux): the command line is read first, on every platform, so an unknown argument is refused (exit 2) off Windows
// too; only then does a host other than Windows have nothing to stage. `platform` is injectable for the spec.
export function main(argv, { platform = process.platform } = {}) {
  const parsed = parseStageArgs(argv);
  if (!parsed.ok) {
    console.error(parsed.error);
    return 2;
  }
  if (platform !== "win32") {
    console.log(`stage-computer-use-helper: nothing to stage on ${platform}`);
    return 0;
  }
  const { triple, cargoArgs: args } = parsed;
  const build = spawnSync("cargo", args, { cwd: TAURI_DIR, stdio: "inherit" });
  if (build.error || build.status !== 0) {
    console.error(`stage-computer-use-helper: cargo ${args.join(" ")} failed`);
    return 1;
  }
  const built = releaseExecutable(cargoTargetDir(), triple);
  if (!existsSync(built)) {
    console.error(`stage-computer-use-helper: the helper is not at ${built}`);
    return 1;
  }
  const destDir = join(TAURI_DIR, ...RESOURCE_DIR.split("/"));
  mkdirSync(destDir, { recursive: true });
  const dest = join(destDir, HELPER_FILE);
  copyFileSync(built, dest);
  console.log(`stage-computer-use-helper: staged ${dest}`);
  return 0;
}

// DR-580 r5: real paths on both sides, so a start through a symlink or a junction runs the command line instead of exiting 0 unseen.
if (process.argv[1] && realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url))) {
  process.exitCode = main(process.argv.slice(2));
}
