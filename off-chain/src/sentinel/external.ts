// Analysing validators from public GitHub repositories (Option A, step 1):
// fetch a repository, check its license, find its Aiken projects and
// validators, build them, and run the Researcher. Nothing is executed on a
// chain: every hypothesis is reported as not executed.
//
// The repository's code is untrusted. Nothing from it is run: it is cloned
// (shallow, no submodules, no hooks), read, and compiled by `aiken build`,
// which fetches the dependencies its aiken.toml names and runs no project
// scripts. Tests are not run.

import { execFile } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { join, relative } from "node:path";
import { promisify } from "node:util";

const run = promisify(execFile);

// ------------------------------- The URL -------------------------------------

export type RepoRef = { owner: string; repo: string; ref?: string; path?: string };

const NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,99})$/;

/**
 * A github.com repository URL, optionally with /tree/<ref>[/<path>]. Strict, so
 * nothing the user types can reach git as an option or another host.
 */
export function parseRepoUrl(url: string): RepoRef {
  let u: URL;
  try {
    u = new URL(url.trim());
  } catch {
    throw new Error(`not a URL: ${url}`);
  }
  if (u.protocol !== "https:" || u.hostname !== "github.com" || u.username || u.password || u.port) {
    throw new Error("only https://github.com/<owner>/<repo> URLs are supported");
  }
  const parts = u.pathname.split("/").filter(Boolean);
  const [owner, rawRepo, kind, ref, ...rest] = parts;
  const repo = rawRepo?.replace(/\.git$/, "");
  if (!owner || !repo || !NAME.test(owner) || !NAME.test(repo)) throw new Error(`not a repository URL: ${url}`);
  if (kind === undefined) return { owner, repo };
  if (kind !== "tree" || !ref || !/^[A-Za-z0-9._/-]{1,200}$/.test(ref) || ref.startsWith("-")) {
    throw new Error(`unsupported URL form (use /tree/<branch-or-tag>[/<path>]): ${url}`);
  }
  const path = rest.join("/");
  if (path.split("/").some((p) => p === "..")) throw new Error(`invalid path in ${url}`);
  return { owner, repo, ref, ...(path ? { path } : {}) };
}

/** Clone (shallow) into `<cache>/<owner>__<repo>`, replacing an earlier clone. Returns the dir and the commit. */
export async function fetchRepo(ref: RepoRef, cache: string): Promise<{ dir: string; commit: string }> {
  mkdirSync(cache, { recursive: true });
  const dir = join(cache, `${ref.owner}__${ref.repo}`);
  rmSync(dir, { recursive: true, force: true });
  const args = [
    "-c", "core.hooksPath=/dev/null",
    "-c", "protocol.file.allow=never",
    "clone", "--depth", "1", "--no-recurse-submodules", "--quiet",
    ...(ref.ref ? ["--branch", ref.ref] : []),
    "--", `https://github.com/${ref.owner}/${ref.repo}.git`, dir,
  ];
  await run("git", args, { timeout: 5 * 60_000, env: { ...process.env, GIT_TERMINAL_PROMPT: "0" } });
  const { stdout } = await run("git", ["-C", dir, "rev-parse", "HEAD"]);
  return { dir, commit: stdout.trim() };
}

// ------------------------------- License -------------------------------------

export type License = {
  /** SPDX-like id, or undefined when none was recognised. */
  id?: string;
  kind: "permissive" | "copyleft" | "unknown" | "none";
  source?: string;
};

const LICENSES: { id: string; kind: License["kind"]; test: RegExp }[] = [
  { id: "Apache-2.0", kind: "permissive", test: /Apache License,?\s+Version 2\.0|^Apache-2\.0$/im },
  { id: "MIT", kind: "permissive", test: /\bMIT License\b|Permission is hereby granted, free of charge|^MIT$/im },
  { id: "BSD-3-Clause", kind: "permissive", test: /Neither the name of .* nor the names of its\s+contributors|^BSD-3-Clause$/im },
  { id: "BSD-2-Clause", kind: "permissive", test: /^BSD-2-Clause$|Redistribution and use in source and binary forms/im },
  { id: "ISC", kind: "permissive", test: /\bISC License\b|^ISC$/im },
  { id: "Unlicense", kind: "permissive", test: /This is free and unencumbered software|^Unlicense$/im },
  { id: "MPL-2.0", kind: "copyleft", test: /Mozilla Public License,?\s+(Version|v\.?)\s*2\.0|^MPL-2\.0$/im },
  { id: "AGPL-3.0", kind: "copyleft", test: /GNU AFFERO GENERAL PUBLIC LICENSE|^AGPL-3\.0/im },
  { id: "LGPL-3.0", kind: "copyleft", test: /GNU LESSER GENERAL PUBLIC LICENSE|^LGPL-3\.0/im },
  { id: "GPL-3.0", kind: "copyleft", test: /GNU GENERAL PUBLIC LICENSE\s+Version 3|^GPL-3\.0/im },
  { id: "BUSL-1.1", kind: "unknown", test: /Business Source License/i },
];

export function identifyLicense(text: string): Pick<License, "id" | "kind"> {
  const hit = LICENSES.find((l) => l.test.test(text));
  return hit ? { id: hit.id, kind: hit.kind } : { kind: "unknown" };
}

/** The repository's license, from its LICENSE/COPYING file or an aiken.toml `license`. */
export function findLicense(dir: string, projects: string[] = []): License {
  const files = readdirSync(dir).filter((f) => /^(LICEN[CS]E|COPYING)(\.|$|-)/i.test(f));
  for (const f of files) {
    const found = identifyLicense(readFileSync(join(dir, f), "utf-8"));
    if (found.id) return { ...found, source: f };
  }
  for (const p of projects) {
    const toml = readFileSync(join(dir, p, "aiken.toml"), "utf-8");
    const m = /^license\s*=\s*"([^"]+)"/m.exec(toml);
    if (m) {
      const found = identifyLicense(m[1]!);
      return { id: found.id ?? m[1], kind: found.kind, source: `${p}/aiken.toml` };
    }
  }
  return files.length ? { kind: "unknown", source: files[0] } : { kind: "none" };
}

// ------------------------------- Projects ------------------------------------

const SKIP_DIRS = new Set([".git", "build", "node_modules", "dist", ".direnv", "target"]);

function walk(dir: string, root: string, out: string[], depth = 0): void {
  if (depth > 8) return;
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name)) continue;
    const full = join(dir, name);
    // lstat: a symlink is never followed, so the walk cannot leave the clone.
    const st = lstatSync(full, { throwIfNoEntry: false });
    if (!st || st.isSymbolicLink()) continue;
    if (st.isDirectory()) walk(full, root, out, depth + 1);
    else out.push(relative(root, full));
  }
}

export type Project = {
  /** Directory of aiken.toml, relative to the repository. */
  dir: string;
  name?: string;
  /** Validator files (with a `validator` block), relative to the repository. */
  validators: string[];
};

/** Every Aiken project in the repository (optionally under `path`), with its validators. */
export function findProjects(repoDir: string, path?: string): { projects: Project[]; languages: string[] } {
  const base = path ? join(repoDir, path) : repoDir;
  if (!existsSync(base)) throw new Error(`path not found in the repository: ${path}`);
  const files: string[] = [];
  walk(base, repoDir, files);
  const projects = files
    .filter((f) => f.endsWith("aiken.toml"))
    .map((toml) => {
      const dir = toml === "aiken.toml" ? "." : toml.slice(0, -"/aiken.toml".length);
      const name = /^name\s*=\s*"([^"]+)"/m.exec(readFileSync(join(repoDir, toml), "utf-8"))?.[1];
      const prefix = dir === "." ? "validators/" : `${dir}/validators/`;
      const validators = files
        .filter((f) => f.startsWith(prefix) && f.endsWith(".ak"))
        .filter((f) => /^validator\s+\w+/m.test(readFileSync(join(repoDir, f), "utf-8")))
        .sort();
      return { dir, ...(name ? { name } : {}), validators };
    });
  // What else the repository is written in, to explain an empty result.
  const languages = new Set<string>();
  for (const f of files) {
    if (f.endsWith(".ak")) languages.add("Aiken");
    else if (f.endsWith(".hl") || f.endsWith(".helios")) languages.add("Helios");
    else if (f.endsWith(".hs")) {
      const text = readFileSync(join(repoDir, f), "utf-8");
      if (/import\s+Plutarch/.test(text)) languages.add("Plutarch (Haskell)");
      else if (/PlutusTx|Plutus\.V[123]|PlutusLedgerApi/.test(text)) languages.add("PlutusTx (Haskell)");
    } else if (f.endsWith(".ts") && /from\s+["']@harmoniclabs\/plu-ts["']/.test(readFileSync(join(repoDir, f), "utf-8"))) languages.add("plu-ts");
    else if (f.endsWith(".py") && /from\s+opshin|import\s+opshin/.test(readFileSync(join(repoDir, f), "utf-8"))) languages.add("OpShin (Python)");
  }
  return { projects, languages: [...languages].sort() };
}

/** `aiken build` in a project: fetches its dependencies (needed to follow imports). */
export async function buildProject(projectDir: string): Promise<{ ok: boolean; output: string }> {
  try {
    const { stdout, stderr } = await run("aiken", ["build"], { cwd: projectDir, timeout: 10 * 60_000, maxBuffer: 32 * 1024 * 1024 });
    return { ok: true, output: `${stdout}${stderr}` };
  } catch (error) {
    const e = error as { stdout?: string; stderr?: string; message: string };
    return { ok: false, output: `${e.stdout ?? ""}${e.stderr ?? e.message}` };
  }
}
