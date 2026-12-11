// External repositories without the network: URL parsing (strict), license
// recognition, and finding Aiken projects and validators in a fake checkout.

import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { findLicense, findProjects, identifyLicense, parseRepoUrl } from "./external.js";
import { renderRepoReport } from "./repo-report.js";

describe("parseRepoUrl", () => {
  it("accepts a repository, with an optional ref and path", () => {
    expect(parseRepoUrl("https://github.com/owner/repo")).toEqual({ owner: "owner", repo: "repo" });
    expect(parseRepoUrl("https://github.com/owner/repo.git")).toEqual({ owner: "owner", repo: "repo" });
    expect(parseRepoUrl("https://github.com/o/r/tree/v1.2/contracts/aiken")).toEqual({ owner: "o", repo: "r", ref: "v1.2", path: "contracts/aiken" });
  });

  it.each([
    "http://github.com/o/r",
    "https://gitlab.com/o/r",
    "https://evil.com/github.com/o/r",
    "https://user:pw@github.com/o/r",
    "https://github.com/o",
    "https://github.com/-o/r",
    "https://github.com/o/r/blob/main/x.ak",
    "https://github.com/o/r/tree/--upload-pack=x",
    "https://github.com/o/r/tree/main/../../etc",
    "file:///etc/passwd",
    "not a url",
  ])("rejects %s", (url) => {
    expect(() => parseRepoUrl(url)).toThrow();
  });
});

describe("identifyLicense", () => {
  it.each([
    ["Apache License\nVersion 2.0, January 2004", "Apache-2.0", "permissive"],
    ["MIT License\n\nCopyright (c) 2024", "MIT", "permissive"],
    ["Mozilla Public License Version 2.0", "MPL-2.0", "copyleft"],
    ["GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3", "AGPL-3.0", "copyleft"],
    ["Redistribution and use in source and binary forms ... Neither the name of the copyright holder nor the names of its\ncontributors", "BSD-3-Clause", "permissive"],
    ["Business Source License 1.1", "BUSL-1.1", "unknown"],
  ])("recognises %#", (text, id, kind) => {
    expect(identifyLicense(text)).toEqual({ id, kind });
  });

  it("says unknown for an unrecognised text", () => {
    expect(identifyLicense("All rights reserved.")).toEqual({ kind: "unknown" });
  });
});

describe("a fake checkout", () => {
  const dir = mkdtempSync(join(tmpdir(), "sentinel-ext-test-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const put = (path: string, text: string) => {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  };
  put("contracts/aiken.toml", 'name = "acme/dex"\nlicense = "Apache-2.0"\n');
  put("contracts/validators/pool.ak", "use aiken/collection/list\n\nvalidator pool {\n  spend(_d, _r, _o, _tx) {\n    True\n  }\n}\n");
  put("contracts/validators/helpers.ak", "pub fn helper() {\n  1\n}\n");
  put("contracts/build/packages/x/validators/other.ak", "validator other {\n}\n");
  put("offchain/Script.hs", "import Plutarch.Prelude\n");
  symlinkSync("/etc", join(dir, "contracts/validators/escape"));

  it("finds the project and only files with a validator block, outside build/", () => {
    const { projects, languages } = findProjects(dir);
    expect(projects).toEqual([{ dir: "contracts", name: "acme/dex", validators: ["contracts/validators/pool.ak"] }]);
    expect(languages).toEqual(["Aiken", "Plutarch (Haskell)"]);
  });

  it("reads the license from aiken.toml when there is no LICENSE file", () => {
    expect(findLicense(dir, ["contracts"])).toEqual({ id: "Apache-2.0", kind: "permissive", source: "contracts/aiken.toml" });
  });

  it("says none when there is no license at all", () => {
    expect(findLicense(dir, [])).toEqual({ kind: "none" });
  });

  it("refuses a path outside the checkout", () => {
    expect(() => findProjects(dir, "nope")).toThrow(/not found/);
  });
});

describe("renderRepoReport", () => {
  it("links each hypothesis to the commit and says nothing was executed", () => {
    const md = renderRepoReport({
      schema: "sentinel-repo/1",
      url: "https://github.com/o/r",
      repository: "o/r",
      commit: "c0ffee",
      analyzedAt: "now",
      license: { id: "MIT", kind: "permissive", source: "LICENSE" },
      languages: ["Aiken"],
      projects: [{ dir: ".", validators: ["validators/pool.ak"], build: { ok: true, output: "" } }],
      research: [
        {
          schema: "sentinel-research/1",
          validator: "pool",
          validatorFile: "validators/pool.ak",
          blind: false,
          engine: "e",
          model: "m",
          generatedAt: "",
          files: [],
          stopReason: "end_turn",
          notes: "",
          dropped: [],
          hypotheses: [
            {
              id: "pool/double-satisfaction/1",
              category: "double-satisfaction",
              validator: "pool",
              location: { file: "validators/pool.ak", startLine: 3, endLine: 5, excerpt: "validator pool {" },
              explanation: "One output pays for two.",
              conditions: [],
              confidence: "medium",
            },
          ],
        },
      ],
      skipped: [],
      errors: [],
    });
    expect(md).toContain("https://github.com/o/r/blob/c0ffee/validators/pool.ak#L3-L5");
    expect(md).toContain("not executed");
    expect(md).toContain("**These are hypotheses, not findings.**");
  });
});
