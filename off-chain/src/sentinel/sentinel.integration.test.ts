// Every attack must be Confirmed against the vulnerable validator and Rejected
// by the fixed one, on a real devnet. Skips when no devnet is up.

import { existsSync } from "node:fs";

import { config as loadDotenv } from "dotenv";
import { beforeAll, describe, expect, it } from "vitest";

import { hasBundledBlueprint } from "../contract.js";
import { executePlan } from "./executor.js";
import { createLab, type Lab } from "./lab.js";
import { DATUM_HIJACKING_PLAN } from "./reference-plans.js";
import { SCENARIOS } from "./scenarios.js";
import { auditVesting } from "./vesting-audit.js";

for (const path of ["../.env", ".env.local", ".env"]) {
  if (existsSync(path)) loadDotenv({ path, override: false });
}

const indexerUrl = (process.env.INDEXER_URL ?? "").trim();
const adminUrl = (process.env.YACI_ADMIN_URL ?? "http://localhost:10000").trim();
const canRun = indexerUrl !== "" && hasBundledBlueprint();

(canRun ? describe : describe.skip)("Sentinel attacks on a Yaci devnet", () => {
  let lab: Lab;
  beforeAll(async () => {
    lab = await createLab(indexerUrl, adminUrl);
  }, 180_000);

  it("a reference attack plan: confirmed when vulnerable, rejected when fixed", async () => {
    const vulnerable = await executePlan(lab, "vulnerable", "datum_hijacking", DATUM_HIJACKING_PLAN);
    expect(vulnerable.verdict, vulnerable.observed).toBe("Confirmed");
    const fixed = await executePlan(lab, "fixed", "datum_hijacking", DATUM_HIJACKING_PLAN);
    expect(fixed.verdict, fixed.observed).toBe("Rejected");
  }, 300_000);

  for (const scenario of SCENARIOS) {
    it(`${scenario.title}: confirmed against the vulnerable validator`, async () => {
      const result = await scenario.run(lab, "vulnerable");
      expect(result.verdict, result.observed).toBe("Confirmed");
    }, 600_000);

    it(`${scenario.title}: rejected by the fixed validator`, async () => {
      const result = await scenario.run(lab, "fixed");
      expect(result.verdict, result.observed).toBe("Rejected");
    }, 600_000);
  }

  it("pausable vesting: every attack is rejected", async () => {
    for (const result of await auditVesting(lab)) {
      expect(result.verdict, `${result.title}: ${result.observed}`).toBe("Rejected");
    }
  }, 600_000);
});
