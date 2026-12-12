// Writes reports/sentinel/audit-certificate.json: a signed record of what was
// audited and what the results were.
//
// The signed body names the evidence by sha-256 (the security report, the
// attack results and the provenance record), so changing any of them breaks
// the certificate. It is signed with Ed25519. The private key lives in
// .sentinel/keys/ (git-ignored, mode 600) and is created on first use; the
// public key is inside the certificate. Its sha-256 hash is what can be
// recorded on Cardano (the Audit Certificates page does it from a wallet).
//
// This certifies that these attacks were run and what they returned. It is not
// an audit opinion, and the certificate says so.

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const root = new URL("../../", import.meta.url).pathname;
const sha256 = (data) => createHash("sha256").update(data).digest("hex");
const read = (rel) => readFileSync(join(root, rel));
const json = (rel) => JSON.parse(read(rel));

// Canonical JSON: keys sorted at every level, no whitespace. The Audit
// Certificates page uses the same rule to check the hash and the signature.
const canonical = (v) =>
  Array.isArray(v)
    ? `[${v.map(canonical).join(",")}]`
    : v && typeof v === "object"
      ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`
      : JSON.stringify(v);

for (const f of ["reports/sentinel/provenance.json", "reports/sentinel/agents/security-report.json", "reports/sentinel/lab-results.json"]) {
  if (!existsSync(join(root, f))) {
    console.error(`${f} not found. Run \`just provenance\` and the Sentinel reports first.`);
    process.exit(1);
  }
}
const provenance = json("reports/sentinel/provenance.json");
const report = json("reports/sentinel/agents/security-report.json");
const lab = json("reports/sentinel/lab-results.json");
const run = json("reports/sentinel/agents/run.json");

const keyDir = join(root, ".sentinel", "keys");
const keyPath = join(keyDir, "audit-ed25519.pem");
if (!existsSync(keyPath)) {
  mkdirSync(keyDir, { recursive: true });
  const { privateKey } = generateKeyPairSync("ed25519");
  writeFileSync(keyPath, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  chmodSync(keyPath, 0o600);
  console.log(`created a new audit key at ${keyPath} (keep it private; it is git-ignored)`);
}
const privateKey = createPrivateKey(readFileSync(keyPath));
const publicHex = Buffer.from(createPublicKey(privateKey).export({ format: "jwk" }).x, "base64url").toString("hex");

const count = (list, f) => list.filter(f).length;
const findings = report.findings;
const vesting = provenance.blueprint.validators.find((v) => v.title === provenance.deployedValidator);
const onUtxora = lab.results.filter((r) => r.variant === "utxora");

const body = {
  schema: "utxora-audit-certificate/1",
  issuedAt: new Date().toISOString(),
  project: "UTXORA",
  subject: {
    commit: provenance.repository.commit,
    onChainModified: provenance.repository.onChainModified,
    sourceTreeSha256: provenance.source.treeSha256,
    compiler: provenance.compiler,
    blueprintSha256: provenance.blueprint.sha256,
    reproducibleBuild: provenance.reproducibleBuild,
    deployedValidator: { title: vesting.title, hash: vesting.hash },
  },
  evidence: {
    securityReport: { file: "reports/sentinel/agents/security-report.json", sha256: sha256(read("reports/sentinel/agents/security-report.json")) },
    attackResults: { file: "reports/sentinel/lab-results.json", sha256: sha256(read("reports/sentinel/lab-results.json")) },
    provenance: { file: "reports/sentinel/provenance.json", sha256: sha256(read("reports/sentinel/provenance.json")) },
  },
  method: {
    engine: run.engine,
    model: run.model,
    blind: run.blind,
    agentsRunAt: { start: run.startedAt, end: run.finishedAt },
    attacksExecutedAt: lab.executedAt,
    environment: lab.environment,
    evaluator: lab.evaluator,
  },
  results: {
    findings: {
      total: findings.length,
      critical: count(findings, (f) => f.severity.level === "critical"),
      high: count(findings, (f) => f.severity.level === "high"),
      fixesVerified: count(findings, (f) => f.regression.fixed === "Rejected"),
      regressions: findings.reduce((n, f) => n + f.regression.regressions.length, 0),
    },
    attacks: {
      total: lab.results.length,
      confirmedOnVulnerableLab: count(lab.results, (r) => r.variant === "vulnerable" && r.verdict === "Confirmed"),
      rejectedOnFixedLab: count(lab.results, (r) => r.variant === "fixed" && r.verdict === "Rejected"),
      onUtxoraVesting: { total: onUtxora.length, rejected: count(onUtxora, (r) => r.verdict === "Rejected") },
    },
    utxoraVesting: onUtxora.map((r) => ({ id: r.id, title: r.title, verdict: r.verdict })),
  },
  limitations: [
    "It certifies that these attacks were run and what they returned. It is not an audit opinion and does not prove the absence of other flaws.",
    "Findings come from intentionally vulnerable lab validators; the UTXORA vesting validator was attacked with the attacks listed above.",
    "The vesting script's final hash depends on each deployment's Settings reference; the certificate names the base validator.",
    "The signature proves the holder of the key issued this certificate, not who that holder is. Compare the key id with one you trust, or record the hash on Cardano.",
  ],
};

const bytes = Buffer.from(canonical(body));
const certificate = {
  body,
  hash: sha256(bytes),
  signature: {
    algorithm: "ed25519",
    publicKey: publicHex,
    keyId: sha256(Buffer.from(publicHex, "hex")).slice(0, 16),
    value: sign(null, bytes, privateKey).toString("hex"),
  },
};
const out = join(root, "reports", "sentinel", "audit-certificate.json");
writeFileSync(out, JSON.stringify(certificate, null, 2) + "\n");
console.log(`wrote reports/sentinel/audit-certificate.json\n  hash   ${certificate.hash}\n  key id ${certificate.signature.keyId}`);
