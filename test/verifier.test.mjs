import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { groth16 } from "snarkjs";
import { getCurveFromName } from "ffjavascript";
import { validInput } from "../scripts/lib.mjs";
import { deriveRequestBinding, deriveSessionScope, sha256 } from "../src/binding.mjs";
import { CredentialVerifier, inSubgroup } from "../src/verifier.mjs";

const wasm = "build/circuit/credential-v2_js/credential-v2.wasm";
const zkey = "build/keys/credential-v2_final.zkey";
const vkey = JSON.parse(await readFile("build/keys/verification_key.json", "utf8"));

const verifierId = "https://supplier.example/.well-known/agent-card.json";
const nonce = Buffer.alloc(16, 7);
const requestDigest = sha256("canonical opening message");
const input = await validInput({
  sessionScope: deriveSessionScope({ verifierId, scopeName: "context", scopeValue: "ctx-123" }),
  requestBinding: deriveRequestBinding({ verifierId, challengeNonce: nonce, skillId: "quote.request", requestDigest }),
});
const { proof, publicSignals } = await groth16.fullProve(input, wasm, zkey);

function setup(challenge = {}) {
  const verifier = new CredentialVerifier({
    verificationKey: vkey, verifierId, roots: [input.issuerRoot],
    skills: [{ id: "quote.request", index: 3 }], now: () => 1000,
  });
  verifier.addChallenge({ id: "c1", nonce, skillId: "quote.request",
    issuerRoot: input.issuerRoot, scopeName: "context", scopeValue: "ctx-123",
    requestDigest, expiresAt: 2000, ...challenge });
  return (changes) => verifier.verify({ challengeId: "c1", proof, publicSignals, ...changes });
}

function withSignal(index, value) {
  const changed = publicSignals.slice();
  changed[index] = value;
  return changed;
}

test("a nullifier has only one accepted encoding", async () => {
  const { r } = await getCurveFromName("bn128");
  const n = BigInt(publicSignals[0]);
  for (const value of [`0${n}`, `0x${n.toString(16)}`, ` ${n}`, `+${n}`, `${n}\n`, `${n + r}`, n, "abc", "", null]) {
    assert.deepEqual(await setup()({ publicSignals: withSignal(0, value) }),
      { ok: false, reason: "attestation-malformed" }, `nullifier ${String(value)}`);
  }
  assert.equal((await setup()()).nullifier, n.toString());
});

test("malformed proofs are rejected without throwing", async () => {
  const cases = [undefined, null, {}, "proof", { ...proof, pi_a: undefined }, { ...proof, pi_a: ["1", "2"] },
    { ...proof, pi_b: [["1"], ["2"], ["1", "0"]] }, { ...proof, pi_c: ["x", "y", "1"] },
    { ...proof, pi_a: ["0", "1", "0"] }];
  for (const bad of cases) {
    assert.deepEqual(await setup()({ proof: bad }), { ok: false, reason: "attestation-malformed" });
  }
});

test("a missing presentation is rejected without throwing", async () => {
  const verifier = new CredentialVerifier({ verificationKey: vkey, verifierId, roots: [], skills: [] });
  assert.deepEqual(await verifier.verify(), { ok: false, reason: "challenge-unknown" });
  assert.deepEqual(await verifier.verify(null), { ok: false, reason: "challenge-unknown" });
});

test("a challenge allows one attempt by default", async () => {
  const verify = setup();
  const wrong = withSignal(0, "1");
  assert.equal((await verify({ publicSignals: wrong })).reason, "proof-invalid");
  assert.equal((await verify()).reason, "challenge-consumed");
});

test("maxAttempts allows a retry and then closes the challenge", async () => {
  const wrong = withSignal(0, "1");
  const retry = setup({ maxAttempts: 2 });
  assert.equal((await retry({ publicSignals: wrong })).reason, "proof-invalid");
  assert.equal((await retry()).ok, true);

  const closed = setup({ maxAttempts: 2 });
  await closed({ proof: {} });
  await closed({ publicSignals: wrong });
  assert.equal((await closed()).reason, "challenge-consumed");
});

test("two presentations at once cannot both pass", async () => {
  const verify = setup({ maxAttempts: 5 });
  const results = await Promise.all([verify(), verify()]);
  assert.equal(results.filter((result) => result.ok).length, 1);
});

test("a proof point outside the subgroup is rejected", async () => {
  const curve = await getCurveFromName("bn128");
  // On the BN254 twist, but not of order r.
  const pi_b = [
    ["2", "1"],
    ["7292567877523311580221095596750716176434782432868683424513645834767876293070",
      "19659275751359636165940301690575149581329631496732780143538578556285923319774"],
    ["1", "0"],
  ];
  assert.equal(curve.G2.isValid(curve.G2.fromObject(pi_b.map((pair) => pair.map(BigInt)))), true);
  assert.equal(inSubgroup(curve, pi_b), false);
  assert.equal(inSubgroup(curve, proof.pi_b), true);
  assert.deepEqual(await setup()({ proof: { ...proof, pi_b } }), { ok: false, reason: "proof-invalid" });
});

test("each public input has its own mismatch reason", async () => {
  const reasons = ["root-untrusted", "skill-index-mismatch", "scope-mismatch", "binding-mismatch"];
  for (let i = 0; i < reasons.length; i++) {
    assert.equal((await setup()({ publicSignals: withSignal(i + 2, "1") })).reason, reasons[i]);
  }
});
