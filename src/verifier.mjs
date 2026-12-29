import { groth16 } from "snarkjs";
import { getCurveFromName } from "ffjavascript";
import { deriveRequestBinding, deriveSessionScope } from "./binding.mjs";

export const PUBLIC_SIGNAL_COUNT = 6;

// Reasons for publicSignals[2..5], in circuit order.
const MISMATCH = ["root-untrusted", "skill-index-mismatch", "scope-mismatch", "binding-mismatch"];

// One value, one string: "7", never "007" or "0x7".
function isCanonical(value, modulus) {
  return typeof value === "string" && value.length <= 78
    && /^(0|[1-9][0-9]*)$/.test(value) && BigInt(value) < modulus;
}

function isPair(value, q) {
  return Array.isArray(value) && value.length === 2 && value.every((v) => isCanonical(v, q));
}

// snarkjs writes points as [x, y, 1].
function isProofShaped(proof, q) {
  const g1 = (p) => Array.isArray(p) && p.length === 3 && isPair(p.slice(0, 2), q) && p[2] === "1";
  const b = proof?.pi_b;
  return g1(proof?.pi_a) && g1(proof?.pi_c)
    && Array.isArray(b) && b.length === 3 && isPair(b[0], q) && isPair(b[1], q)
    && isPair(b[2], q) && b[2][0] === "1" && b[2][1] === "0";
}

// snarkjs checks that B is on the curve, not that it has order r.
export function inSubgroup(curve, piB) {
  const B = curve.G2.fromObject(piB.map((pair) => pair.map(BigInt)));
  return curve.G2.isValid(B) && curve.G2.isZero(curve.G2.timesScalar(B, curve.r));
}

export class CredentialVerifier {
  constructor({ verificationKey, verifierId, roots, skills, now = Date.now }) {
    this.verificationKey = verificationKey;
    this.verifierId = verifierId;
    this.roots = new Set(roots.map(String));
    this.skills = new Map(skills.map((skill) => [skill.id, String(skill.index)]));
    this.now = now;
    this.challenges = new Map();
  }

  addChallenge(challenge) {
    if (this.challenges.has(challenge.id)) throw new Error("duplicate challengeId");
    this.challenges.set(challenge.id, { maxAttempts: 1, ...challenge, attempts: 0, consumed: false });
  }

  async verify(presentation) {
    const { challengeId, proof, publicSignals } = presentation ?? {};
    const curve = await getCurveFromName("bn128");
    const challenge = this.challenges.get(challengeId);
    if (!challenge) return { ok: false, reason: "challenge-unknown" };
    if (challenge.consumed || challenge.verifying) return { ok: false, reason: "challenge-consumed" };
    if (this.now() > challenge.expiresAt) return { ok: false, reason: "challenge-expired" };
    challenge.attempts += 1;
    if (challenge.attempts >= challenge.maxAttempts) challenge.consumed = true;

    if (!Array.isArray(publicSignals) || publicSignals.length !== PUBLIC_SIGNAL_COUNT
      || !publicSignals.every((signal) => isCanonical(signal, curve.r))
      || !isProofShaped(proof, curve.q)) {
      return { ok: false, reason: "attestation-malformed" };
    }

    const skillIndex = this.skills.get(challenge.skillId);
    if (skillIndex === undefined) return { ok: false, reason: "scope-map-unknown" };
    const sessionScope = deriveSessionScope({
      verifierId: this.verifierId,
      scopeName: challenge.scopeName,
      scopeValue: challenge.scopeValue,
    });
    const requestBinding = deriveRequestBinding({
      verifierId: this.verifierId,
      challengeNonce: challenge.nonce,
      skillId: challenge.skillId,
      requestDigest: challenge.requestDigest,
    });
    const expected = [String(challenge.issuerRoot), skillIndex, sessionScope, requestBinding];
    if (!this.roots.has(expected[0])) return { ok: false, reason: "root-untrusted" };
    for (let i = 0; i < expected.length; i++) {
      if (publicSignals[i + 2] !== expected[i]) return { ok: false, reason: MISMATCH[i] };
    }
    challenge.verifying = true;
    let valid;
    try {
      valid = inSubgroup(curve, proof.pi_b)
        && await groth16.verify(this.verificationKey, publicSignals, proof);
    } finally {
      challenge.verifying = false;
    }
    if (!valid) return { ok: false, reason: "proof-invalid" };
    challenge.consumed = true;
    return { ok: true, nullifier: publicSignals[0], requestTag: publicSignals[1] };
  }
}
