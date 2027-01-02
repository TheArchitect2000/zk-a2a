# zk-A2A

zk-A2A is an open-source zero-knowledge security extension for the
[Agent2Agent (A2A) protocol](https://github.com/a2aproject/A2A), the open
protocol that lets AI agents from different companies work together. Google
created A2A, and the Linux Foundation now hosts it. zk-A2A is maintained by
Fides Trust · Solutions and Products.

When agents from different companies work together, each one needs to check
what the other is allowed to do. zk-A2A works as an authorization profile for
A2A. It lets a client agent prove that it holds a valid, unrevoked credential whose
scope covers the A2A skill it wants to invoke, without revealing the agent's
identity, its credential, or its other authorization scopes. The issuer is
hidden only when several issuers share the accepted Merkle root. A root used by
one issuer identifies that issuer.

The intended use is early-stage discovery and quoting between organizations:
anonymous while evaluating providers, identified when a transaction begins.

## Status

This project is a draft. It has not been reviewed, sponsored, or
adopted by the A2A project or the Linux Foundation.

- [Extension specification](spec/spec.md)
- [Design rationale and threat analysis](spec/rationale.md)
- Reference implementation: this repository (Circom circuit, JavaScript verifier, tests)

## Quickstart

You need Node.js 22, npm, and [Circom 2.1.8](https://docs.circom.io/getting-started/installation/).

```bash
git clone https://github.com/TheArchitect2000/zk-a2a.git
cd zk-a2a
npm install
npm run build:circuit   # compile the credential-v2 circuit
npm run setup:dev       # development keys only, not a production ceremony
npm run vectors         # write the test vectors
npm run prove           # make one proof and verify it
npm test                # 17 tests, including negative cases
npm run bench           # time to prove and to verify
```

`npm run prove` should end with `credential-v2 proof verified`.
The setup step takes a minute or two. The test run takes about a minute.

### What I measured

On an Apple M4 Pro laptop (Node.js 22, snarkjs 0.7.3, Groth16 on BN254), December 2026:

| | |
|---|---|
| Circuit size | 5,837 constraints |
| Proof generation | about 200 ms once warm, 360–390 ms for the first proof in a new process |
| Proof verification | about 6 ms once warm, about 7 ms the first time |
| Proof size | about 725 bytes as JSON |
| Tests | 17 of 17 pass |

The tests include the cases that must fail: a skill the credential does not
cover, a skill index out of range, and Merkle path selectors that are not 0 or 1.
They also cover malformed proofs, non-canonical public signals, a proof point
outside the prime-order subgroup, and too many attempts on one challenge.

### What the verifier does not do yet

`CredentialVerifier` takes a plain list of trusted roots. It does not check the
signed root statements, epochs, or freshness rules in section 9 of the spec.
A revoked credential is rejected only if the caller removes old roots and
passes a current one.

## How it works

The circuit proves that a hidden credential leaf belongs to the accepted
Merkle root and that its hidden scope bitmap authorizes the requested skill.
It emits a context-stable nullifier and a fresh request tag. The verifier
reconstructs the root, skill index, session scope, and request binding from its
own trusted state before verifying the proof.

The project composes established cryptographic techniques. Its focus is their
binding to A2A's extension negotiation, task lifecycle, transport-independent
object model, revocation state, and privacy constraints.

## Community path

The planned next step is an Extension Proposal issue in
`a2aproject/A2A`, requesting community review and a maintainer sponsor for an
`experimental-ext-zk-a2a` repository under the A2A organization.

## Authors

- Reza Ramezan
- Mostafa Darabi

## License

Apache License 2.0.
