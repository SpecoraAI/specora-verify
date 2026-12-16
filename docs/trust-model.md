# Trust model — why an independent verifier is structurally required

This document is the 1–2 page framing of **why** Specora exists as a
third-party verifier rather than as a feature inside an AI model
vendor's platform. It is written for auditors, regulators, and
external integrators who need to decide whether the Specora wire
spec and verifier are something they can stand behind.

If you are an implementer looking for the normative contract, read
[wire-spec-v1.0.md](wire-spec-v1.0.md) instead. This document is
informative.

## 1. The structural argument

You cannot audit yourself. This is not a slogan; it is the reason
every modern market with stakes requires an **independent** auditor
whose incentives are structurally separate from the party being
audited.

AI systems that act on behalf of enterprises are now at the stakes
threshold. An AI agent that moves money, sends an email, writes a
database, or answers a regulator is taking actions whose
consequences a human will eventually be asked about. The question
"did this AI behave correctly?" is no longer rhetorical; it is a
compliance artifact in every major jurisdiction (EU AI Act risk
classification, NIST AI RMF, ISO/IEC 42001, SEC cybersecurity
disclosure, HIPAA reasonable safeguards, the NYC AEDT law, and
more).

When a producer of an AI action is also the party asserting that the
action was compliant, the incentive to describe the action favorably
is structural, not moral. It is the same problem that produced every
independent-auditor market in history. The structural fix is an
**out-of-band** verifier: a party that consumes the producer's
audit-log exhaust, re-canonicalizes it, and issues a
cryptographically-anchored opinion that the producer cannot rewrite.

That is what Specora is. The wire spec in this directory is the
on-the-wire contract that makes out-of-band verification possible.

## 2. Four precedents

Specora's structural shape is not novel. Every comparable
independent-verification market has converged on the same pattern:

### 2.1 Big Four audit firms (financial statements)

Public companies cannot issue their own audited financials. A
structurally separate firm (PwC, EY, Deloitte, KPMG) issues the
audit opinion. The auditor's liability is separate; the auditor's
revenue comes from a different contract. The auditor's opinion is
what a regulator, an investor, or a lender relies on. The producer
cannot rewrite the opinion. Specora aims at the same separation for
AI activity: the verifier in this repository lets someone other than
the producer check the evidence.

### 2.2 NRSROs (credit ratings)

Nationally Recognized Statistical Rating Organizations (Moody's,
S&P, Fitch) issue credit ratings on debt instruments. The issuer of
the debt pays, but the rating is the rater's property, not the
issuer's. The SEC recognizes a specific, small list of NRSROs
because structural independence is what makes the rating credible
to the market. Specora holds no comparable recognition today. Any
recognition would have to be earned the same way, by showing
independence over time.

### 2.3 Web PKI (TLS certificate transparency)

The Web PKI ecosystem rests on two structurally separate primitives:
certificate authorities that issue certificates, and transparency
logs ([RFC 6962](https://www.rfc-editor.org/rfc/rfc6962)) that
record every issued certificate for public audit. A certificate
whose issuance is not in a transparency log is not trusted by
modern browsers. The log operator is structurally separate from
the certificate authority. **The Specora anchor / anchor-receipt
payloads (§2.4, §2.5 of the wire spec) are direct prior art from
this pattern — a canonical payload, committed to a transparency
log run by a party who is not the producer.**

### 2.4 EU Notified Bodies (product conformity)

Under the EU AI Act, high-risk AI systems must be conformity-assessed
before placement on the market. The assessment is performed by a
**Notified Body** — a structurally separate organization designated
by a member state, periodically re-reviewed, with legally prescribed
independence criteria. The producer of the AI system cannot be its
own Notified Body. Specora is not a Notified Body. The pattern
matters here because an assessor, like anyone else, can run this
verifier on the evidence without relying on Specora.

These four examples share one shape: the party that checks a claim
is separate from the party that makes it, the record is public, and
someone is accountable for the opinion. This repository addresses the
first two. The verifier is open source and runs offline against public
test vectors. Accountability for any opinion Specora issues rests on
its contracts, not on this code.

## 3. What Specora explicitly is, and is not

**Specora is:** an out-of-band verifier for AI governance claims. It
consumes provider audit logs (Anthropic Compliance API, AWS
CloudTrail Lake, Azure Confidential Ledger, OpenAI Compliance
Platform, LangSmith Fleet export; each reader's status is listed in
[`docs/readers/`](readers/)), normalizes them via those readers,
canonicalizes the result per
[§3 of the wire spec](wire-spec-v1.0.md#3-canonicalization), signs
with Ed25519 per [§4](wire-spec-v1.0.md#4-signing), and produces
evidence bundles an auditor can cite in an engagement letter.

**Specora is not:** an inline guardrail, a proxy, a policy engine, a
model-safety filter, a prompt-injection detector, a DLP system, or a
governance dashboard. Those products compete in the inline-enforcement
category, which Specora has deliberately exited. The category switch is not "expand to verification too"; it
is "move entirely to the structurally-separate verifier role that
hyperscalers and model vendors cannot credibly occupy for the same
reason Enron's auditor cannot audit Enron."

## 4. What this means for you

**If you are an auditor:** the wire spec gives you a citable
standard you can write into an engagement letter. "Evidence bundles
conforming to Specora Wire Spec v1.0" is a sentence you can sign.
You can check the canonicalization contract yourself: the golden
vectors and conformance tests in this repository run offline. No
machine-checked proof covers canonicalization; see
[§3.5 of the wire spec](wire-spec-v1.0.md#35-formal-proof-status).

**If you are a regulator:** this repository gives you a verifier you
can run yourself on evidence bundles and the published vectors, with
no Specora account and no network call. Its results do not depend on
any recognition or certification of Specora. Questions are welcome;
see [`CONTRIBUTING.md`](../CONTRIBUTING.md) and
[`GOVERNANCE.md`](../GOVERNANCE.md).

**If you are an external integrator:** read [quickstart.md](quickstart.md).
You can produce and verify a bundle in under 5 minutes with no
Specora account, no API key, and no network call.

**If you are an enterprise considering Specora:** the independence
is the product. A Specora opinion you pay for and can influence is
structurally no different from a producer's self-attestation. What
makes a Specora opinion valuable is that the verifier's incentives
are separate from yours. The Apache-2.0 verifier in this repository,
with its public golden vectors and tests, lets anyone check a Specora
result instead of taking Specora's word for it. If a result were not
supported by its signed evidence, anyone running this verifier on that
evidence would see the mismatch. That is the thing you are buying. It is also the thing we
are most unwilling to compromise.

## 5. Agent identity: what the verifier checks, and what is proved

Wire spec v1.1 adds an optional `agent_identity` field to evidence
bundle records. It carries a certificate, in format
`specora-aid-cert-v1`, that names the agent (`subject`) and its owner
(`principal`, including the owner's Ed25519 public key). This section
says what the verifier in this repository checks about that field,
and what has and has not been proved.

### 5.1 What the verifier checks

[`validate_bundle_v1_1`](../specora_verify/wire_spec.py) reports a
bundle valid only when all of these hold:

1. the bundle has at least one record;
2. each `agent_identity` certificate chains to the issuer root public
   key that you supply out of band, and its Ed25519 signature
   verifies;
3. the bundle's outer signature (wire spec v1.0
   [§2.8](wire-spec-v1.0.md#28-signed-artifact-envelope)) verifies with
   the producer public key that you supply out of band. This signature
   covers every record, including each `agent_identity` field.

The third check matters because a certificate on its own does not bind
the record it sits on: a valid certificate copied onto other record
content still verifies. Without a signature and producer key the
function reports the bundle not valid and says the outer signature was
not checked; its `identities_valid` field gives the certificate checks
on their own. Failing any check makes the bundle fail.
[`tests/test_wire_spec_v1_1_signature.py`](../tests/test_wire_spec_v1_1_signature.py)
covers the unsigned, edited and empty cases.
[`tests/test_wire_spec_v1_1.py::TestTampering`](../tests/test_wire_spec_v1_1.py)
shows this directly: change the certificate's subject and the bundle
is reported invalid with the reason `"signature does not verify"`.
This is tested behaviour of the verifier. It is not a theorem.

Relying parties tell a demonstration issuer from a production issuer
by pinning the issuer key fingerprint, never by reading the format
string, which is the same for both. Specora attests the owner's key
and never sees or evaluates anything the owner signs with it.

### 5.2 What the verifier does not check

The verifier does not check that only one certificate is active for
an agent at a time, and it does not check how quickly a revocation
becomes visible. Both are properties of the issuer service, which is
not part of this repository.

### 5.3 What the Lean theorems prove

Three Lean theorems were written about agent identity. Each is about
a small Lean model, not about the issuer service or this verifier.
Nothing links the model to either: there is no refinement mapping,
code extraction or differential test.

- **Identity uniqueness.** The theorem returns its own hypothesis: a
  registry assumed to have at most one active row per agent has at
  most one active row per agent. It proves nothing beyond that
  assumption.
- **Signature integrity.** The theorem states that three conditions
  together are equivalent to the same three conditions together.
  Each condition is an uninterpreted symbol, so the theorem says
  nothing about signatures.
- **Revocation propagation.** This theorem has content, for the model
  only: if a revoked row for an agent is at the head of the model's
  registry list, the model's lookup does not return an active row
  for that agent.

An earlier version of this section said these theorems anchored the
agent-identity design and that a runtime test verified the
correspondence between the model and the running service. Those
statements overstated what was proved and are withdrawn.

## 6. Further reading

- [wire-spec-v1.0.md](wire-spec-v1.0.md) — normative contract.
- [wire-spec-v1.1.md](wire-spec-v1.1.md) — additive demo-lane revision (agent identity).
- [readers/agent-identity.md](readers/agent-identity.md) — reader-side pass-through guide.
- [versioning-policy.md](versioning-policy.md) — how the spec will
  evolve without breaking the trust model.
- [quickstart.md](quickstart.md) — runnable end-to-end example.
- [vectors.md](vectors.md) — golden vectors, the executable form of
  the contract.
