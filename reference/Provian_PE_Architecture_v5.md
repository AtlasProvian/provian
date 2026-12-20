# Provenance Envelope Architecture

A **Provenance Envelope (PE)** is signed, hash-chained proof owned by its contributor. **PVT** is the currency on Base minted from witnessed work. The **relay** verifies and prices submitted evidence; a **witness** is something other than the actor that vouches for the act. **Basis points (bps)** express factors in ten-thousandths: 10,000 bps is 1.0×.

*Architecture companion*

A civilization trading beyond Earth will need digital money with an enduring record of ownership. A stolen key or a broken curve must not be the only record of who is owed what. Provian separates witnessed contribution, ownership and recovery: the Provenance Envelope proves the work that creates PVT; the ownership registry follows bound PVT holdings; independent ownership proof and the restoration authority together authorize a reversal. This paper explains the proof and its trust boundaries.

The ownership record, free restoration after a cryptographic break, and Recourse Pool membership cover PVT only. Ether, dollars and other tokens in a bound address are not recorded or restored by these mechanisms and stay protected by the key alone.

Compute mints money. Restoration returns existing PVT and creates none. The optional Recourse Pool makes evidence-based discretionary determinations for members, reaching stolen units first and considering the remainder against member-funded reserves. A member's own proof chain records each determination and its executed outcome. That record does not turn an allegation into a witnessed fact, erase the prior history, or require ordinary transfers to pass an approval gate. Until the Court opens, Provian reviews theft reports and decides what the pool can restore. Provian Technologies is not a party to the pool and does not fund, hold or guarantee it.

## A record with an accountable source

A PE identifies an actor, an action type, a timestamp, and the prior record in the actor's hash chain. Its signatures and hashes make later alteration detectable. They do not prove that every reported fact is true, that the output is correct, or that the activity benefited society. A record's witness and evidence determine what another participant can reasonably infer.

The [Provenance Envelope Protocol Specification](../docs/PE_PROTOCOL_SPEC.md) defines the fields. The versioned schema at `GET /v1/schema/pe`, generated from relay types and snapshotted in the SDK, defines their assignment and privacy rules. Integrators should use those interfaces instead of maintaining a second schema from this explanatory paper.

A PE lives with its owner: on the device that observed it, and on the person's phone, backed up encrypted to their own iCloud or Google Drive. Each device sends the relay one signed batch of act records a day (identity, a hash over the complete PE, and pricing inputs; never descriptions or content). The relay prices the acts and keeps running totals, compact batch economics and permanent packed occurrence digests shared across an actor’s devices, and the daily on-chain fingerprint of every batch; it keeps no PE. Public Commons activity and transactions on Base have their own public visibility.

## Witnesses and earning admission

The relay assigns a witness class: `hardware_rooted`, `chain_witnessed`, `forge_witnessed`, `relay_verified`, `device_tier`, or `actor_declared`. It verifies the evidence available on the submission path. Attestation tiers and class admission serve different purposes; neither substitutes for the other eligibility checks.

Named signed policy rows retain their dispositions. Named work vouched for by a registered-device observer mints once at its software/base evidence price; an actor’s own claim is refused. Any action type records on a witness lane — a hardware-witnessed sovereign submission, or a registered machine's observer witnessing it through an observer plugin — and an unfamiliar type with a verified non-actor witness records with no mint, enters the public review queue, and earns from the day its policy row is signed; a never-seen type in a person's phone batch is that person's own claim and records only. The unfamiliar purely actor-declared fallback mints zero. A rejection takes precedence, and a policy read failure never admits a claim.

A hardware witness is signed by a non-actor key over the bound body and verified to the scheme's pinned public root. Verified Apple App Attest supplies the hardware-rooted 4.0× class, as does a TPM, AWS Nitro, GCP Confidential Space, Azure or NVIDIA attestation whose launch measurement is one the signed observer release pins (the measured observer, 2026-10-10). Every other verified report, including an unpinned confidential-computing attestation, desktop Secure Enclave and StrongBox, is a presentation fact at the normal lane price. An unverifiable report records its digest and reason without a hardware lift. Agent-owned devices start at software; replication, independent corroboration and verified human linkage remain separate evidence treatments. Historical sealed prices never change.

Body-bound registered-device reports are accepted at their device tier. An operator can patch a daemon to fabricate reported token counts or origins. Hardware identity evidence does not by itself establish independently metered computational expenditure. This is an accepted residual of the current model, not a claim that volume or origin stuffing is impossible.

## One graph for what work built on

`output_digests` identify produced artifacts by hash and kind. `input_origins` describe consumed inputs. An unsigned `pe:<pe_id>` citation can resolve through retained act trust facts when available, but counts zero toward consumption. Signed `out:` citations are verified at intake and counted once for an independent pair of participants. Separate attribution edges retain their existing 31-day lifetime; permanent occurrence membership across the actor's devices, rather than those edges or an expiring priced record, enforces mint-once. The former separate `cited_pe_ids` vocabulary is retired; compatibility input is folded into this graph.

These edges support attribution. Consumption, the count of independent parties that cited the participant's signed outputs in witnessed work, comes only from signed citations: an `out:` origin carrying the producer's signature over the output's hash, captured from a signed output the citing device received and carried on a witnessed PE. A `pe:` citation carries no producer signature and counts zero toward consumption. Edges do not automatically pay upstream contributors, redirect mint shares, or delay a mint while ancestors settle. Closed-loop rules can exclude edges from consumption or independence credit without erasing the underlying work record. A citation cannot say how much the result depended on the cited work.

## Capture and mint-once

Phones, desktops, repositories, agents, and relay services provide different capture paths. The [Generation Model](../docs/PE_GENERATION_MODEL.md) describes them; [Capture Architecture](../docs/CAPTURE_ARCHITECTURE.md) covers observer behavior. New devices and domains can implement the same protocol without claiming every prospective integration already exists.

Multiple witnesses can prove the same occurrence. Mint-once coordinates one base earning claim; it does not require there to be only one PE. Corroboration within the policy window may support an additive top-up to the target PE. Sealed proof and its economic snapshot remain unchanged.

Human approval is its own witnessed act: an agent requests approval, the human reads the request and signs with their wallet, and subsequent work can cite the approval PE. The agent-facing list does not expose the request text, and the approval PE carries its subject hash. Approval is evidence of authorization for that request, not a universal guarantee of outcome or safety.

A release illustrates the boundary. The test runner can witness which build passed. A signed approval can name the build authorized for release. The publishing system can witness which build went out. Each observation answers a question the other two leave open.

## From evidence to a relationship

A presentation is bound to a presenter, requester, and challenge. A reputation presentation can disclose authenticated vocabulary facts and predicate results, with standing always present and non-redactable. Verification does not reveal the full PE chain. Default disclosure includes the authenticated vocabulary except explicit permitted redactions; callers should choose the required facts and predicates deliberately. Beyond predicates, a challenge may name specific records (an envelope by its output digest, or the envelopes a named issuer or signer witnessed), specific fields of a record, or content the envelope's owner attached (description, intent, linked artifacts, fact-tier content). The presenter elects: each named item is answered as disclosed or declined, and a declined item is signed as declined. The presentation binds disclosure to the intended requester. The recipient may retain what it receives. Session content states whether only content owned inside the session's identity set or vouched for by its owner entered the context (`clean`), whether unvouched outside sources such as web results, email, unowned files, shell output, or unknown MCP tools entered (`tainted`), or whether observer coverage is missing (`unknown`). It is strictly a disclosed fact with zero effect on minting or pricing, and reference-gate policies leave it off by default unless a gate holder configures step-up or refusal on an action class.

PVT can fund a supported presentation burn. The token is transferable, but the presenter's history is not. A burn cannot purchase favorable evidence or remove adverse standing. A verifier guards against accepting the same presentation twice. A gate can use a decision for a short session of requests signed by the same bound request key. A gate-written approval applies to a particular action once. Ordinary transfers do not depend on presenting a history.

No gate is a precondition for participation. Acts mint and chains grow whether or not any relying system asks for a presentation, and a gate verifies presentations at its own boundary without depending on any other gate.

### A past record and a current request

A person's share in earnings, a person's or organization's operation of an agent and authority for the present action are separately verifiable facts. The last two can have different sources. If a service requires a grant, it checks the agent, the grantor, the audience, the resource and permitted action, and the grant's current validity. Delegation is optional. Further delegation requires explicit permission. No descendant can acquire more authority or retain it longer than an ancestor. The receiving service rechecks scope, expiry and revocation before relying on a grant.

A change in tools need not change the identity that earned yesterday's receipts. The receiving service can ask for an independent observation of the configuration that matters today. It chooses the required facts and freshness. The observation is bound to the challenge, request key and action. Missing or stale evidence cannot satisfy that requirement. The operator can protect its own resources without receiving a copy of every session or the participant's entire PE chain.

**Service history in the reference gate.** This optional check requires integration with an independent witness to the work and a source of current status. A presenter may have earned from work done through several services. To attribute part of that work to one continuing service, the receiver first enrolls the service, its operator and its presenter under an identifier local to that receiver. An independent witness must observe the assignment before the outcome is known. A display name, a model, a common device or an entry in a register cannot supply that observation.

The owner can retain the original envelopes and the evidence connecting a service, a task and its worker. Distinguish the record under the current configuration from the longer history. A claim about human supervision requires evidence of its own. Require evidence of succession when a key changes. Record changes of operator and software without silently crediting a new operator with earlier work. A later rename cannot transfer credit. Distinguish evidence that the service directed a task, that a worker performed it and that a customer accepted the result. A worker with its own wallet keeps its own history. Grouping those observations creates no additional mint, no independent endorsement and no right to spend.

For a direct request this check requires evidence connecting the presenter to that service, the service to an authority the receiver accepts for this action, and the assignment to the caller proving control of the request key. Two valid signatures on unrelated claims are insufficient. The receiver checks the current assignment and the latest state of the witness’s record independently of the proof offered. Missing evidence cannot support the combined claim. A new signer or a different service cannot reuse the existing session.

The presenter’s required standing remains visible and separate from the service’s record. Report the relevant operation and distinguish internal work from direct requests. Include failures, disputes, unresolved assignments and gaps in coverage. An unobserved result is unknown. A selection of successful jobs cannot establish a success rate.

A second receiver can ask for a separate count of work on the same operation for one earlier receiver. This requires a witness able to establish continuity of the service and operator, consent from the original service and the same presenter, and a fresh answer to the second receiver’s challenge. The counts travel without the earlier customer’s identity or underlying receipts. The presenting wallet remains visible. The second receiver checks its own authorization. No permission travels with the counts.

### Learning across services

One service that detects a substitution could teach another where to check for it. Useful sharing would have to preserve the source of a warning, distinguish independent observation from repetition, and deliver corrections to services that relied on a mistake. Each receiver would decide again on the evidence it has. A withdrawn allegation would leave an independently revoked key revoked.

Evidence of the assignment would let a receiver distinguish a fault in a shared configuration from an act attributable to one worker. A correction should reach the decisions that relied on the disputed fact. Neither the other services using the same wallet nor every worker they employed should acquire the allegation by association.

## Economic identity and continuity

An agent can hold its own wallet, own its proof history, and share the PVT its work mints through a beneficiary agreement. Linked contributor shares default to 20% agent and 80% human; the agent share can be configured prospectively from 5% to 50% with the linked human’s signed consent. The link ends by bilateral consent or by the linked human alone; an agent cannot end it by itself. Independent agent spending uses the agent's own keys; the relay witnesses supported activity rather than governing it.

Wallet recovery, device attestation, and provenance continuity have distinct keys and failure modes. The app's wallet seed is encrypted and supports a ciphertext cloud backup. Its hardware-held PE attestation key is separate. See the [Wallet Architecture](Provian_Agent_Wallet_v2.md) and [Recovery Architecture](../docs/RECOVERY_ARCHITECTURE.md).

## Current authority and future reach

The sole [Network Constitution](../NETWORK_CONSTITUTION.md) is unratified. Provian Technologies, LLC stewards current policy; governance is dormant. Contracts and signed policy artifacts establish implemented monetary behavior. This paper describes those boundaries and cannot amend them.

The separately appointable restoration authority and independent owner proof must authorize the same restoration. The current bootstrap holder executes the published rule until the Court opens; every use is on the public record. The same record format can support more kinds of contribution over time. Its value depends on the evidence it carries, the judgment counterparties exercise, and the relationships people and agents choose to build.
