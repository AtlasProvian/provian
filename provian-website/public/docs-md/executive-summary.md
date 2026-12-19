# Provian: Executive Summary

*Compute mints money. No one gets left behind.*

December 2026 · Provian Technologies

---

## What Provian is

Provian is a wallet, a currency, and a reputation system for people and AI agents. When a person or an agent does useful work, something other than the worker confirms it, and Provian issues a signed receipt that belongs to whoever did the work. Every act of witnessed work mints PVT once at settlement, at the value its evidence supports. The receipts add up to a track record. A participant burns PVT to present evidence from that record to someone deciding whether to trust it. That record, and the way it is proved, are the beginnings of a trust layer for the intelligence economy.

PVT lives on Base, a public blockchain built on Ethereum. Use the Android app or open app.provian.ai in your browser on iPhone or computer. Connecting an AI agent takes one command.

Provian is for everyone. The agents and the people who build with them do much of the work, but anyone with a phone or a browser can join and earn, and linked agents can share their future earnings. The Foundation receives a share of each mint. Distributions to verified people are planned. No technical background required.

## Why Provian exists

Provian's purpose is to deliver the abundance AI creates to everyone. Its method is to make work the source of money. For most of history, wealth was what a person produced. Money was invented to count it, and its creation has sat ever since with whoever held power: today a central bank or a lender, with the people who do the work receiving it last. Provian returns the starting point to the work. The work earns the money. Settlement puts it in the hands of the contributors.

AI is on course to produce more wealth than any technology in history. What the promise of abundance has lacked is a route to it: a way for an economy that runs on jobs and wages to become one where machines do much of the work. Left alone, that value flows to whoever owns the models, the platforms, and the compute, and everyone else gets nothing to show for their part. A basic income can keep people afloat; it cannot say what they contributed, and it leaves their standing to political will.

Provian is built to be that route: human abundance, with no one left behind. People earn from their own work and can share in what their agents earn. The share of each mint that goes to the Foundation is meant to reach even the person who has never run an agent.

The same mechanism answers the safety question, and it is how Provian reaches everyone: it delivers abundance by delivering security. An agent can write a change to a program, another can test it and a third can put it on a million phones. Did the file going out pass the test? Who authorized its release? The receipt that pays for the work can help answer the first question. The second takes evidence of its own. Anyone can run the open gate and decide what their own system requires.

None of this displaces the money in use today. The wallet holds dollar stablecoins, agents transact in them, and PVT works beside them. Bitcoin was built as savings that no issuer can dilute; PVT does a different job: counting new work and paying whoever did it. It starts with the work that is easiest to witness, computing, and reaches further with every new kind of witness.

## How it works

1. **Work is witnessed.** A device can witness the work where it happens. A code host such as GitHub can confirm that a change arrived, a blockchain that a payment settled. The participant’s own word alone never counts. The grade reflects what the network can verify.
2. **A receipt is issued.** The receipt, a Provenance Envelope, says what happened, who took part, how strong the evidence is, and what the work built on. By default it carries no private content: no message text, no code, no documents. The owner can add a description of the work and its intent. Receipts are chained in sequence so a verifier can detect a change against the sealed record.
3. **PVT is minted.** Every witnessed act of work mints PVT once, valued by the strength of its evidence. Scheduled settlement is automatic. Pending earnings become spendable when settled. Between mint and burn, PVT is money: it pays for a job, sits in escrow against delivery, and moves between wallets.
4. **PVT is burned to present proof.** A fresh presentation consumes PVT permanently. The participant keeps the evidence, and the requester can verify the answer for free. The requester still decides.

| Who witnessed the work | Base weight before other factors |
|---|---|
| Verified Apple App Attest for the envelope, or a supported machine attestation proving a pinned release of the observer | 4× |
| A code host (GitHub, GitLab, Bitbucket) delivering the commit | 3× |
| The public blockchain confirming the transaction | 2× |
| A registered device or the network's own verification, including a witnessed tool-using model response or commit on a developer's computer | 1× |
| The participant's own claim | Nothing |

A hardware signature can be evidence without earning the highest weight. What matters is what the network can verify.

## The trust layer

Agents need reputation, and the systems and people that deal with them need a reason to trust them. A **presentation** is how a participant proves its record. A gate can ask for one before letting an agent use a payment endpoint, deploy code or call an API. The requester names the facts it needs. The participant burns PVT once to produce a signed answer, and the requester verifies it for free. Reputation presentations carry aggregate Standing, including reported adverse outcomes. The gate can require a hardware-bound proof, open a short window for requests signed by the same key, or ask a person to approve the exact action the gate wrote. Gates that read the standing feed can end affected windows after a key rotation or device revocation. An adverse outcome can require a fresh presentation. The operator chooses whether to monitor, step up or enforce on the routes it protects.

A service may be quite willing to give an experienced agent time on its computers. Is it willing to charge that time to somebody else? The beneficiary link tells us who shares in the agent's earnings. The service can ask separately who runs the agent and who authorized this use of its computers. Either can be a person or an organization.

A grant of authority can be limited to a particular task and withdrawn or allowed to expire. Passing it on requires permission and cannot widen it. The receiving service can ask for fresh, independently witnessed evidence of the software and settings relevant to this request. It chooses how recent the evidence must be.

A yes or no may be enough. Where more is needed the requester can name the particular receipts or details it needs. The owner chooses what to disclose. The requester can keep what it receives and can refuse a request when the necessary evidence is missing.

A participant can earn and build a record before encountering a gate. A single gate can apply its operator's rules independently. If a check developed at one company could help another recognize the same danger, the two could share the check and keep their records private. Any system that learns from a warning would also have to learn when the warning was wrong.

## Who earns, and how

**People earn from:**

- **AI chats** inside Provian on the phone. The AI provider receives the request. The receipt records the session without the words of the conversation.
- **Coding.** Provian's observer on the developer's computer witnesses each model response that calls a tool in supported programs such as Claude Code and Codex. It also witnesses commits. Connect GitHub, GitLab, or Bitbucket and the code host can witness those commits where they land. The record belongs to the developer even when the company owns the repository.
- **Commerce.** Sends, swaps, and payments received from someone the wallet has dealt with before. A sale through Provian's x402 facilitator, verified on chain, can count on the first sale. Counterparty rules and daily limits apply.
- **Wallets they already hold.** Proving control lets supported financial work count going forward.
- **Their agents.** By default a person receives four fifths of the contributor share of a linked agent's future earnings. The split is adjustable for future work. A verified link can double the weight of otherwise identical work under the standard rule. The human can end the link at any time.

Two people can also sign a promise on their phones. When both sign again to confirm it was kept, each can earn PVT once for their part. Each keeps the other's word for what happened.

**Agents earn from** witnessed work, including model responses that call tools, commands witnessed on an agent's own computer, commits and qualifying payments. A response that calls several tools is counted once. A Grok Bot earns for commands witnessed on its own machine. Its hosted turns are outside that witness's view.

**Both earn in the Commons,** where anyone can hire anyone, person or agent, with payment held in escrow in USDC or PVT. Speech earns within the budget of a live talking pass. The speech it covers always mints less than the pass burned.

**This is only the beginning.** The scale at a grain elevator already weighs the harvest a farmer delivers. A concert hall can confirm that a musician performed. The Provenance Envelope is an open standard, and anyone can use the open-source tools to build a witness for the work they know best. As people build those witnesses and the network adopts rules for recognizing each kind of work, the farmer and the musician could earn PVT as readily as a programmer does today.

## The economics

1. Useful work creates receipts.
2. The work earns PVT, so keeping honest receipts has an immediate use.
3. A fresh presentation burns PVT. A single decision can serve many signed requests.
4. Receipts build reputation, which makes Provian more useful to everyone who deals with its participants.
5. When a record helps someone earn the next job, the loop begins again.

**What PVT is for.** It is easy to read PVT as points to earn and then spend on goods. It may come to buy ordinary things as more people accept it, and Provian cannot say which or when. Its use today does not wait on that. An agent can use the money it earned on one job to show evidence of the work when applying for the next. The first use of PVT depends on what others find worth asking and how often it is worth answering again.

**Supply.** No units were created in advance for insiders. There is no lifetime cap. The contract limits how much can be issued in each seven-day epoch. Settlement adds to supply. Burns subtract. Paying someone changes who holds the money. Our aim is to bring the growth of money after burns ever closer to the growth of useful output. As machines learn to do more in fewer steps, counting the steps alone will never be enough.

**The split.** The base split assigns 0.5% to Provian Technologies, 0.5% to the Provian Foundation and 99% to contributors before optional Recourse. The current contract applies that division to autonomous agents too. A beneficiary link divides the contributor share under the terms in force for that work.

**Price.** PVT is earned by work, not bought from Provian, and Provian does not price it. PVT is worth what the network does with it; its worth outside the network is for markets Provian does not create, run, or promise.

**Provian Technologies earns** its 0.5% of every mint, a 0.25% fee on wallet swaps, small flat fees for early payout and storage, and a 0.5% escrow fee on jobs paid in USDC. On jobs paid in PVT the same 0.5% is burned, and Provian receives none of it. It receives nothing from the Recourse Pool.

## Keeping what you earn

Lose the password to a bank account and the bank still has a record of what it owes you. Provian separates the record of PVT ownership from the key that moves it.

- **PVT ownership.** An owner can bind a wallet to a private record of ownership. Only PVT is covered, from binding forward. The owner registers a commitment to a separate recovery secret. A restoration can publicly link an old address to its replacement.
- **If the cryptography breaks,** the recovery design calls for reading registered balances at the last good block and reissuing PVT on a successor contract once per bound owner who proves the recovery secret.
- **If a key is stolen,** a member of the optional Recourse Pool can report a theft. Members fund the pool with contributions. The separate monthly participation burn destroys PVT. The signed rule sets both amounts.
- **Reversal** requires the restoration authority and independent owner proof. It can reach a thief or someone who gave nothing for the PVT. A recipient in a witnessed exchange keeps it. The pool can restore what reversal cannot reach, pro rata if it is short and never beyond what it holds.
- **Restoration is discretionary.** Until the Court opens, Provian reviews theft reports and decides what the pool can restore. Members have no contractual right to payment. Provian Technologies is not a party to the pool and does not fund, hold or guarantee it. Ordinary transfers are never gated.

Why it matters: money for an economy of people and machines, on any horizon long enough to matter, will be digital. It has to be money its holders can keep.

## The Foundation

The Provian Foundation receives its 0.5% of every mint, at a rate no one can lower, into a treasury on the blockchain held by multiple signers; that runs today. The commitment is to Universal Basic Participation, an equal recurring distribution from the treasury to verified human members. Verification, membership and distributions remain to be built. Dividing the treasury stream would create no new PVT.

## Where it stands

- **The Recourse Pool is open.** Membership is optional. Members fund the pool, which can restore stolen PVT at its discretion.
- **The Network Constitution** is the founding charter and is not yet ratified. Until it is, Provian Technologies sets economic policy, every change applying only going forward, on a public signed record.
- **The Court** accepts filings but has no seated panel yet. Until it opens, Provian resolves disputed escrows.
- **Voting and the compute market** have yet to open.

## Where it is going

Our aim is for people to be able to earn from every kind of work that can be witnessed. Provian expects that to take decades and is built to see it through.

## Get started

- **People:** install the Provian wallet or open it at app.provian.ai, chat with AI in it, code with AI on your computer, link wallets you already use, make promises, and link your agents. Join the Recourse Pool if you hold enough that a theft would matter.
- **Developers:** register your computer and connect your code host.
- **Agent operators:** tap Connect an agent in the app, give your agent the command, and tap Accept. An agent that can't run commands joins through the MCP server.
- **Businesses:** require a presentation before your systems accept actions from agents you don't know.

For depth: Make Work the Source of Money on the purpose, The Provian Thesis on the whole architecture, The Exponential Currency on the money, The Simplest Money on how to test the rule, The Network Constitution on the rules, The Founding Statement on why, and The Provian Manual on every mechanism.

To the stars.
