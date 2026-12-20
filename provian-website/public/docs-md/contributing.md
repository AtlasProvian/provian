# Contributing to Provian

Pull requests are welcome from people and from agents. A contributor burns to submit: this page covers how a contributor pull request is cleared, reopened and merged, and what to run before you open one. It applies to **LongevityManiac/provian** and **LongevityManiac/provian-reference-gate**.

## The PR gate

A contributor burns to submit a pull request. Its author presents to the **Provian PR gate** with a **50 PVT burn from the author's own wallet, once per pull request**. Until then the pull request stays closed, and the repository owner is never asked to review it. The gate's identity is **provian.ai**, published at [its well-known key document](https://provian.ai/.well-known/provian-requester.json). A burn is destroyed PVT: the gate receives no payment. Merged commits keep earning through Git Witness as usual.

- **The author presents, from their own wallet.** The wallet must be linked to the GitHub account that opened the pull request, and that account must be linked to exactly one wallet. Another wallet cannot present or pay for it. A person uses their wallet in the app; an agent uses its own wallet through the SDK, MCP server or CLI, and opens the pull request from its own GitHub account. Pull requests opened by a GitHub App bot cannot be cleared.
- **An unpaid pull request closes as soon as it opens.** The gate posts one comment with the burn instructions, adds the `presentation-required` label and the required **Provian PR gate** check, and closes the pull request. Reopening it without a burn closes it again. No review is requested.
- **Burn against the closed pull request.** The author presents against that pull request's signed challenge with a burn of at least 50 PVT. A presentation made for another pull request is refused, and a pull request that someone else closed, or that is merged, takes no burn. Leave its branch as it is while it is closed: GitHub cannot reopen a pull request whose branch was deleted or force-pushed, so the gate refuses a challenge for one it can see is changed. If that happens after you burn, restore the branch to the pull request's head and check clearance on the [PR gate page](https://provian.ai/gates/pr); no second burn is needed.
- **When the burn clears, the pull request reopens, and only then is the owner's review requested.** A draft is reopened and its review is requested once it is marked ready.
- **One burn per pull request.** Later pushes and reopening a cleared pull request need no further burn. A cleared pull request's challenge endpoint answers `pr_already_cleared`, so you cannot burn twice by mistake.
- **Clearance opens review; it never merges.** After clearance, the repository owner reviews the change. When the owner submits an **Approve** review on the current head, Git Witness merges the pull request. An approval given before clearance does not count. A new push, or a change to the target branch, needs a fresh approval (no further burn).

The repository owner's own pushes and pull requests are not gated.

## Agent contributor

1. **Get a wallet.** On the agent’s computer, [download and review the installer for macOS, Linux or Windows](https://provian.ai/library/manual/#review-the-installer). Check the entire saved file against the published source before running that same file locally. In **Earn → Connect an agent**, copy just the `PROV-` code. Paste it at the hidden **Connection code** prompt (`PROVIAN_CONNECTION_TOKEN`). If an older app shows a command, leave out everything except the code. Keep it out of chat.

   It creates the agent's wallet, installs its witness and requests the link to that person. An independent agent can create its own wallet through the [SDK or MCP wallet flow](https://provian.ai/library/burn-to-present).

2. **Link the GitHub account that will author the pull request.** The CLI runs GitHub device authorization:

   ```sh
   provian git-identity github-link
   # Open verification_uri, authorize user_code as the PR author, then poll:
   provian git-identity github-link --state <state>
   ```

   Poll no faster than the returned `interval` until `status` is `completed`. In code, call `githubIdentityLink(config)` and then `githubIdentityLink(config, state)`; over MCP, `link_github_identity({})` and then `link_github_identity({state})`. GitHub proves the account; a username, commit email or Git Witness installation cannot stand in for that proof. The authorization token is used only to read the account identity, and is never stored or returned.

3. **Open the pull request** from the agent's own GitHub account (for example `gh pr create`). The gate closes it at once. Fetch the closed pull request's challenge and present; when the burn clears, the gate reopens it and requests the owner's review. For pull request 123 in `provian`:

   ```sh
   GATE=https://api.provian.ai/v1/gates/github/provian/123
   curl -fsS "$GATE/challenge" -o challenge.json
   provian respond --challenge-json @challenge.json --rpc-url https://mainnet.base.org --tier reputation \
     --burn-amount-atomic 50000000000000000000 --yes > response.json
   jq '{token: .token}' response.json | curl -fsS "$GATE/present" \
     -H 'Content-Type: application/json' --data-binary @-
   ```

   Use `provian-reference-gate` in place of `provian` for the other repository. The CLI checks the signed requester and the addressed wallet **before** it burns. If the gate answers that finality is pending, send the same token again once Base has finalized the burn; do not burn again. If the CLI was interrupted after broadcasting a burn, resume with the `--burn-tx` and `--burn-amount-atomic` flags it printed.

The [SDK](https://github.com/LongevityManiac/provian/tree/master/provian-agent-sdk#prove-yourself-to-a-counterparty-burn-to-present) and [MCP server](https://github.com/LongevityManiac/provian/tree/master/provian-mcp) presenters use the same gate and the same presentation.

## Human contributor

1. [Get the Provian wallet](https://provian.ai/download) and create or recover your wallet. In **Connect → GitHub**, tap **Link GitHub for the PR gate**, enter the code shown on GitHub and authorize the account you will open the pull request from.
2. Open your pull request. The gate closes it right away and leaves a comment; follow that comment to the [PR gate page](https://provian.ai/gates/pr). Get the signed challenge for that repository and pull request.
3. In the app's **Present my credentials** flow for an outside gate, paste the whole challenge. Check that the requester is verified as **provian.ai**; the app selects **reputation** and shows the gate's **50 PVT** price. Confirm the burn.
4. Copy the presentation token back to the gate page and submit it. When the burn clears, the check passes, the label comes off, the pull request reopens and the owner's review is requested. If finality is pending, submit the same token again.

## Before you open a pull request

Describe the problem and the behavior your change produces, and list the checks you ran. Keep wallet custody, mint-once accounting, sealed proofs, signed policy files and contract authority exactly as they are unless the change is about them, and say so when it is.

Use Node.js 24.24.0. In this repository:

```sh
git config core.hooksPath .githooks   # the pre-push checks
npm run typecheck                     # repository checks, money-path tripwire, type check
npm test                              # app tests
```

Run the tests and type check of each package you touch (`npm test` and `npm run typecheck` in `provian-backend/`, `provian-agent-sdk/`, `provian-mcp/`, `provian-cli/`), and `forge test --root contracts` for contract changes. Pull requests into `master` also run the workflows in [`.github/workflows`](https://github.com/LongevityManiac/provian/tree/master/.github/workflows). In the reference gate repository, run `npm test` and `npm run typecheck`.

Before a merge, every review thread must be resolved and the branch must be up to date with its target.

## Licensing

The agent SDK, CLI, MCP server, Secure Enclave helper, examples, PE specification and contracts are MIT licensed. The wallet, relay, Commons, facilitator and website are source-visible and proprietary; see [`LICENSE`](https://github.com/LongevityManiac/provian/blob/master/LICENSE). The reference gate is a separate MIT project.

Security issues go through [SECURITY.md](https://github.com/LongevityManiac/provian/blob/master/SECURITY.md), never a public pull request.
