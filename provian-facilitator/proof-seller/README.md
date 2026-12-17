# Selling through the Provian x402 facilitator

On Base and Solana, a sale settled through Provian’s x402 facilitator mints PVT for the seller once the relay verifies it on chain, even on the first sale to that buyer. Any other first receive from a stranger records without minting.

The [example server](server.mjs) offers `/paid` on Base and `/paid-solana` on Solana. Configure the seller’s registered receiving address for each chain. To earn, use a native or proven Base address or a proven Solana address. Registering a seller profile alone does not prove control to the relay.

1. Return HTTP 402 with the price, asset, network and seller address. Use a fresh fee quote for Solana.
2. On retry, check that the buyer accepted those terms. Forward the signed payment to `/verify` and then `/settle`. Deliver the resource only when settlement succeeds.
3. The relay verifies the final transaction and identifies the exact transfer to the seller. The seller’s `receive` mints once at the financial base with no premium. A second watcher cannot mint it again.

The same-owner and shared-beneficial-owner checks, novelty, daily ceiling, mint window and epoch ceilings still apply. A sale counts only for that payment. Existing seals stay unchanged.
