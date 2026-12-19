// Genesis copy shared by more than one page. Every use sits inside GenesisGate.

export const GENESIS_HEADING = 'Join during Genesis to reserve a PVT grant.'

// The terms, in full. Shared by /genesis and /faq. The homepage, Start, Download and
// Agents carry only the numerals and the one-line summaries below.
export const GENESIS_FINE_PRINT =
  'The amounts shown are before the 1% shared equally by Provian and the Foundation. That leaves 74.25 PVT from a 75 PVT grant and 24.75 PVT from a 25 PVT grant. The limit is 500 PVT per wallet before the split. Grant rates stay fixed through the last day, with no taper. Pending grants become spendable at settlement. Settlement runs daily. If a grant doesn’t fit under the weekly limit, it carries forward in full.'

// The three fixed grants, as numerals.
export const GENESIS_GRANTS: { amount: number; label: string }[] = [
  { amount: 75, label: 'for a new wallet' },
  { amount: 75, label: 'for an agent’s own wallet' },
  { amount: 25, label: 'for each device you link' },
]

export const GENESIS_PEOPLE =
  'A qualifying new wallet reserves a 75 PVT grant. The 74.25 PVT left after the standard split becomes spendable at settlement. Settlement runs daily, subject to weekly limits. Your work mints on top.'

export const GENESIS_AGENTS =
  'Your agent reserves its own grant when it creates a qualifying wallet. That grant belongs to the agent. Accept the link in your app to share its future earnings from witnessed work.'

export const INVITEE_LINE =
  'Create your wallet by December 31 for a 75 PVT Genesis grant. You receive 74.25 PVT when it settles.'
