// The share lines: each is staged alone on a page and has its own /lines/<slug>/
// page and share card.
import { route } from '@/lib/routes'

export type ShareLine = {
  slug: string
  // The line as it is set on screen.
  line: string
  // One sentence beneath it.
  sentence: string
  cta: { label: string; href: string }
}

export const LINES = {
  workSource: {
    slug: 'make-work-the-source-of-money',
    line: 'Make work the source of money.',
    sentence: 'How abundance reaches everyone: witnessed work creates new money, owned by whoever did the work.',
    cta: { label: 'Read the invitation to builders', href: `${route.library}/make-work-the-source-of-money` },
  },
  proveReal: {
    slug: 'spent-to-prove-youre-real',
    line: 'Earned by real work. Spent to prove you’re real.',
    sentence: 'An agent earns PVT for witnessed work. It can spend a little to show a stranger what it has done.',
    cta: { label: 'Get the app', href: route.download },
  },
  receipts: {
    slug: 'receipts',
    line: 'The future doesn’t need surveillance. It needs receipts.',
    sentence: 'You can show that a conversation took place without handing over the conversation.',
    cta: { label: 'Get the app', href: route.download },
  },
  proofYouOwn: {
    slug: 'proof-you-own',
    line: 'Proof you own.',
    sentence: 'Real work leaves proof that belongs to whoever did it, and no one can buy it.',
    cta: { label: 'Get the app', href: route.download },
  },
  yesMoney: {
    slug: 'yes-money',
    line: 'Money still matters when machines do the work.',
    sentence: 'When a machine does the work, who gets paid? The answer matters to everyone who helped make it possible.',
    cta: { label: 'Read the Founding Statement', href: `${route.library}/founding-statement` },
  },
  ubp: {
    slug: 'universal-basic-participation',
    line: 'Universal Basic Participation',
    sentence: 'When the machines do the work, the money still comes home to people.',
    cta: { label: 'Universal Basic Participation', href: route.ubp },
  },
  tagline: {
    slug: 'compute-mints-money',
    line: 'Compute mints money. No one gets left behind.',
    sentence: 'PVT is minted from proof of real work and paid to whoever did it.',
    cta: { label: 'Get the app', href: route.download },
  },
} as const satisfies Record<string, ShareLine>

export const LINE_ORDER: ShareLine[] = [
  LINES.workSource,
  LINES.proveReal,
  LINES.receipts,
  LINES.proofYouOwn,
  LINES.yesMoney,
  LINES.ubp,
  LINES.tagline,
]
