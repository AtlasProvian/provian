import Link from 'next/link'
import { RecourseResources } from '@/components/RecourseResources'
import { pageMeta } from '@/lib/og'
import { route } from '@/lib/routes'
import signedMembershipRule from '@/data/recourse-membership.signed.json'

function formatWholePvt(atomic: string): string {
  const padded = atomic.replace(/^0+/, '').padStart(19, '0')
  const whole = padded.slice(0, padded.length - 18) || '0'
  const frac = padded.slice(padded.length - 18).replace(/0+$/, '')
  return frac ? `${whole}.${frac}` : whole
}

const BURN_PVT = formatWholePvt(signedMembershipRule.rule.participationBurnAtomic)
const NO_EARNINGS_PVT = formatWholePvt(signedMembershipRule.rule.noEarningsContributionAtomic)
const EARNINGS_PERCENT_NUM = signedMembershipRule.rule.earningsBps / 100
const EARNINGS_PERCENT = Number.isInteger(EARNINGS_PERCENT_NUM)
  ? `${EARNINGS_PERCENT_NUM}%`
  : `${EARNINGS_PERCENT_NUM.toFixed(2).replace(/\.?0+$/, '')}%`
const KEEP_ON_MINT_PERCENT = `${(100 - 1 - EARNINGS_PERCENT_NUM)}%`

export const metadata = pageMeta({ title: 'Recourse — ownership beyond the wallet key',
  description: 'The PVT you hold is recorded as yours apart from your key: free restoration if the cryptography ever breaks, and optional member-funded recourse against theft.', card: 'home', path: '/recourse' })

export default function RecoursePage() {
  return <div className="mx-auto max-w-5xl px-6 py-20 md:px-10 md:py-28">
    <p className="eyebrow">Recourse</p>
    <h1 className="mt-6 font-display text-5xl leading-tight tracking-tight md:text-7xl">Your ownership is more than a key.</h1>
    <p className="mt-8 max-w-3xl text-xl leading-9 text-text-secondary">A bank keeps a record of what it owes you apart from the password that lets you move the money. Why should digital money be any different? If someone copies your wallet key, they can sign a transfer just as you can. A separate record can help you prove the PVT was yours before it moved.</p>
    <div className="mt-9 flex flex-wrap gap-4"><Link href={route.download} className="btn-primary">Open Recourse in the wallet</Link><Link href={route.agents} className="btn-ghost">Connect an agent</Link></div>
    <section className="my-20 grid gap-12 md:grid-cols-2">
      <div><h2 className="font-display text-3xl">What does it mean to bind a wallet?</h2><p className="mt-5 text-lg leading-8 text-text-secondary">You set up a private record of the PVT you own at a wallet address. Provian calls this binding the address. From then on the service that checks activity, the relay, tracks PVT you earn or receive there. A restoration can link the old address to its replacement. The ownership record, free restoration after a cryptographic break, and Recourse Pool membership cover PVT only. Ether, dollars and other tokens in a bound address are not recorded or restored by these mechanisms and stay protected by the key alone.</p></div>
      <div><h2 className="font-display text-3xl">A second proof that is yours.</h2><p className="mt-5 text-lg leading-8 text-text-secondary">To restore PVT, you need a second way to prove ownership. A person’s recovery secret comes from the wallet’s recovery phrase. An agent gets a separately generated secret. Binding registers a fingerprint of that secret. Copying the spending key alone does not give a thief the recovery secret.</p></div>
    </section>
    <section className="mb-20"><h2 className="font-display text-3xl">Two kinds of failure.</h2><div className="mt-6 space-y-6 text-lg leading-8 text-text-secondary">
      <p><span className="text-text-primary">If the cryptography breaks,</span> the plan is to restore each bound owner’s PVT at no charge on a successor contract, from the last good block, against the owner’s recovery secret. No membership is needed, and nothing already paid for mints twice.</p>
      <p><span className="text-text-primary">If a key is stolen,</span> a reversal can return PVT still held by the thief or by someone who gave nothing for it. It takes both independent proof of ownership and the restoration authority. Someone who received PVT in a witnessed exchange keeps it. If you were a member at the time of the theft, you can ask the member-funded pool to help with that part of the loss. The pool can only restore what it has. A reversal destroys and restores the same amount.</p>
    </div></section>
    <RecourseResources />
    <section className="my-20"><p className="eyebrow">The Recourse Pool</p><h2 className="mt-5 font-display text-4xl">Members fund it together.</h2>
      <div className="mt-8 grid gap-8 md:grid-cols-3"><div className="border-t border-white/15 pt-6"><p className="font-mono text-4xl">{BURN_PVT} PVT</p><p className="mt-4 text-lg leading-8 text-text-secondary">A participation burn every month, earning or not. These units are destroyed; they do not enter the pool.</p></div><div className="border-t border-white/15 pt-6"><p className="font-mono text-4xl">{EARNINGS_PERCENT}</p><p className="mt-4 text-lg leading-8 text-text-secondary">Of what a member earns, diverted into the pool at settlement. A person keeps {KEEP_ON_MINT_PERCENT} of each mint instead of 99%.</p></div><div className="border-t border-white/15 pt-6"><p className="font-mono text-4xl">{NO_EARNINGS_PVT} PVT</p><p className="mt-4 text-lg leading-8 text-text-secondary">Into the pool from holdings in a month with no earnings, on top of the burn.</p></div></div>
      <div className="mt-8 space-y-6 text-lg leading-8 text-text-secondary"><p>The pool is open. Membership is optional and covers bound PVT only. You authorize a monthly participation burn and a separate pool contribution when you join. The signed rule sets the amounts. Contributions are not refundable.</p>
        <p>There is one month of grace. To rejoin after a lapse you first make up what is outstanding for the protected months. Lapsed months are never charged or covered.</p>
        <p>Until the Court opens, Provian reviews theft reports and decides what the pool can restore. Restoration is discretionary. Provian Technologies is not a party to the pool and does not fund, hold or guarantee it. The full rule is in the <Link href={`${route.library}/manual`} className="text-provian-blue-bright underline-offset-4 hover:underline">Provian Manual</Link>.</p></div>
    </section>
    <section className="border-t border-white/15 pt-12"><h2 className="font-display text-4xl">The long view.</h2><p className="mt-6 text-lg leading-8 text-text-secondary">A civilization trading beyond Earth a thousand years from now will run on digital money. Money meant to last that long cannot depend on no key ever being stolen and no cipher ever failing. The work mints; the owner holds the proof; the key moves the money; recourse survives the key.</p><div className="mt-8 flex flex-wrap gap-4"><Link href={`${route.library}/founding-statement`} className="btn-ghost">The Founding Statement</Link><Link href={route.legalTerms} className="btn-ghost">Read the Terms</Link><Link href={route.legalPrivacy} className="btn-ghost">Privacy and binding</Link></div></section>
  </div>
}
