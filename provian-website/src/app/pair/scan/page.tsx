// /pair/scan — where a computer pairing QR code lands when Provian is not installed.
//
// provian.ai/pair shows a QR code whose link is https://provian.ai/pair/scan#code=<code>. With the
// app installed the phone opens Provian straight to pairing with the code filled in. Everyone else
// lands here. The code rides the fragment, which never reaches this server.
import type { Metadata } from 'next'
import { AppLinkFallback } from '@/components/AppLinkFallback'

export const metadata: Metadata = {
  title: 'Connect your computer with Provian',
  description: 'Open this pairing code in Provian to connect your computer.',
  robots: { index: false },
}

export default function PairScanPage() {
  return (
    <div className="relative min-h-screen overflow-hidden bg-void text-text-primary">
      <div className="pointer-events-none absolute inset-x-0 top-0 h-[520px] bg-glow-blue-radial" />
      <section className="relative z-10 mx-auto max-w-3xl px-6 pb-28 pt-28 md:px-10 md:pt-36">
        <p className="eyebrow text-provian-blue-bright/80">Connect your computer</p>
        <h1 className="mt-6 font-display text-5xl font-semibold leading-[0.98] tracking-[-0.04em] md:text-6xl">
          Finish pairing in Provian.
        </h1>
        <p className="mt-7 max-w-2xl text-lg leading-8 text-text-secondary md:text-xl">
          You’re connecting a computer so it can witness your work. Open this code in Provian on
          your phone or at app.provian.ai. Check it against the code on the computer you want to
          connect before you confirm.
        </p>
        <AppLinkFallback kind="pair" />
      </section>
    </div>
  )
}
