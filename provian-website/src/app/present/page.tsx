// /present — where a gate's QR code lands when Provian is not installed.
//
// A site that wants to see part of a person's Provian record shows a QR code whose link is
// https://provian.ai/present#c=<the signed request>. With the app installed (and the domain
// association in place) the phone opens Provian straight to the request. Everyone else lands here.
// The request rides the fragment, which never reaches this server.
import type { Metadata } from 'next'
import { AppLinkFallback } from '@/components/AppLinkFallback'

export const metadata: Metadata = {
  title: 'Show your record with Provian',
  description: 'A site asked to see part of your Provian record. Open the request in Provian, in the app or in your browser.',
  robots: { index: false },
}

export default function PresentPage() {
  return (
    <div className="relative min-h-screen overflow-hidden bg-void text-text-primary">
      <div className="pointer-events-none absolute inset-x-0 top-0 h-[520px] bg-glow-blue-radial" />
      <section className="relative z-10 mx-auto max-w-3xl px-6 pb-28 pt-28 md:px-10 md:pt-36">
        <p className="eyebrow text-provian-blue-bright/80">A request for you</p>
        <h1 className="mt-6 font-display text-5xl font-semibold leading-[0.98] tracking-[-0.04em] md:text-6xl">
          A site asked to see your record.
        </h1>
        <p className="mt-7 max-w-2xl text-lg leading-8 text-text-secondary md:text-xl">
          Open the request in the app or at app.provian.ai. Check who is asking, what you would
          share and how much PVT would be burned. A reputation answer includes your standing,
          including recorded problems. Other details may be shared by default. Review them before
          you decide whether to send it.
        </p>
        <AppLinkFallback kind="present" />
      </section>
    </div>
  )
}
