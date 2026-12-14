'use client'

// The "get the app" block for a link a phone camera opens (a gate's request, a computer pairing
// code) when Provian is not installed, or on a computer. The request rides the URL fragment, which
// the browser never sends to a server; the web-app button carries it into app.provian.ai's own
// fragment so it opens there, as the phone app would open it.
import { useEffect, useState } from 'react'
import Link from 'next/link'
import { Smartphone, ArrowUpRight } from 'lucide-react'
import { route } from '@/lib/routes'
import { playStoreUrl } from '@/lib/inviteCarry'
import { webAppPresentUrl, webAppPairingUrl } from '@/lib/webAppLinks'
import { PendingStoreCard } from '@/components/PendingStoreCard'
import { visitorDevice, type VisitorDevice } from '@/components/WebAppCard'

export function AppLinkFallback({ kind }: { kind: 'present' | 'pair' }) {
  const [device, setDevice] = useState<VisitorDevice | null>(null)
  const [webAppHref, setWebAppHref] = useState<string | null>(null)

  useEffect(() => {
    setDevice(visitorDevice(navigator.userAgent || '', navigator.maxTouchPoints || 0))
    const hash = window.location.hash
    setWebAppHref(kind === 'present' ? webAppPresentUrl(hash) : webAppPairingUrl(hash))
  }, [kind])

  const ios = device === 'iphone' || device === 'ipad'
  const what = kind === 'present' ? 'this request' : 'this pairing code'
  return (
    <div className="mt-10">
      <div className="flex flex-col items-start gap-3 sm:flex-row">
        <PendingStoreCard
          platform="ios_app_store"
          webAppHref={webAppHref}
          className={`glass w-full p-6 sm:max-w-sm${device === 'android' ? ' order-last' : ''}`}
        />
        <a
          href={playStoreUrl(null)}
          className={ios ? 'btn-ghost w-full sm:w-auto' : 'btn-primary w-full sm:w-auto'}
        >
          <Smartphone size={16} />
          Get it on Google Play
        </a>
      </div>
      <p className="mt-5 text-sm leading-6 text-text-muted">
        {device === 'android'
          ? `Already have Provian? Scan the code again with your camera and it opens ${what} in the app.`
          : webAppHref
            ? `Use Provian in your browser? The button above opens ${what} there.`
            : ''}
      </p>
      <Link
        href={route.download}
        className="mt-4 inline-flex items-center gap-1.5 text-sm font-semibold text-provian-blue-bright hover:text-text-primary"
      >
        All the ways to get Provian
        <ArrowUpRight size={14} />
      </Link>
    </div>
  )
}
