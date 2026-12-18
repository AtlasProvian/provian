import type { ReactNode } from 'react'
import { ArrowUpRight } from 'lucide-react'
import { NotifyForm } from '@/components/NotifyForm'
import { WEB_APP_URL } from '@/lib/webAppLinks'

export const IOS_REVIEW_HEADING = 'Use Provian on iPhone today.'
export const IOS_REVIEW_BODY =
  "Open your wallet in the browser on iPhone or Mac. You can sign up below for news about the App Store release."
export const IOS_REVIEW_OPEN = 'Use Provian in your browser'
export const IOS_REVIEW_NOTIFY = "Email me when it's on the App Store"

export function PendingStoreCard({
  platform,
  className = 'glass flex flex-col p-7',
  children,
  footer,
  webAppHref,
  title,
}: {
  platform: 'ios_app_store'
  /** A short platform headline (the download page's "iPhone"); the browser option then leads the explanation. */
  title?: string
  className?: string
  children?: ReactNode
  footer?: ReactNode
  /** The web-app link the main button opens (a shared promise or an invitation); bare app.provian.ai by default. */
  webAppHref?: string | null
}) {
  // Keep browser access primary and release notifications optional.
  return (
    <div className={className}>
      <h2 className="font-display text-2xl font-semibold tracking-[-0.02em]">
        {title ?? children ?? IOS_REVIEW_HEADING}
      </h2>
      <p className="mt-3 leading-7 text-text-secondary">
        {title ? `${IOS_REVIEW_HEADING} ${IOS_REVIEW_BODY}` : IOS_REVIEW_BODY}
      </p>
      <a href={webAppHref || WEB_APP_URL} className="btn-primary mt-6 w-full">
        {IOS_REVIEW_OPEN}
        <ArrowUpRight size={16} />
      </a>
      <NotifyForm
        platform={platform}
        variant="subtle"
        cta={IOS_REVIEW_NOTIFY}
        doneText="You're on the list. We'll email you when it's on the App Store."
      />
      {footer}
    </div>
  )
}
