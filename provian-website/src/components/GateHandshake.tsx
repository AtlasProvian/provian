'use client'

// Inlining the generated SVG gives it the page's fonts and keeps the animation controls local.
import { memo, useEffect, useRef, useState } from 'react'
import { Pause, Play, RotateCcw } from 'lucide-react'
import { GATE_HANDSHAKE_BURNS, GATE_HANDSHAKE_DATE, GATE_HANDSHAKE_SVG, GATE_HANDSHAKE_TRANSCRIPT } from '@/data/gateHandshake'

const burnLabels = {
  step_up: 'Approval request burn',
  approved: 'Approved presentation burn',
  session: 'Signed session burn',
}

// The inlined SVG lives in a memoized child so a state change (pause, reduced motion) never
// re-renders it: React re-applying the markup would replace the node and restart the timeline.
const Art = memo(function Art() {
  return (
    <div
      className="-mx-3 sm:mx-0 [&_svg]:block [&_svg]:h-auto [&_svg]:w-full"
      dangerouslySetInnerHTML={{ __html: GATE_HANDSHAKE_SVG }}
    />
  )
})

export function GateHandshake() {
  const frame = useRef<HTMLDivElement>(null)
  const [paused, setPaused] = useState(false)
  const [reducedMotion, setReducedMotion] = useState(false)

  useEffect(() => {
    const query = window.matchMedia('(prefers-reduced-motion: reduce)')
    const update = () => setReducedMotion(query.matches)
    update()
    query.addEventListener('change', update)
    return () => query.removeEventListener('change', update)
  }, [])

  const restart = () => {
    const svg = frame.current?.querySelector('svg')
    svg?.getAnimations({ subtree: true }).forEach((a) => {
      a.currentTime = 0
    })
    setPaused(false)
  }

  return (
    <figure className="mx-auto max-w-3xl">
      <div ref={frame} className={paused ? 'gh-paused' : undefined}>
        <Art />
      </div>
      <figcaption className="mt-3 flex flex-wrap items-center justify-between gap-3">
        <span className="text-xs leading-5 text-text-muted">
          In this demonstration, an agent asks to read a report. Watch what happens when it changes
          keys, when approval is required and when the gate learns that a device has been revoked.
          Recorded on {GATE_HANDSHAKE_DATE} with the live Provian relay, a reference gate and the
          public standing feed. The report was read-only.
        </span>
        {!reducedMotion && (
          <span className="flex gap-2">
            <button
              type="button"
              onClick={() => setPaused((p) => !p)}
              className="inline-flex items-center gap-1.5 rounded-full border border-white/15 px-3 py-1.5 text-xs font-semibold text-text-primary transition-colors hover:border-white/35 hover:bg-white/5"
              aria-pressed={paused}
            >
              {paused ? <Play size={13} /> : <Pause size={13} />}
              {paused ? 'Play' : 'Pause'}
            </button>
            <button
              type="button"
              onClick={restart}
              className="inline-flex items-center gap-1.5 rounded-full border border-white/15 px-3 py-1.5 text-xs font-semibold text-text-primary transition-colors hover:border-white/35 hover:bg-white/5"
            >
              <RotateCcw size={13} />
              Restart
            </button>
          </span>
        )}
      </figcaption>
      <details className="mt-4 text-sm text-text-secondary" open={reducedMotion}>
        <summary className="cursor-pointer text-xs font-semibold text-text-muted transition-colors hover:text-text-primary">
          The handshake, step by step
        </summary>
        <ol className="mt-3 list-decimal space-y-2 pl-5 leading-6">
          {GATE_HANDSHAKE_TRANSCRIPT.map((step) => (
            <li key={step} className="break-words">
              {step}
            </li>
          ))}
        </ol>
        <ul className="mt-3 flex flex-wrap gap-x-4 gap-y-2 text-xs">
          {GATE_HANDSHAKE_BURNS.map(({ role, txHash }) => (
            <li key={txHash}>
              <a href={`https://basescan.org/tx/${txHash}`} className="text-provian-blue-bright hover:underline">
                {burnLabels[role]}
              </a>
            </li>
          ))}
        </ul>
      </details>
    </figure>
  )
}
