import type { Metadata } from 'next'
import Link from 'next/link'
import { ArrowUpRight, Download } from 'lucide-react'
import { route } from '@/lib/routes'
import { ReadingPaths, references } from '@/components/ReadingPaths'

export const metadata: Metadata = {
  title: 'Library | Provian',
  description:
    'Choose a question about AI, money or trust. Read the founder’s account, explore the economics or find the rules and technical references for building on Provian.',
}

interface DocEntry {
  slug: string
  title: string
  group: string
  badge?: string
  displayVersion?: string
  description: string
  sourcePath: string
  sizeKB: number
}

const library = references as DocEntry[]

const GROUPS: { key: string; title: string; blurb: string }[] = [
  {
    key: 'why',
    title: 'Overview and rules',
    blurb: 'See how Provian works in brief, or read the founding rules that govern the network.',
  },
  {
    key: 'build',
    title: 'Build on it',
    blurb: 'Learn how to record work, check another participant’s evidence or contribute code.',
  },
]

export default function LibraryPage() {
  return (
    <div className="bg-void text-text-primary">
      {/* ── HERO ── */}
      <section className="relative overflow-hidden px-6 pb-16 pt-16 md:px-10 md:pb-20 md:pt-20 lg:px-14">
        <div className="pointer-events-none absolute inset-x-0 top-0 h-[600px] bg-glow-blue-radial" />
        <div className="relative z-10 mx-auto max-w-7xl">
          <p className="eyebrow text-provian-blue-bright/80">The Library</p>
          <h1 className="mt-6 max-w-4xl font-display text-5xl font-semibold leading-[0.95] tracking-[-0.04em] md:text-7xl">
            The Provian <span className="gradient-text">Library.</span>
          </h1>
          <div className="mt-8 flex flex-col items-start gap-5 lg:flex-row lg:items-center lg:justify-between">
            <p className="max-w-2xl text-lg leading-8 text-text-secondary md:text-xl md:leading-9">
              Start with the question that brought you here. For a short overview, read the{' '}
              <Link href={`${route.library}/executive-summary/`} className="text-provian-blue-bright hover:underline">
                Executive Summary
              </Link>.
            </p>
            <a
              href="/brief/provian-one-pager.pdf"
              download="Provian-One-Pager.pdf"
              type="application/pdf"
              className="btn-ghost max-w-full shrink-0 whitespace-normal border-provian-blue/50 bg-provian-blue/10 px-4 text-center hover:bg-provian-blue/20 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-provian-blue-bright"
            >
              <Download size={17} aria-hidden className="shrink-0 text-provian-blue-bright" />
              Download the one-page brief
              <span className="font-mono text-xs text-provian-blue-bright">PDF</span>
            </a>
          </div>
          <ReadingPaths />
        </div>
      </section>

      {/* ── GROUPED LIBRARY ── */}
      {GROUPS.map((group, gi) => {
        const docs = library.filter((d) => d.group === group.key)
        if (docs.length === 0) return null
        return (
          <section
            key={group.key}
            className={`border-t border-white/10 px-6 py-20 md:px-10 lg:px-14 ${
              gi % 2 === 1 ? 'bg-surface' : ''
            }`}
          >
            <div className="mx-auto max-w-7xl">
              <div className="grid gap-10 lg:grid-cols-[0.85fr_1.15fr]">
                <div className="lg:sticky lg:top-28 lg:self-start">
                  <h2 className="eyebrow">{group.title}</h2>
                  <p className="mt-6 leading-8 text-text-secondary">{group.blurb}</p>
                  {group.key === 'why' && (
                    <p className="mt-3 text-sm text-text-muted">Every document is also available as Markdown.</p>
                  )}
                </div>
                <div className="grid gap-4">
                  {docs.map((doc) => {
                    const featured = Boolean(doc.badge)
                    return (
                      <Link
                        key={doc.slug}
                        href={`${route.library}/${doc.slug}/`}
                        className={`glass group flex items-start justify-between gap-4 p-6 transition-colors hover:border-white/20 ${
                          featured ? 'border-provian-blue/40 ring-1 ring-provian-blue/20' : ''
                        }`}
                      >
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
                            {doc.badge && (
                              <span className="rounded-full border border-provian-blue/40 bg-provian-blue/10 px-2.5 py-0.5 font-mono text-[0.625rem] uppercase tracking-[0.18em] text-provian-blue-bright">
                                {doc.badge}
                              </span>
                            )}
                            <h3 className="font-display text-xl font-semibold tracking-[-0.02em]">
                              {doc.title}
                            </h3>
                            {doc.displayVersion && (
                              <span className="font-mono text-xs text-text-muted">
                                {doc.displayVersion}
                              </span>
                            )}
                          </div>
                          <p className="mt-2 leading-7 text-text-secondary">{doc.description}</p>
                        </div>
                        <ArrowUpRight
                          size={18}
                          className="mt-1 shrink-0 text-text-muted transition-colors group-hover:text-provian-blue-bright"
                        />
                      </Link>
                    )
                  })}
                </div>
              </div>
            </div>
          </section>
        )
      })}
    </div>
  )
}
