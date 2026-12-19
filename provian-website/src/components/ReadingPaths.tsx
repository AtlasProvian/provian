import Link from 'next/link'
import { ArrowRight } from 'lucide-react'
import manifest from '@/data/docsManifest.json'
import { route } from '@/lib/routes'

// Library and Vision offer the same starting points. The manifest still supplies
// every document, its title and its permanent address.
const questions = [
  ['money-needs-a-moonshot', 'If machines do the work, where will our buying power come from?'],
  ['founding-statement', 'Who started Provian, and what did he set out to change?'],
  ['the-provian-thesis', 'How can one receipt earn you money and give a stranger reason to trust you?'],
  ['the-exponential-currency', 'Can the supply of money keep pace with what we produce?'],
]
const further = [
  ['make-work-the-source-of-money', 'An invitation to builders', 'What can one agent or one company do without waiting for anyone else to go first?'],
  ['the-simplest-money', 'A technical companion to The Exponential Currency', 'How simple is a rule for issuing money once it has to account for a whole economy?'],
]

const selected = new Set([...questions, ...further].map(([slug]) => slug))
export const references = manifest.docs.filter((doc) => !selected.has(doc.slug))

function titleFor(slug: string) {
  const doc = manifest.docs.find((entry) => entry.slug === slug)
  if (!doc) throw new Error(`Unknown Library reading: ${slug}`)
  return doc.title
}

export function ReadingPaths() {
  return (
    <nav aria-label="Choose a reading" className="mt-8">
      <div className="grid gap-4 md:grid-cols-2">
        {questions.map(([slug, question]) => (
          <Link
            key={slug}
            href={`${route.library}/${slug}/`}
            className="glass group flex flex-col justify-between gap-5 p-6 md:p-8"
          >
            <h2 className="max-w-xl text-balance font-display text-2xl font-semibold leading-tight tracking-[-0.02em] lg:text-3xl">
              {question}
            </h2>
            <span className="flex items-center gap-2 font-semibold text-provian-blue-bright group-hover:underline">
              {titleFor(slug)} <ArrowRight aria-hidden size={17} className="shrink-0" />
            </span>
          </Link>
        ))}
      </div>
      <div className="mt-10 grid gap-8 border-t border-white/10 pt-8 md:grid-cols-2">
        {further.map(([slug, role, description]) => (
          <Link key={slug} href={`${route.library}/${slug}/`} className="group">
            <p className="text-sm text-provian-gold-bright">{role}</p>
            <h2 className="mt-2 flex items-center gap-2 font-display text-xl font-semibold text-provian-blue-bright group-hover:underline">
              {titleFor(slug)} <ArrowRight aria-hidden size={16} className="shrink-0" />
            </h2>
            <p className="mt-2 max-w-lg leading-7 text-text-secondary">{description}</p>
          </Link>
        ))}
      </div>
    </nav>
  )
}
