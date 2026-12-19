// /protocol — the Provenance Envelope as an open protocol: anyone can build a witness for any
// work that can be witnessed, whatever it runs on. Every technical line here is checked against
// the code it names: the sovereign lane (POST /v1/pe/submit-sovereign, a hardware witness over
// the exact body, verified to its scheme's pinned root, beside the agent wallet's own signature),
// the SDK observer and registerPlugin (examples/sensor-gateway), the served schema
// (GET /v1/schema/pe and @provian/agent-sdk/schema/pe), the forge witnesses (GitHub and Bitbucket
// sign their webhooks; GitLab sends a per-webhook secret token, so the grid says "verified"), the
// receive rule (the prior-dealing rule has a verified facilitator-sale exception) and the pending-policy queue behind /proposals (a never-seen type records with no mint
// and earns from the day its row is signed).
import Link from 'next/link'
import { ArrowRight, ArrowUpRight } from 'lucide-react'
import { pageMeta } from '@/lib/og'
import { EMAIL, route } from '@/lib/routes'

export const metadata = pageMeta({
  title: 'The Provenance Envelope is an open protocol — Provian',
  description:
    'Anything that can be witnessed can leave a Provenance Envelope: a laptop, an agent, a GPU, a robot arm, a soil probe, a well pump. If something other than the doer can vouch for the work, you can build the envelope.',
  card: 'protocol',
  path: '/protocol/',
})

const REPO = 'https://github.com/LongevityManiac/provian'
const SPEC = `${route.library}/pe-protocol-spec`
const BUILD_A_PE = `${REPO}/tree/master/examples/build-a-pe`
const SENSOR_GATEWAY = `${REPO}/tree/master/examples/sensor-gateway`
const REFERENCE_GATE = 'https://github.com/LongevityManiac/provian-reference-gate'
const SCHEMA_URL = 'https://api.provian.ai/v1/schema/pe'

const SUBSTRATES: { work: string; witness: string; how: string }[] = [
  {
    work: 'Code',
    witness: 'the code host’s verified webhook',
    how: 'GitHub · GitLab · Bitbucket',
  },
  {
    work: 'Tool calls in a coding tool or an agent',
    witness: 'the observer reading its session',
    how: 'session files · proxy · OTel · process lane',
  },
  {
    work: 'A GPU job',
    witness: 'attested hardware',
    how: 'hardware_witness · nvidia_cc · tpm2_quote · aws_nitro',
  },
  {
    work: 'A line on a factory floor',
    witness: 'a witness box on the line',
    how: 'a registered machine running the observer',
  },
  {
    work: 'A soil probe',
    witness: 'an observer plugin on the farm’s gateway',
    how: 'registerPlugin · examples/sensor-gateway',
  },
  {
    work: 'A well pump',
    witness: 'a meter wired to a witness, and the payment for the water',
    how: 'observer plugin · on-chain settlement',
  },
  {
    work: 'Anything you can wire a witness to',
    witness: 'yours to build',
    how: 'the spec · the schema · the examples',
  },
]

const ASKS: { who: string; ask: string }[] = [
  { who: 'Device and chip makers', ask: 'ship the witness in the box.' },
  { who: 'Firmware and embedded engineers', ask: 'wire it to what you build.' },
  { who: 'Industrial and IoT platforms', ask: 'let the work your machines do be proven.' },
  { who: 'Agent and harness builders', ask: 'let the work be witnessed where it happens.' },
]

function Code({ children }: { children: React.ReactNode }) {
  return <code className="font-mono text-provian-blue-bright">{children}</code>
}

function Ext({ href, children }: { href: string; children: React.ReactNode }) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="text-provian-blue-bright transition-colors hover:text-text-primary"
    >
      {children}
    </a>
  )
}

export default function ProtocolPage() {
  return (
    <div className="bg-void text-text-primary">
      {/* ── Hero ── */}
      <section className="relative overflow-hidden border-b border-white/10 px-6 pb-20 pt-16 md:px-10 md:pb-24 md:pt-24 lg:px-14">
        <div className="pointer-events-none absolute inset-x-0 top-0 h-[560px] bg-glow-blue-radial" />
        <div className="relative mx-auto max-w-7xl">
          <p className="eyebrow text-provian-blue-bright/80">Protocol</p>
          <h1 className="mt-6 max-w-5xl font-display text-[2.7rem] font-semibold leading-[0.98] tracking-[-0.04em] md:text-7xl">
            The Provenance Envelope is <span className="gradient-text">an open protocol.</span>
          </h1>
          <p className="mt-7 max-w-3xl text-lg leading-8 text-text-secondary md:text-xl md:leading-9">
            A Provenance Envelope (PE) is a signed receipt for something a witness observed. A code
            host can confirm a commit. A meter can record how much water a well pump delivered. The
            same open format can serve a laptop, an agent, a GPU, a robot arm or a soil probe.
          </p>
          <div className="mt-9 flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center">
            <Link href={SPEC} className="btn-primary">
              Read the spec
              <ArrowRight size={16} />
            </Link>
            <a href={BUILD_A_PE} target="_blank" rel="noopener noreferrer" className="btn-ghost">
              Build a PE
              <ArrowUpRight size={16} />
            </a>
            <a href={REPO} target="_blank" rel="noopener noreferrer" className="btn-ghost">
              Source on GitHub
              <ArrowUpRight size={16} />
            </a>
          </div>
        </div>
      </section>

      {/* ── One rule ── */}
      <section className="border-b border-white/10 bg-surface px-6 py-20 md:px-10 md:py-24 lg:px-14">
        <div className="mx-auto max-w-7xl">
          <p className="eyebrow">One rule</p>
          <p className="mt-6 max-w-4xl font-display text-2xl leading-[1.35] text-text-primary md:text-4xl md:leading-[1.25]">
            A PE exists when something other than the doer vouches for the work.{' '}
            <span className="gradient-text">Your word alone is never enough.</span>
          </p>
          <div className="mt-8 max-w-4xl space-y-6 text-lg leading-8 text-text-secondary md:text-xl md:leading-9">
            <p>
              The witness can be a machine watching, a chip with its own key, a payment on chain, a code
              host, or the counterparty who received the work. The receipt can establish only what the witness saw.
            </p>
            <p className="text-text-primary">
              The question is the same on a farm and in a data center. Who or what can vouch for the work?
            </p>
          </div>
        </div>
      </section>

      {/* ── Any substrate ── */}
      <section className="border-b border-white/10 px-6 py-20 md:px-10 md:py-24 lg:px-14">
        <div className="mx-auto max-w-7xl">
          <p className="eyebrow text-provian-blue-bright/80">What can serve as a witness?</p>
          <div className="mt-8 grid grid-cols-[1fr_auto_1fr] gap-x-4 font-mono text-[10px] uppercase tracking-[0.2em] text-text-muted md:gap-x-8 md:text-xs">
            <span>The work</span>
            <span aria-hidden className="w-5" />
            <span>Its witness</span>
          </div>
          <ul className="mt-3">
            {SUBSTRATES.map((s, i) => (
              <li
                key={s.work}
                className="grid grid-cols-[1fr_auto_1fr] items-start gap-x-4 border-t border-white/12 py-6 md:gap-x-8"
              >
                <p
                  className={`font-display text-xl font-semibold tracking-[-0.02em] md:text-3xl ${
                    i === SUBSTRATES.length - 1 ? 'text-provian-gold-bright' : ''
                  }`}
                >
                  {s.work}
                </p>
                <ArrowRight className="mt-1.5 h-5 w-5 text-provian-blue-bright md:mt-2.5" aria-hidden />
                <div>
                  <p className="text-lg leading-7 text-text-primary md:text-xl md:leading-8">{s.witness}</p>
                  <p className="mt-2 font-mono text-[11px] leading-5 tracking-[0.04em] text-text-muted">{s.how}</p>
                </div>
              </li>
            ))}
          </ul>
        </div>
      </section>

      {/* ── Build a witness ── */}
      <section id="build" className="scroll-mt-24 border-b border-white/10 bg-surface px-6 py-20 md:px-10 md:py-24 lg:px-14">
        <div className="mx-auto max-w-7xl">
          <p className="eyebrow">Build a witness</p>
          <h2 className="mt-5 font-display text-3xl font-semibold tracking-[-0.03em] md:text-5xl">
            Three ways in, all open.
          </h2>
          <ol className="mt-10 grid gap-5 lg:grid-cols-3">
            <li className="glass flex flex-col p-7 md:p-8">
              <p className="font-mono text-xs uppercase tracking-[0.22em] text-text-muted">01</p>
              <h3 className="mt-3 font-display text-xl font-semibold tracking-[-0.02em] md:text-2xl">
                An observer plugin.
              </h3>
              <p className="mt-3 flex-1 text-base leading-7 text-text-secondary">
                Register a machine, run the observer, add a plugin for your device with{' '}
                <Code>registerPlugin</Code>. Every reading becomes an envelope on that machine, and rides
                its signed daily batch.
              </p>
              <p className="mt-5 text-sm leading-6 text-text-muted">
                <Ext href={SENSOR_GATEWAY}>examples/sensor-gateway</Ext>
              </p>
            </li>
            <li className="glass flex flex-col p-7 md:p-8">
              <p className="font-mono text-xs uppercase tracking-[0.22em] text-text-muted">02</p>
              <h3 className="mt-3 font-display text-xl font-semibold tracking-[-0.02em] md:text-2xl">
                A hardware root.
              </h3>
              <p className="mt-3 flex-1 text-base leading-7 text-text-secondary">
                The device’s hardware signs the work with a key the doer doesn’t hold, verified against
                its scheme’s public root, and the device’s agent wallet submits it over plain HTTP. The
                wallet’s own signature alone is refused.
              </p>
              <p className="mt-5 text-sm leading-6 text-text-muted">
                <Code>POST /v1/pe/submit-sovereign</Code>
              </p>
            </li>
            <li className="glass flex flex-col p-7 md:p-8">
              <p className="font-mono text-xs uppercase tracking-[0.22em] text-text-muted">03</p>
              <h3 className="mt-3 font-display text-xl font-semibold tracking-[-0.02em] md:text-2xl">
                Evidence from the other party.
              </h3>
              <p className="mt-3 flex-1 text-base leading-7 text-text-secondary">
                For example, a customer can pay for a reading on chain or cite a result the device
                signed. Either can supply evidence without installing a plugin.
              </p>
              <p className="mt-5 text-sm leading-6 text-text-muted">
                A receiver normally needs a verified prior dealing with the payer. A sale verified by
                Provian’s facilitator on Base or Solana can establish the first dealing for that payment.
                A direct unsolicited transfer alone does not. A citation pays the producer nothing.
              </p>
            </li>
          </ol>
        </div>
      </section>

      {/* ── What's open ── */}
      <section className="border-b border-white/10 px-6 py-20 md:px-10 md:py-24 lg:px-14">
        <div className="mx-auto max-w-7xl">
          <p className="eyebrow text-provian-blue-bright/80">What’s open</p>
          <ul className="mt-8 grid gap-3 text-base leading-7 text-text-secondary md:grid-cols-2">
            <li className="rounded-lg border border-white/10 bg-black/25 px-5 py-4">
              <Link href={SPEC} className="font-semibold text-provian-blue-bright transition-colors hover:text-text-primary">
                The Provenance Envelope Protocol Specification
              </Link>{' '}
              in the Library.
            </li>
            <li className="rounded-lg border border-white/10 bg-black/25 px-5 py-4">
              The schema: <Ext href={SCHEMA_URL}>GET /v1/schema/pe</Ext>, and{' '}
              <code className="font-mono text-text-primary">@provian/agent-sdk/schema/pe</code>.
            </li>
            <li className="rounded-lg border border-white/10 bg-black/25 px-5 py-4">
              The <Ext href="https://www.npmjs.com/package/@provian/agent-sdk">SDK</Ext>,{' '}
              <Ext href="https://www.npmjs.com/package/@provian/cli">CLI</Ext>,{' '}
              <Ext href="https://www.npmjs.com/package/@provian/mcp">MCP server</Ext> and{' '}
              <Ext href={`${REPO}/tree/master/contracts`}>contracts</Ext>, MIT.
            </li>
            <li className="rounded-lg border border-white/10 bg-black/25 px-5 py-4">
              The <Ext href={REFERENCE_GATE}>reference gate</Ext>, MIT.
            </li>
            <li className="rounded-lg border border-white/10 bg-black/25 px-5 py-4">
              Worked examples: <Ext href={BUILD_A_PE}>build-a-pe</Ext>,{' '}
              <Ext href={SENSOR_GATEWAY}>sensor-gateway</Ext>.
            </li>
            <li className="rounded-lg border border-white/10 bg-black/25 px-5 py-4">
              New kinds of work: witness one and it goes up for review in the open at{' '}
              <Link href="/proposals" className="text-provian-blue-bright transition-colors hover:text-text-primary">
                /proposals
              </Link>
              . It records from the first reading and earns from the day its row is signed.
            </li>
          </ul>
        </div>
      </section>

      <section id="disclosure" className="scroll-mt-20 border-b border-white/10 px-6 py-16 md:px-10 lg:px-14">
        <div className="mx-auto max-w-7xl">
          <p className="eyebrow">From witness to verifier</p>
          <h2 className="mt-4 font-display text-4xl font-semibold">What leaves your device?</h2>
          <p className="mt-6 max-w-3xl leading-7 text-text-secondary">
            What a witness sees, what a receipt records and what you show a stranger can be three
            different things. You keep the receipts. Provian’s relay checks signed batches of
            evidence, keeps totals and records a fingerprint on Base. Here is what a service might
            learn from each kind of witness.
          </p>
          <dl className="mt-9 grid gap-5 md:grid-cols-2">
            {[
              ['Session files', 'The observer reads a recorded tool call. A receipt can identify a tool and an output digest. Show a work count and withhold the command and output.'],
              ['Local proxy', 'The proxy sees the model exchange it forwards. The model provider receives the request. A gate can ask about observed tool use without receiving the prompt.'],
              ['Telemetry', 'An instrumented program exports spans to its configured collector. Show a witnessed activity count while keeping span attributes out of the presentation.'],
              ['Process observation', 'On a machine using this path the observer sees commands as they start. A count can answer the gate without revealing command arguments.'],
              ['Phone and wallet', 'A phone can witness a chat or a signed promise. The chat provider sees its requests. Promise terms are encrypted. A count of fulfillment records can include different kinds of promises. It cannot establish who did the work or whether the customer was satisfied.'],
              ['Code hosts and chains', 'A forge sends a signed or authenticated event. Transfers can already be public. A count can omit a repository or address from an answer, but the original source may still identify you.'],
              ['Hardware and plugins', 'A witness can attest a measurement or report an observed event. Share an attestation class where that suffices. A requested measurement, region or selected receipt can reveal more.'],
              ['Presentations', 'A presentation is a signed answer to a request for evidence. For example, you can show “at least 30 active days” and withhold the exact count. A reputation answer includes standing, even adverse outcomes. Other facts are included by default unless withheld. An answer about one receipt includes the selected evidence and proof of its anchor.'],
            ].map(([title, body]) => (
              <div className="glass p-6" key={title}>
                <dt className="font-semibold text-text-primary">{title}</dt>
                <dd className="mt-2 leading-7 text-text-secondary">{body}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-8 max-w-3xl leading-7 text-text-secondary">
            Fresh answers require Provian’s signature and a PVT burn. Issuance can be unavailable.
            A gate can verify independently and keep the full signed answer in its decision log.
            A timestamp, requester or handle can make activity linkable. Ask who retains it and for how long.
            You can run the <Ext href={REFERENCE_GATE}>open gate</Ext> without buying a managed service.
          </p>
          <p className="mt-5 max-w-3xl leading-7 text-text-secondary">
            A receipt describes what a witness saw at the time. A service can separately ask for
            evidence of who operates the agent, who authorized this request and what is running
            now. The service chooses which checks to integrate, which witnesses to accept and
            how recent a measurement must be. A share of the earnings establishes none of those facts.
          </p>
        </div>
      </section>

      {/* ── Who we're asking ── */}
      <section className="border-b border-white/10 bg-surface px-6 py-20 md:px-10 md:py-24 lg:px-14">
        <div className="mx-auto max-w-7xl">
          <p className="eyebrow">Who we’re asking</p>
          <ul className="mt-8 grid gap-x-10 gap-y-8 md:grid-cols-2">
            {ASKS.map((a) => (
              <li key={a.who} className="border-t border-white/15 pt-5">
                <p className="font-display text-xl font-semibold tracking-[-0.02em] md:text-2xl">{a.who}:</p>
                <p className="mt-2 text-lg leading-8 text-text-secondary">{a.ask}</p>
              </li>
            ))}
          </ul>
          <p className="mt-12 max-w-3xl text-lg leading-8 text-text-secondary">
            Start with the <Link href={SPEC} className="text-provian-blue-bright transition-colors hover:text-text-primary">spec</Link>{' '}
            and the <Ext href={`${REPO}/tree/master/examples`}>examples</Ext>. For anything deeper:{' '}
            <a href={`mailto:${EMAIL}`} className="font-mono text-provian-blue-bright transition-colors hover:text-text-primary">
              {EMAIL}
            </a>
          </p>
        </div>
      </section>

      {/* ── Why it matters ── */}
      <section className="relative overflow-hidden px-6 py-24 md:px-10 md:py-32 lg:px-14">
        <div className="pointer-events-none absolute inset-x-0 bottom-0 h-[420px] bg-glow-amber-radial" />
        <div className="relative mx-auto max-w-4xl text-center">
          <p className="eyebrow text-provian-gold-bright">Why it matters</p>
          <p className="mt-8 text-lg leading-8 text-text-secondary md:text-2xl md:leading-10">
            The scale at a grain elevator already weighs the harvest. A witness can give a farmer
            a signed receipt for what was delivered. Anyone can build that witness. What the
            network counts toward a mint is a separate decision under the published rules.
          </p>
          <p className="mt-12 font-display text-3xl font-semibold leading-tight tracking-[-0.03em] md:text-5xl">
            Compute mints money. <span className="gradient-text">No one gets left behind.</span>
          </p>
        </div>
      </section>
    </div>
  )
}
