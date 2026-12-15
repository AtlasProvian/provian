#!/usr/bin/env node
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'

const input = process.argv[2]
if (!input) throw new Error('Pass the sanitized production proof record as a JSON file')
const bytes = readFileSync(input)
const { session, approval, feed, burns, verifiedAt } = JSON.parse(bytes)
const digest = createHash('sha256').update(bytes).digest('hex')

function requireProof(condition, description) {
  if (!condition) throw new Error(`Production gate proof mismatch: ${description}`)
}

requireProof(burns.length === 3 && new Set(burns.map((burn) => burn.txHash)).size === 3,
  'exactly three distinct burns')
requireProof(burns.map((burn) => burn.role).join(',') === 'step_up,approved,session' && burns.every((burn) =>
  /^0x[0-9a-f]{64}$/.test(burn.txHash) && burn.amountAtomic === '15000000000000000000'),
  'the three confirmed 15 PVT burns')
requireProof(session.bound && session.scheme === 'secure_enclave_p256' && session.nonExportability === 'asserted',
  'the verified Secure Enclave device statement')
requireProof(session.requestKeyBound && session.firstHttp === 200 && session.nextHttp === 200 &&
  session.firstVia === 'presentation' && session.nextVia === 'window' && session.otherKeyHttp === 401 &&
  Number.isSafeInteger(session.expiresAt) && session.expiresAt > 0, 'the signed session and separate request-key control')
requireProof(approval.stepUpHttp === 403 && approval.satisfied === true && approval.approvals === 1 &&
  approval.required === 1 && approval.allowHttp === 200 && approval.scope === 'read_proof_report_once' &&
  approval.action === 'Allow this agent to open the read-only proof report once.' &&
  /^sha256:[0-9a-f]{64}$/.test(approval.actionHash), 'the gate-authored action and its approved scope')
requireProof(feed.kind === 'device_revoked' && Number.isSafeInteger(feed.sequence) && feed.sequence > 0 &&
  feed.windowHttp === 401 && feed.presentationHttp === 403 && feed.presentationReason === 'device_revoked',
  'the public feed event and both post-revocation refusals')
requireProof(Number.isFinite(Date.parse(verifiedAt)), 'a valid verification time')

const date = new Intl.DateTimeFormat('en-US', { dateStyle: 'long', timeZone: 'America/Chicago' }).format(new Date(verifiedAt))
const expiry = new Intl.DateTimeFormat('en-US', { timeStyle: 'medium', timeZone: 'UTC' }).format(session.expiresAt * 1000)
const short = (value) => `${value.slice(0, 12)}…${value.slice(-6)}`
const beats = [
  { title: 'Device binding', summary: 'A registered device signed the presentation.', rows: [
    ['Binding', 'Verified · Secure Enclave'], ['Key non-exportability', 'Asserted'], ['Presentation burn', `${short(burns[2].txHash)} · 15 PVT`],
  ] },
  { title: 'Signed session', summary: 'The next request used the same signing key.', rows: [
    ['First signed request', `${session.firstHttp} · via presentation`], ['Signature alone', `${session.nextHttp} · via window`],
    ['Different signing key', `HTTP ${session.otherKeyHttp} · refused`],
  ] },
  { title: 'Gate-written approval', summary: 'The gate asked for one approval of its own words.', rows: [
    ['Gate response', `HTTP ${approval.stepUpHttp} · approval required`], ['Approvals received', `${approval.approvals} of ${approval.required}`],
    ['Approved scope', 'Read the proof report once'],
  ] },
  { title: 'Feed ends the session', summary: 'The gate observed the device revocation.', rows: [
    ['Signed standing feed', `Event ${feed.sequence} · device revoked`], ['Reuse the window', `HTTP ${feed.windowHttp} · fresh challenge`],
    ['Reuse the presentation', `HTTP ${feed.presentationHttp} · device revoked`],
  ] },
]

const transcript = [
  `The gate verified a Secure Enclave–bound presentation. The proof reported asserted key non-exportability. Its 15 PVT burn is ${burns[2].txHash}.`,
  `The first signed request returned ${session.firstHttp} through the presentation. A fresh request signed by the same key returned ${session.nextHttp} through the window, whose original expiry was ${expiry} UTC. A different key returned ${session.otherKeyHttp}.`,
  `The gate returned ${approval.stepUpHttp} and wrote “${approval.action}” The signed receipt recorded ${approval.approvals} of ${approval.required} approvals. The next presentation returned ${approval.allowHttp}, scoped to one read of the proof report. The action hash is ${approval.actionHash}.`,
  `The gate matched standing-feed event ${feed.sequence} to the proof device. The old window returned ${feed.windowHttp} with a fresh challenge. The previous presentation returned ${feed.presentationHttp} with device_revoked.`,
]

const escape = (value) => value.replace(/[&<>"']/g, (character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' })[character])
const cycle = 32
const frames = beats.map(({ title, summary, rows }, index) => `
    <g class="gh-beat gh-beat-${index}">
      <text x="32" y="87" class="gh-title">${escape(title)}</text>
      <text x="32" y="120" class="gh-summary">${escape(summary)}</text>
      ${rows.map(([label, value], row) => `<g transform="translate(32 ${148 + row * 52})">
        <rect width="496" height="44" rx="8" fill="#151e35"/>
        <text x="13" y="28" class="gh-label">${escape(label)}</text>
        <text x="483" y="28" text-anchor="end" class="gh-value">${escape(value)}</text>
      </g>`).join('')}
      ${beats.map((_, dot) => `<rect x="${32 + dot * 28}" y="315" width="20" height="4" rx="2" fill="${dot === index ? '#6bb3ff' : '#34415d'}"/>`).join('')}
    </g>`).join('')

const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 560 348" role="img" aria-label="Four production checks on a Provian gate">
    <style>
      .gh-beat { opacity: 0; animation: gh-proof-beat ${cycle}s steps(1, end) infinite; }
      ${beats.map((_, index) => `.gh-beat-${index} { animation-delay: ${index * 8}s; }`).join('\n')}
      @keyframes gh-proof-beat { 0% { opacity: 1 } 25%, 100% { opacity: 0 } }
      .gh-paused .gh-beat { animation-play-state: paused; }
      @media (prefers-reduced-motion: reduce) { .gh-beat { animation: none; opacity: 0; } .gh-beat-3 { opacity: 1; } }
      .gh-title { fill: #edf2ff; font: 700 33px var(--font-display, system-ui), sans-serif; }
      .gh-summary { fill: #b6c2db; font: 17px var(--font-body, system-ui), sans-serif; }
      .gh-label { fill: #b6c2db; font: 16px var(--font-body, system-ui), sans-serif; }
      .gh-value { fill: #edf2ff; font: 600 16px var(--font-body, system-ui), sans-serif; }
    </style>
    <rect x="0.5" y="0.5" width="559" height="347" rx="18" fill="#0c1223" stroke="#263354"/>
    <text x="32" y="39" fill="#83bfff" font-family="system-ui, sans-serif" font-size="15">Production proof · ${escape(date)}</text>${frames}
  </svg>`

const source = `// Generated from the sanitized production proof record (SHA-256 ${digest}).\n` +
  `export const GATE_HANDSHAKE_DATE = ${JSON.stringify(date)}\n` +
  `export const GATE_HANDSHAKE_TRANSCRIPT: readonly string[] = ${JSON.stringify(transcript, null, 2)}\n` +
  `export const GATE_HANDSHAKE_BURNS = ${JSON.stringify(burns, null, 2)} as const\n` +
  `export const GATE_HANDSHAKE_SVG = ${JSON.stringify(svg)}\n`
writeFileSync(new URL('../src/data/gateHandshake.ts', import.meta.url), source)
