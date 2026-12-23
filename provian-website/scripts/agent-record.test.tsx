// Run from provian-website with ../provian-backend/node_modules/.bin/tsx --test scripts/agent-record.test.tsx
import assert from 'node:assert/strict'
import test from 'node:test'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { ActivityDetails, ActivityTiles, PromiseRateLine } from '../src/components/AgentRecordClient'
import { readAgentRecord } from '../src/lib/agentRecord'

// The site uses Next's JSX transform. Supply its React binding to the standalone runner.
Object.assign(globalThis, { React })

function render(raw: unknown) {
  const view = readAgentRecord(raw)
  return renderToStaticMarkup(<><ActivityTiles view={view} /><ActivityDetails view={view} work={view.families} /></>)
}

test('uses actor totals and shows continuity without blaming an accrual difference on the breakdowns', () => {
  const html = render({ provenance: {
    pe_count: 12, witnessed_actions: 8, continuity_records: 3, active_days: 2,
    families: { compute: 7, financial: 1 }, attestation_tiers: { software: 8 },
  } })
  assert.match(html, /Witnessed actions<[^>]+><[^>]+>8</)
  assert.match(html, /Active days \(at least\)/)
  assert.match(html, /<summary[^>]*>Record continuity · 3 records/)
  assert.match(html, /11 total envelopes = 8 actions \+ 3 continuity records/)
  assert.match(html, /Kinds of activity · 8 actions/)
  assert.match(html, /How actions were witnessed · 8 actions/)
  assert.doesNotMatch(html, /counts activity and witness types separately/)
})

test('reports the actual rows when the breakdowns differ', () => {
  const html = render({ provenance: {
    witnessed_actions: 3, continuity_records: 0, families: { setup: 2 }, attestation_tiers: { software: 1 },
  } })
  assert.match(html, /Kinds of activity · 2 actions/)
  assert.match(html, /How actions were witnessed · 1 action</)
  assert.match(html, /counts activity and witness types separately/)
})

test('distinguishes zero actions from unavailable counts on older records and profile fallbacks', () => {
  const zero = render({ provenance: { pe_count: 9, witnessed_actions: 0, continuity_records: 2 } })
  assert.match(zero, /2 total envelopes = 0 actions \+ 2 continuity records/)
  assert.doesNotMatch(zero, /breakdown is unavailable/)
  const older = readAgentRecord({ pe_count: 9, activity_summary: { active_days: 3 }, provenance: { scanned_window: { pe_count: 5 } } })
  assert.equal(older.activeDays, 3)
  assert.equal(older.witnessedActions, 5)
  assert.equal(older.continuityRecords, null)
  assert.equal(older.totalEnvelopes, null)
  const missing = render({ pe_count: 9, provenance: { witnessed_actions: -1, continuity_records: 1.5 } })
  assert.doesNotMatch(missing, /Witnessed actions|total envelopes/)
  assert.match(missing, /continuity count is unavailable/)
})

test('blank response supplies neither an invented count nor a date', () => {
  const html = render({})
  assert.match(html, /Action count unavailable/)
  assert.match(html, /Last activity time unavailable/)
  assert.doesNotMatch(html, /0 actions|1970|NaN/)
})

test('older response labels the reported window without promoting accrual', () => {
  const html = render({ provenance: { pe_count: 99, scanned_window: { pe_count: 4 } } })
  assert.match(html, /reported window/)
  assert.doesNotMatch(html, /99|total envelopes/)
})

test('profile fallback distinguishes the activity timestamp from record coverage', () => {
  const profile = { witnessed_actions: 2, activity_summary: { last_pe_at: 1735689600000, active_days: 1 },
    breakdown_counts: { basis: 'running_totals' }, attestation_tiers: { software: 2 } }
  assert.match(render(profile), /2025-01-01 00:00:00 UTC/)
  assert.match(render(profile), /Running totals/)
  assert.match(render({ activity_summary: { last_pe_at: Number.MAX_SAFE_INTEGER } }), /time unavailable/)
})

test('x402 payments made fall back to the legacy settlement count only when the current count is unavailable', () => {
  const legacy = { chain_verified: { x402_settlements: 7, transfers: 34 } }
  assert.equal(readAgentRecord(legacy).x402, 7)
  assert.equal(readAgentRecord({ ...legacy, financial: { x402: { settlements_observed: 3 } } }).x402, 3)
  assert.equal(readAgentRecord({ ...legacy, financial: { x402: { settlements_observed: 0 } } }).x402, 0)
  assert.equal(readAgentRecord({ ...legacy, financial: { x402: { settlements_observed: null } } }).x402, 7)
  assert.equal(readAgentRecord({ chain_verified: { x402_settlements: 0 } }).x402, 0)
  for (const value of [undefined, -1, 1.5, '7', Number.MAX_SAFE_INTEGER + 1]) {
    assert.equal(readAgentRecord({ chain_verified: { x402_settlements: value } }).x402, null)
  }
})

test('no promise history is named, a real 0% is shown, and an unreported rate says nothing', () => {
  const line = (promises: unknown) => renderToStaticMarkup(<PromiseRateLine rate={readAgentRecord({ promises }).promiseRate} />)
  assert.match(line({ issued: 2, settled: 0, defaulted: 0, fulfillment_rate: null }), /No promise history/)
  assert.doesNotMatch(line({ fulfillment_rate: null }), /%/)
  assert.match(line({ settled: 0, defaulted: 2, fulfillment_rate: 0 }), />0% of the promises/)
  assert.match(line({ settled: 2999, defaulted: 1, fulfillment_rate: 0.999 }), />99\.9% of the promises/)
  assert.equal(line({ settled: 1 }), '')
  assert.equal(line(undefined), '')
})
