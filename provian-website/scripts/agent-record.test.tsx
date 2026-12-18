// Run from provian-website with ../provian-backend/node_modules/.bin/tsx --test scripts/agent-record.test.tsx
import assert from 'node:assert/strict'
import test from 'node:test'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { ActivityDetails, ActivityTiles } from '../src/components/AgentRecordClient'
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
