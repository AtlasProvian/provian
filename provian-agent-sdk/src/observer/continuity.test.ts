import { afterEach, expect, it } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { TurnLedger, responseClaimKeys as keys, TURN_LEDGER_MAX_TURNS, TURN_LEDGER_RETENTION_MS } from './turn-ledger';
import { miss, recorded, recognitionReports, type Recognition } from './transcript-health';

const dirs: string[] = [];
afterEach(() => { for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true }); });
const provider = 'gemini';
const ids = ['aa', 'bb'];
function trial() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'continuity-'));
  dirs.push(dir);
  const file = path.join(dir, 'ledger');
  let at = Date.now();
  const open = () => new TurnLedger(file, () => at);
  const turn = (turn_id: string) => ({ turn_id, provider, at, files: [], dirs: [] });
  const past = () => { at += TURN_LEDGER_RETENTION_MS + 1; };
  const initial = open();
  expect(initial.claim(keys(provider, null, ids), turn('first'), 2)).toBe(true);
  return { open, file, turn, past, initial };
}

it('links a complete live group once after response detail eviction without extending retention', () => {
  const { file, initial, open, turn, past } = trial();
  initial.settle('first');
  const state = JSON.parse(fs.readFileSync(file, 'utf8'));
  for (let i = 1; i < TURN_LEDGER_MAX_TURNS; i++) state.turns.push(turn('t' + i));
  fs.writeFileSync(file, JSON.stringify(state));
  open().record(turn('last'));
  expect(open().turns().some(t => t.turn_id === 'first')).toBe(false);
  for (const bad of [['aa'], ['aa', 'aa'], ['aa', 'other'], ['aa', 'bb', 'extra']])
    expect(open().retainResponse(provider, 'resp', bad)).toBe(false);
  expect(open().retainResponse('openai', 'resp', ids)).toBe(false);
  expect(open().reconcileResponse(provider, 'resp', [...ids].reverse(), 2)).toBe(true);
  expect(open().claim(keys(provider, 'resp', []), turn('again'))).toBe(false);
  expect(open().retainResponse(provider, 'different', ids)).toBe(false);
  expect(open().claimed(keys('openai', 'resp', []))).toBe(false);
  past(); open().record(turn('later'));
  expect(open().claimed(keys(provider, 'resp', ids))).toBe(false);
});

it('never converts pending evidence or a partial original into a complete group', () => {
  const { initial, open, turn } = trial();
  expect(open().reconcileResponse(provider, 'r', ids, 2)).toBe(false);
  expect(open().claim(keys(provider, null, ids), turn('first'), 2)).toBe(true);
  initial.settle('first');
  const l = open();
  expect(l.claim(keys(provider, null, ['third']), turn('other'), 2)).toBe(true);
  l.settle('other');
  expect(open().retainResponse(provider, 'incomplete', ['third'])).toBe(false);
  expect(open().retainResponse(provider, 'mixed', ['aa', 'third'])).toBe(false);
  expect(open().retainResponse(provider, 'r', ids)).toBe(true);
});

it('holds a weaker copy after a conflicting read without assigning a legacy owner', () => {
  const { file, initial, open, turn, past } = trial();
  initial.settle('first');
  const state = JSON.parse(fs.readFileSync(file, 'utf8'));
  delete state.groups;
  fs.writeFileSync(file, JSON.stringify(state));
  expect(open().retainResponse(provider, 'missing', ids)).toBe(false);
  expect(open().reconcileResponse(provider, 'missing', ids, 2)).toBe(true);
  expect(open().claimed(keys(provider, 'missing', []))).toBe(false);
  expect(open().claim(keys(provider, 'missing', []), turn('replay'))).toBe(false);
  expect(fs.readFileSync(file, 'utf8')).not.toContain('missing');
  expect(open().claim(keys(provider, 'fresh', ['new']), turn('fresh'))).toBe(true);
  past(); open().record(turn('later'));
  expect(JSON.parse(fs.readFileSync(file, 'utf8')).unresolved).toEqual({});
});

it('keeps interruption evidence local and closes it only with newer work', () => {
  const w: Recognition = { notRunning: 0 };
  miss(w, 100, 'local');
  recorded(w, 99);
  expect(w.notRunning).toBe(1);
  recorded(w, 101);
  expect(w.lastGap).toEqual({ reason: 'recognition', since: 100, fresh: 101 });
  expect(recognitionReports([{ tool: 'private-client', reason: 'not_seen_running', since_ms: 100 }]))
    .toEqual([{ tool: 'registered-program', reason: 'not_seen_running', since_ms: 100 }]);
});

it('retains reverse aliases across cold restart at the original expiry only', () => {
  const { initial, open, turn, past } = trial();
  expect(initial.claim(keys(provider, 'r', []), turn('resp'), 2, 'device/store')).toBe(true);
  initial.settle('resp');
  expect(open().reconcileResponse(provider, 'r', ['c','d'], 2, 'device/store')).toBe(true);
  expect(open().claim(keys(provider, null, ['d','c']), turn('copy'))).toBe(false);
  expect(open().claimed(['c:c'])).toBe(true);
  expect(open().claimed(['c:d'])).toBe(true);
  expect(open().lateConflicts()).toBe(0);
  past(); open().record(turn('new'));
  expect(open().claimed(keys(provider, 'r', ['c','d']))).toBe(false);
});

it('never expands a pending, cross-source or incomplete observation into individual ownership', () => {
  const { initial, open, turn } = trial();
  initial.claim(keys(provider, 'r', []), turn('resp'), 2, 'a');
  expect(open().reconcileResponse(provider, 'r', ['x','y'], 2, 'a')).toBe(false);
  initial.settle('resp');
  for (const calls of [['x'], ['x','x'], ['x','y','z']])
    open().reconcileResponse(provider, 'r', calls, 2, 'a');
  open().reconcileResponse(provider, 'r', ['x','y'], 2, 'b');
  expect(open().claimed(['c:x','c:y','c:z'])).toBe(false);
  expect(open().claim(keys(provider, null, ['y','x']), turn('weaker'))).toBe(false);
  expect(open().claim(keys(provider, 'other', ['x','y']), turn('other'), 2, 'b')).toBe(true);
});

it('flags late overlap once without rewriting settled owners or attaching a fresh call', () => {
  const { initial, open, file, turn, past } = trial();
  initial.settle('first');
  initial.claim(keys(provider, 'r', []), turn('resp'), 2);
  initial.settle('resp');
  const before = JSON.parse(fs.readFileSync(file,'utf8'));
  for (const calls of [ids, [...ids].reverse(), ['aa','new']])
    expect(open().reconcileResponse(provider, 'r', calls, 2)).toBe(true);
  expect(open().lateConflicts()).toBe(1);
  expect(JSON.parse(fs.readFileSync(file,'utf8'))).toMatchObject({ claims: before.claims, owners: before.owners, turns: before.turns });
  expect(open().claimed(['c:new'])).toBe(false);
  past(); open().record(turn('future'));
  expect(open().lateConflicts()).toBe(0);
});
