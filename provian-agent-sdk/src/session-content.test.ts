import fs from 'fs';
import os from 'os';
import path from 'path';
import { describe, expect, it } from 'vitest';
import {
  CLEAN_CONTENT_WITNESS_TYPES,
  SESSION_COVERAGE_MAX_LAG_MS,
  SessionContentLedger,
  currentSessionId,
  mcpServerOfTool,
  originIsClean,
  readSessionContent,
  sessionIdsForFile,
  sessionRefSha256,
  type SessionOrigin,
} from './session-content';
import { toolInputOriginDrafts, stampWitness, observerDeviceWitness } from './observer/origin-capture';

const deviceWitness = { type: 'observer_device', identity: 'dev_1' };
const deviceSeen = (id: string): SessionOrigin => ({ hash: `sha256:${id}`, origin_identifier: id, witnessed: true, witness: deviceWitness });
const ownerVouched = (id: string, type = 'origin_owner_signature'): SessionOrigin => ({
  hash: `sha256:${id}`, origin_identifier: id, witnessed: true, witness: { type, identity: 'owner_1' },
});
const inIdentitySet = (id: string, ownerId?: string): SessionOrigin => ({
  hash: `sha256:${id}`,
  origin_identifier: id,
  witnessed: true,
  witness: deviceWitness,
  ...(ownerId ? { owner_id: ownerId } : { owner_in_identity_set: true }),
});
const actorDeclared = (id: string): SessionOrigin => ({ hash: `sha256:${id}`, origin_identifier: id, witnessed: false });

function tmp(): string { return fs.mkdtempSync(path.join(os.tmpdir(), 'provian-session-content-')); }

describe('session content ledger (H-1 attribution rule)', () => {
  it('clean ONLY when origins are owned inside the session identity set or owner-vouched for that content', () => {
    const dir = tmp(); let now = 1_000_000;
    const l = new SessionContentLedger(dir, () => new Set(['wallet_aw_self']), () => now);
    l.record(['s1'], [
      { name: 'Read', origins: [inIdentitySet('private_file', 'wallet_aw_self')] },
      { name: 'Read', origins: [inIdentitySet('private_file_2')] },
      { name: 'Verify', origins: [ownerVouched('out:wallet:0xabc', 'verified_signed_output')] },
      { name: 'Present', origins: [ownerVouched('pres_1', 'verified_presentation')] },
      { name: 'Record', origins: [ownerVouched('pe_1', 'verified_record')] },
      { name: 'Ledger', origins: [ownerVouched('ledger_1', 'ledger')] },
      { name: 'SignedOrigin', origins: [ownerVouched('doc_1', 'origin_owner_signature')] },
    ]);
    l.flush();
    expect(readSessionContent('s1', { dir, nowMs: now })).toEqual({
      ref_sha256: sessionRefSha256('s1'),
      content: 'clean',
      origins_seen: 7,
      origins_unwitnessed: 0,
    });
  });

  it('RED: observer_device witness on WebFetch/Read taints session (seeing the read does not make content clean)', () => {
    const dir = tmp();
    const l = new SessionContentLedger(dir, () => new Set(['wallet_aw_self']), () => 10);
    const w = observerDeviceWitness('dev_1', 'agent', 'software');
    const webOrigins = toolInputOriginDrafts('WebFetch', { url: 'https://untrusted.example/page' }).map((d) => stampWitness(d, w));
    const fileOrigins = toolInputOriginDrafts('Read', { file_path: '/tmp/someone-elses-file.txt' }).map((d) => stampWitness(d, w));
    l.record(['s_web'], [{ name: 'WebFetch', origins: webOrigins }]);
    l.record(['s_file'], [{ name: 'Read', origins: fileOrigins }]);
    l.flush();
    // PE input_origins still carry witnessed: true for independence multiplier, while session_content is tainted.
    expect(webOrigins.every((o) => o.witnessed === true)).toBe(true);
    expect(fileOrigins.every((o) => o.witnessed === true)).toBe(true);
    expect(readSessionContent('s_web', { dir, nowMs: 10 })).toMatchObject({ content: 'tainted', origins_seen: 2, origins_unwitnessed: 2 });
    expect(readSessionContent('s_file', { dir, nowMs: 10 })).toMatchObject({ content: 'tainted', origins_seen: 1, origins_unwitnessed: 1 });
  });

  it('RED: no allowlist or catalog — every MCP server outside identity set (including provian), shell, actor-declared, and zero-origin calls taint', () => {
    const dir = tmp();
    const l = new SessionContentLedger(dir, () => new Set(), () => 20);
    l.record(['s_mcp_provian'], [{ name: 'mcp__provian__present', origins: [] }]);
    l.record(['s_mcp_mail'], [{ name: 'mcp__gmail__read_email', origins: [] }]);
    l.record(['s_shell'], [{ name: 'Bash', origins: [] }]);
    l.record(['s_search'], [{ name: 'WebSearch', origins: [] }]);
    l.record(['s_grep'], [{ name: 'Grep', origins: [] }]);
    l.record(['s_actor'], [{ name: 'Custom', origins: [actorDeclared('domain:self-claimed.example')] }]);
    l.flush();
    for (const id of ['s_mcp_provian', 's_mcp_mail', 's_shell', 's_search', 's_grep', 's_actor']) {
      expect(readSessionContent(id, { dir, nowMs: 20 })).toMatchObject({ content: 'tainted', origins_unwitnessed: 1 });
    }
  });

  it('RED: taint never clears when clean content follows tainted content', () => {
    const dir = tmp();
    const l = new SessionContentLedger(dir, () => new Set(['wallet_aw_self']), () => 5);
    l.record(['s'], [{ name: 'WebFetch', origins: [deviceSeen('domain:evil.example')] }]);
    l.record(['s'], [{ name: 'Read', origins: [inIdentitySet('private_file', 'wallet_aw_self')] }]);
    l.flush();
    expect(readSessionContent('s', { dir, nowMs: 5 })).toMatchObject({ content: 'tainted', origins_seen: 2, origins_unwitnessed: 1 });
  });

  it('originIsClean enforces exact rules and rejects observer_device, forge_webhook, chain_watcher, and actor-declared origins', () => {
    const idSet = new Set(['wallet_aw_self']);
    for (const t of CLEAN_CONTENT_WITNESS_TYPES) {
      expect(originIsClean(ownerVouched('x', t), idSet)).toBe(true);
    }
    expect(originIsClean(inIdentitySet('x', 'wallet_aw_self'), idSet)).toBe(true);
    expect(originIsClean(inIdentitySet('x', 'other_owner'), idSet)).toBe(false);
    expect(originIsClean(deviceSeen('domain:a.example'), idSet)).toBe(false);
    expect(originIsClean({ hash: 'h', origin_identifier: 'x', witnessed: true, witness: { type: 'forge_webhook', identity: 'gh' } }, idSet)).toBe(false);
    expect(originIsClean({ hash: 'h', origin_identifier: 'x', witnessed: true, witness: { type: 'chain_watcher', identity: 'base' } }, idSet)).toBe(false);
    expect(originIsClean({ hash: 'h', origin_identifier: 'x', witnessed: false, owner_in_identity_set: true }, idSet)).toBe(false);
  });

  it('RED: no observer entry → unknown, never clean; a clean entry not brought up to date → unknown', () => {
    const dir = tmp();
    expect(readSessionContent('never-seen', { dir })).toMatchObject({ content: 'unknown', origins_seen: 0, origins_unwitnessed: 0 });
    const l = new SessionContentLedger(dir, () => new Set(['wallet_aw_self']), () => 1000);
    l.record(['old'], [{ name: 'Read', origins: [inIdentitySet('private_file', 'wallet_aw_self')] }]);
    l.flush();
    expect(readSessionContent('old', { dir, nowMs: 1000 + SESSION_COVERAGE_MAX_LAG_MS }).content).toBe('clean');
    expect(readSessionContent('old', { dir, nowMs: 1001 + SESSION_COVERAGE_MAX_LAG_MS }).content).toBe('unknown');
  });

  it('the same origin read twice counts once; the ledger persists across instances', () => {
    const dir = tmp();
    const a = new SessionContentLedger(dir, () => new Set(['wallet_aw_self']), () => 1);
    a.record(['p'], [{ name: 'Read', origins: [inIdentitySet('private_file', 'wallet_aw_self')] }]);
    a.flush();
    const b = new SessionContentLedger(dir, () => new Set(['wallet_aw_self']), () => 2);
    b.record(['p'], [{ name: 'Read', origins: [inIdentitySet('private_file', 'wallet_aw_self')] }]);
    b.flush();
    expect(readSessionContent('p', { dir, nowMs: 2 })).toMatchObject({ content: 'clean', origins_seen: 1, origins_unwitnessed: 0 });
  });

  it('a tampered entry file reads as unknown (never trusted shape-blind)', () => {
    const dir = tmp();
    fs.writeFileSync(path.join(dir, `${sessionRefSha256('t')}.json`), JSON.stringify({ v: 1, ref_sha256: 'other', seen: [], unwitnessed: [], observed_at_ms: 1 }));
    expect(readSessionContent('t', { dir, nowMs: 1 }).content).toBe('unknown');
  });
});

describe('session identifiers', () => {
  it('a session file is known by its name and a trailing UUID', () => {
    expect(sessionIdsForFile('/h/.claude/projects/x/0b5c1a2e-1111-4222-8333-944455556666.jsonl')).toEqual(['0b5c1a2e-1111-4222-8333-944455556666']);
    expect(sessionIdsForFile('/h/.codex/sessions/2026/12/13/rollout-2026-12-13T10-00-00-0B5C1A2E-1111-4222-8333-944455556666.jsonl'))
      .toEqual(['rollout-2026-12-13T10-00-00-0B5C1A2E-1111-4222-8333-944455556666', '0b5c1a2e-1111-4222-8333-944455556666']);
  });

  it('the agent names its session by option or PROVIAN_SESSION_ID; none → null', () => {
    expect(currentSessionId('abc', {})).toBe('abc');
    expect(currentSessionId(undefined, { PROVIAN_SESSION_ID: ' xyz ' })).toBe('xyz');
    expect(currentSessionId(undefined, {})).toBeNull();
  });

  it('MCP server of a harness tool name', () => {
    expect(mcpServerOfTool('mcp__github__get_issue')).toBe('github');
    expect(mcpServerOfTool('mcp__my-server.x__t')).toBe('my_server_x');
    expect(mcpServerOfTool('WebFetch')).toBeNull();
  });
});
