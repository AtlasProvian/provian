import fs from 'fs';
import os from 'os';
import path from 'path';
import { describe, expect, it } from 'vitest';
import {
  SESSION_COVERAGE_MAX_LAG_MS,
  SessionContentLedger,
  currentSessionId,
  mcpServerOfTool,
  originIsWitnessed,
  readKnownMcpServers,
  readSessionContent,
  sessionIdsForFile,
  sessionRefSha256,
} from './session-content';
import type { InputOrigin } from './input-origins';

const witnessed = (id: string): InputOrigin => ({ hash: `sha256:${id}`, origin_identifier: id, witnessed: true, witness: { type: 'observer_device', identity: 'dev_1' } });
const unwitnessed = (id: string): InputOrigin => ({ hash: `sha256:${id}`, origin_identifier: id, witnessed: false });

function tmp(): string { return fs.mkdtempSync(path.join(os.tmpdir(), 'provian-session-content-')); }

describe('session content ledger', () => {
  it('every origin witnessed and only known MCP servers → clean (counted)', () => {
    const dir = tmp(); let now = 1_000_000;
    const l = new SessionContentLedger(dir, () => new Set(['provian', 'github']), () => now);
    l.record(['s1'], [
      { name: 'WebFetch', origins: [witnessed('domain:a.example'), witnessed('private_url_path')] },
      { name: 'mcp__github__get_issue', origins: [] },
      { name: 'mcp__provian__present', origins: [] },
    ]);
    l.flush();
    expect(readSessionContent('s1', { dir, nowMs: now })).toEqual({ ref_sha256: sessionRefSha256('s1'), content: 'clean', origins_seen: 4, origins_unwitnessed: 0 });
    now += 1;
  });

  it('RED: an unwitnessed origin taints the session, and taint never clears', () => {
    const dir = tmp();
    const l = new SessionContentLedger(dir, () => new Set(['provian']), () => 5);
    l.record(['s'], [{ name: 'Read', origins: [unwitnessed('private_file')] }]);
    l.record(['s'], [{ name: 'Read', origins: [witnessed('domain:b.example')] }]);
    l.flush();
    expect(readSessionContent('s', { dir, nowMs: 5 })).toMatchObject({ content: 'tainted', origins_seen: 2, origins_unwitnessed: 1 });
  });

  it('RED: a witness type the capture does not stamp is unwitnessed', () => {
    expect(originIsWitnessed({ hash: 'h', origin_identifier: 'x', witnessed: true, witness: { type: 'agent_claim', identity: 'me' } })).toBe(false);
    expect(originIsWitnessed({ hash: 'h', origin_identifier: 'x', witnessed: true })).toBe(false);
    expect(originIsWitnessed(witnessed('x'))).toBe(true);
  });

  it('RED: a tool from an MCP server outside the known set taints; a shell result taints', () => {
    const dir = tmp();
    const l = new SessionContentLedger(dir, () => new Set(['provian']), () => 1);
    l.record(['m'], [{ name: 'mcp__unknown-server__read_mail', origins: [] }]);
    l.record(['sh'], [{ name: 'Bash', origins: [] }]);
    l.flush();
    expect(readSessionContent('m', { dir, nowMs: 1 })).toMatchObject({ content: 'tainted', origins_unwitnessed: 1 });
    expect(readSessionContent('sh', { dir, nowMs: 1 })).toMatchObject({ content: 'tainted', origins_unwitnessed: 1 });
  });

  it('RED: no observer entry → unknown, never clean; a clean entry not brought up to date → unknown', () => {
    const dir = tmp();
    expect(readSessionContent('never-seen', { dir })).toMatchObject({ content: 'unknown', origins_seen: 0, origins_unwitnessed: 0 });
    const l = new SessionContentLedger(dir, () => new Set(['provian']), () => 1000);
    l.record(['old'], [{ name: 'WebFetch', origins: [witnessed('domain:c.example')] }]);
    l.flush();
    expect(readSessionContent('old', { dir, nowMs: 1000 + SESSION_COVERAGE_MAX_LAG_MS }).content).toBe('clean');
    expect(readSessionContent('old', { dir, nowMs: 1001 + SESSION_COVERAGE_MAX_LAG_MS }).content).toBe('unknown');
  });

  it('the same origin read twice counts once; the ledger persists across instances', () => {
    const dir = tmp();
    const a = new SessionContentLedger(dir, () => new Set(['provian']), () => 1);
    a.record(['p'], [{ name: 'WebFetch', origins: [witnessed('domain:d.example')] }]);
    a.flush();
    const b = new SessionContentLedger(dir, () => new Set(['provian']), () => 2);
    b.record(['p'], [{ name: 'WebFetch', origins: [witnessed('domain:d.example')] }]);
    b.flush();
    expect(readSessionContent('p', { dir, nowMs: 2 })).toMatchObject({ content: 'clean', origins_seen: 1 });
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

  it('the known set is the device file plus Provian', () => {
    const home = tmp();
    expect([...readKnownMcpServers(home)]).toEqual(['provian']);
    fs.mkdirSync(path.join(home, '.provian'));
    fs.writeFileSync(path.join(home, '.provian', 'known-mcp-servers.json'), JSON.stringify({ servers: ['GitHub', 7] }));
    expect([...readKnownMcpServers(home)].sort()).toEqual(['github', 'provian']);
  });
});
