import { describe, expect, it } from 'vitest';
import { processAiTool } from './ai-tools';
import { parseTableAnswer } from './process-table';
import { processesFromTable } from './running-programs';

const fixed = '/Users/test/Library/Application Support/Claude/claude-code-fixed/a/claude.app/Contents/MacOS/claude';
const signed = 'com.anthropic.claude-code';
function host(path: string, claudeIdentity: unknown, platform: 'darwin' | 'win32' = 'darwin') {
  const rows = parseTableAnswer({procs:[{pid:932, start:120, path, exe:path, argv:[fixed], comm:fixed, claudeIdentity}]}, platform)!;
  return processesFromTable({rows,at:125000},platform,-1)[0]!;
}
describe('Claude Code desktop process identity', () => {
  it('follows either signed update slot', () => {
    for (const p of [fixed, fixed.replace('/a/', '/b/')]) {
      expect(processAiTool(host(p,signed))).toBe('claude');
      expect(processAiTool(host(p,signed), [])).toBeNull();
      for (const i of [undefined,false,true,'claude','com.anthropic.claudefordesktop','codex'])
        expect(processAiTool(host(p,i))).toBeNull();
      expect(processAiTool(host(p,signed,'win32'))).toBeNull();
    }
  });
  it('rejects other programs and stale paths, and preserves other existing installs', () => {
    for (const p of ['/Applications/Claude.app/Contents/MacOS/Claude','/tmp/claude','/usr/bin/node',fixed+'-other',fixed.replace('claude-code-fixed','different')])
      expect(processAiTool(host(p,signed))).toBeNull();
    expect(processAiTool(host(fixed.replace('claude-code-fixed/a','claude-code/2.1/x'),undefined))).toBe('claude');
    expect(processAiTool(host('/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe',undefined))).toBe('claude');
  });
});
