import { describe, expect, it } from 'vitest';
import { processAiTool, runningAiTools } from './ai-tools';
import { processesFromTable } from './running-programs';
import { parseTableAnswer } from './process-table';

const cli = '/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex';
const old = '/Applications/Codex.app/Contents/Resources/codex';
const desktop = '/Applications/Codex.app/Contents/MacOS/Codex';

function processRow(path: string | null, identity?: unknown, platform: 'darwin' | 'win32' = 'darwin') {
  const rows = parseTableAnswer({ procs: [{ pid: 123, start: 1234, path, exe: path, comm: cli, argv: [cli], codexIdentity: identity }] }, platform)!;
  return processesFromTable({ rows, at: 1235000 }, platform, -1)[0]!;
}

describe('Codex desktop liveness', () => {
  it('uses the native signing result and executable path together', () => {
    for (const path of [cli, cli.replace('ChatGPT.app', 'Codex.app'), old]) {
      expect(processAiTool(processRow(path, 'codex'))).toBe('codex');
      for (const id of [undefined, null, false, true, 'com.openai.codex', 'other']) {
        expect(processAiTool(processRow(path, id))).toBeNull();
      }
    }
    expect(processAiTool(processRow(desktop, 'com.openai.codex'))).toBe('codex');
    expect(processAiTool(processRow(desktop))).toBeNull();
    expect(processAiTool(processRow(cli, 'codex', 'win32'))).toBeNull();
    expect(processAiTool(processRow(cli, 'codex'), [])).toBeNull();
  });

  it('does not trust the outer ChatGPT process, other helpers, a directory or argv', () => {
    for (const path of [null, '/Applications/ChatGPT.app/Contents/MacOS/ChatGPT', '/tmp/codex',
      '/Applications/Codex.app/Contents/tmp/codex', cli + '-other', old + '.exe',
      cli.replace('ChatGPT.app', 'Other.app'), cli.replace('codex-cli', 'tools'), '/bin/sh']) {
      expect(processAiTool(processRow(path, 'codex'))).toBeNull();
    }
    expect(processAiTool({ argv: [cli] })).toBeNull();
  });

  it('keeps a single Codex sighting across multiple processes and retains existing CLI installations', () => {
    const packaged = processRow('/opt/homebrew/Caskroom/codex/1.0/codex');
    const npm = processRow('/usr/local/lib/node_modules/@openai/codex/vendor/aarch64-apple-darwin/codex/codex');
    for (const row of [packaged, npm]) expect(processAiTool(row)).toBe('codex');
    const up = runningAiTools([processRow(cli, 'codex'), { ...npm, pid: 321 }], undefined, -1);
    expect([...up.running].filter(([, active]) => active)).toEqual([['codex', true]]);
    expect(up.starts.get('codex')).toBe(1234000);
  });
});
