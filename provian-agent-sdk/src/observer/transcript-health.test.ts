import { describe, it, expect } from 'vitest';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { miss, ongoing, recorded, recognitionReports, NOT_RUNNING_MIN_MS, TOOL_WITNESS_IDLE_MS, type Recognition } from './transcript-health';
import { inspectEntry, witnessHealth } from '../scripts/witness-health';
import { describedProgramRunning } from './running-programs';

describe('repeated refusals and recovery', () => {
  const base = 1_800_000_000_000;
  const now = base + NOT_RUNNING_MIN_MS;
  it('counts distinct responses, even when many calls or the same records reappear', () => {
    const w:Recognition={ notRunning:0 };
    for(const id of ['one','one','two','one']) miss(w,base,id);
    expect(ongoing(w,now)).toBe(false);
    miss(w,base+10,'three');
    expect(ongoing(w,now-1)).toBe(false);
    expect(ongoing(w,now)).toBe(true);
    recorded(w,base+5);
    expect(ongoing(w,now)).toBe(true);
    expect(ongoing(w,now+TOOL_WITNESS_IDLE_MS)).toBe(false);
    miss(w,now+TOOL_WITNESS_IDLE_MS,'new');
    expect(w.notRunning).toBe(1);
    expect(ongoing(w,now+TOOL_WITNESS_IDLE_MS)).toBe(false);
  });

  it('keeps tool episodes separate locally and sends only the earliest public classification', () => {
    const a:Recognition={ notRunning:0 }, b:Recognition={ notRunning:0 };
    for (const id of ['1','2','3']) { miss(a,base,id); miss(b,base,id); }
    recorded(a,now);
    expect(ongoing(a,now)).toBe(false); expect(ongoing(b,now)).toBe(true);
    const item=(tool:string,since_ms:number)=>({tool,since_ms,reason:'not_seen_running' as const});
    expect(recognitionReports([item('codex',now),item('private-matter',base+12)],
      [item('codex',base),item('another-private',base+3)])).toEqual([item('codex',base),item('registered-program',base+3)]);
  });

  it('uses the OS executable and existing entry file only, with no implicit registration on symlink rotation', () => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(),'witness-inspect-'));
    try {
      const original = path.join(home,'old.js'), replacement=path.join(home,'current.js');
      fs.writeFileSync(original,''); fs.writeFileSync(replacement,'');
      const entry=path.join(home,'entry.js');fs.symlinkSync(original,entry);
      const proc={pid:1203,exe:'/usr/bin/node',realExe:'/usr/bin/node',argv:['node','--max-old-space-size=640',entry,'gateway','--secret','never-display']};
      const registered={program:'service',processNames:['node'],scriptPaths:[original]};
      expect(inspectEntry(proc).resolved_script).toBe(fs.realpathSync(original));
      fs.unlinkSync(entry);fs.symlinkSync(replacement,entry);
      const projection=inspectEntry(proc);
      expect(projection.resolved_script).toBe(fs.realpathSync(replacement));
      expect(JSON.stringify(projection)).not.toContain('never-display');
      expect(describedProgramRunning(registered,[proc])).toBe(false);
      expect(inspectEntry({...proc,argv:['node','-e',entry]}).script).toBeNull();
      expect(()=>inspectEntry({...proc,realExe:undefined})).toThrow();
      expect(witnessHealth(home)).toEqual([]);
    } finally {
      for (const file of fs.readdirSync(home)) fs.unlinkSync(path.join(home,file));
      fs.rmdirSync(home);
    }
  });
});
