#!/usr/bin/env node
/**
 * Build provian-se-sign (the Mac Secure Enclave signer) as one universal binary (arm64 + x86_64)
 * and stage it at bin/helpers/darwin/provian-se-sign, where the npm package ships it and the
 * hosted onboarding bundle embeds it. Builds only on a Mac; elsewhere it reports and leaves any
 * staged copy as it is. `--require` fails when no binary is staged at the end.
 */
import { execFileSync } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const pkg = join(here, '..', '..', 'provian-se-sign');
const out = join(here, '..', 'bin', 'helpers', 'darwin', 'provian-se-sign');
const require = process.argv.includes('--require');

if (process.platform === 'darwin') {
  const args = ['build', '-c', 'release', '--arch', 'arm64', '--arch', 'x86_64', '--package-path', pkg];
  execFileSync('swift', args, { stdio: ['ignore', 'ignore', 'inherit'] });
  // The universal build's output folder differs between Swift versions; ask Swift for it.
  const binDir = execFileSync('swift', [...args, '--show-bin-path'], { encoding: 'utf8' }).trim();
  const built = join(binDir, 'provian-se-sign');
  const archs = execFileSync('lipo', ['-archs', built], { encoding: 'utf8' }).trim().split(/\s+/).sort().join(' ');
  if (archs !== 'arm64 x86_64') throw new Error(`provian-se-sign is not universal (${archs})`);
  mkdirSync(dirname(out), { recursive: true });
  copyFileSync(built, out);
  chmodSync(out, 0o755);
  execFileSync('codesign', ['-s', '-', '-f', out], { stdio: 'ignore' });
  console.log(`provian-se-sign (universal) staged at ${out}`);
} else {
  console.log('provian-se-sign builds only on a Mac; leaving the staged copy as it is');
}
if (require && !existsSync(out)) {
  console.error('provian-se-sign is not staged; build it on a Mac first');
  process.exit(1);
}
