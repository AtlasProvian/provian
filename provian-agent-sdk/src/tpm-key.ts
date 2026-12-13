/**
 * A P-256 key created inside this machine's TPM, for device statements (`tpm_p256`).
 *
 *   - Windows: a named user key in the Microsoft Platform Crypto Provider (the TPM's key storage
 *     provider), created in the TPM and not exportable. The provider does not export the public
 *     half either, so it is recovered from two signatures over fixed digests. PowerShell runs hidden
 *     (quiet-child); the script travels as an encoded command and carries only a validated alias
 *     and hex digests.
 *   - Linux: tpm2-tools. A primary key under the owner hierarchy (re-derived the same way each
 *     time) parents an ECDSA-P256 signing key created with fixedtpm|fixedparent; only its
 *     TPM-wrapped blobs are kept on disk (~/.provian/tpm-keys/<alias>/, 0700), useless without
 *     this TPM.
 *
 * No certificate chain vouches for such a key, so a statement it signs is `asserted`, never
 * `attested`. A cloud vTPM with an attestation-key certificate uses the attested `tpm2_quote`
 * scheme instead.
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createHash, createPublicKey, randomUUID } from 'crypto';
import { p256 } from '@noble/curves/p256';
import { execFileSync } from './quiet-child';

export const TPM_KEY_ALIAS_RE = /^provian-statement-[0-9a-f-]{36}$/;

/** The platform seam: create a key (uncompressed public key hex) and sign a sha256 digest (raw r||s). */
export interface TpmKeyBackend {
  create(alias: string): string;
  signDigest(alias: string, digestHex: string): Buffer;
}

export function newTpmKeyAlias(): string { return `provian-statement-${randomUUID()}`; }

function assertAlias(alias: string): void {
  if (!TPM_KEY_ALIAS_RE.test(alias)) throw new Error('invalid TPM key alias');
}

// ─── Windows: Microsoft Platform Crypto Provider ─────────────────────────────

const PCP = 'Microsoft Platform Crypto Provider';

function powershell(script: string): string {
  const encoded = Buffer.from(`$ErrorActionPreference='Stop'\n${script}`, 'utf16le').toString('base64');
  const system = process.env.SystemRoot ?? 'C:\\Windows';
  const exe = path.join(system, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  return execFileSync(exe, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded],
    { encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 60_000, windowsHide: true }) as string;
}

/** PowerShell: `$e` is an ECDsaCng over the named user key, which must live in the TPM's provider. */
const OPEN_KEY = (alias: string) =>
  `$prov=New-Object System.Security.Cryptography.CngProvider('${PCP}')
$k=[System.Security.Cryptography.CngKey]::Open('${alias}', $prov)
if ($k.Provider.Provider -ne '${PCP}') { throw 'key is not in the TPM' }
$e=New-Object System.Security.Cryptography.ECDsaCng($k)`;

const SIGN_HEX = (digestHex: string) =>
  `$h=[byte[]]::new(32)
for ($i=0; $i -lt 32; $i++) { $h[$i]=[Convert]::ToByte('${digestHex}'.Substring($i*2,2),16) }
($e.SignHash($h) | ForEach-Object { $_.ToString('x2') }) -join ''`;

/** The two digests a new Windows key signs so its public key can be recovered (the provider will not export it). */
export function windowsKeyProbeDigests(alias: string): [string, string] {
  return [sha256Hex(`provian-tpm-key-public-1\n${alias}`), sha256Hex(`provian-tpm-key-public-2\n${alias}`)];
}

/**
 * The public key that made both signatures, as uncompressed hex. ECDSA lets a signature name its
 * key up to four candidates; exactly one must also verify the second signature, or nothing is
 * claimed.
 */
export function recoverP256PublicKey(probes: ReadonlyArray<{ digestHex: string; signature: Buffer }>): string {
  if (probes.length !== 2) throw new Error('two probe signatures are required');
  const [first, second] = probes;
  const found = new Set<string>();
  for (let bit = 0; bit < 4; bit++) {
    let pub: string;
    try {
      pub = p256.Signature.fromCompact(first.signature.toString('hex')).addRecoveryBit(bit)
        .recoverPublicKey(first.digestHex).toHex(false);
    } catch { continue; }
    const pubBytes = Buffer.from(pub, 'hex');
    const ok = (p: { digestHex: string; signature: Buffer }): boolean =>
      p256.verify(new Uint8Array(p.signature), new Uint8Array(Buffer.from(p.digestHex, 'hex')), new Uint8Array(pubBytes), { lowS: false, prehash: false });
    if (ok(first) && ok(second)) found.add(pub);
  }
  if (found.size !== 1) throw new Error('the TPM key\'s public key could not be determined');
  return [...found][0];
}

export const windowsTpmKeyBackend: TpmKeyBackend = {
  create(alias) {
    assertAlias(alias);
    // A named, non-exportable P-256 user key created inside the TPM. The provider does not export its
    // public half, so the key signs two fixed digests and the public key is recovered from them.
    const digests = windowsKeyProbeDigests(alias);
    const out = powershell(`$prov=New-Object System.Security.Cryptography.CngProvider('${PCP}')
$p=New-Object System.Security.Cryptography.CngKeyCreationParameters
$p.Provider=$prov
$p.ExportPolicy=[System.Security.Cryptography.CngExportPolicies]::None
$p.KeyUsage=[System.Security.Cryptography.CngKeyUsages]::Signing
$k=[System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::ECDsaP256, '${alias}', $p)
if ($k.Provider.Provider -ne '${PCP}') { $k.Delete(); throw 'key is not in the TPM' }
$e=New-Object System.Security.Cryptography.ECDsaCng($k)
${SIGN_HEX(digests[0])}
${SIGN_HEX(digests[1])}`);
    const sigs = out.trim().split(/\r?\n/).map((l) => l.trim());
    if (sigs.length !== 2 || !sigs.every((h) => /^[0-9a-f]{128}$/.test(h))) throw new Error('the TPM returned no P-256 signature');
    return recoverP256PublicKey([
      { digestHex: digests[0], signature: Buffer.from(sigs[0], 'hex') },
      { digestHex: digests[1], signature: Buffer.from(sigs[1], 'hex') },
    ]);
  },
  signDigest(alias, digestHex) {
    assertAlias(alias);
    if (!/^[0-9a-f]{64}$/.test(digestHex)) throw new Error('digest must be sha256 hex');
    const hex = powershell(`${OPEN_KEY(alias)}
${SIGN_HEX(digestHex)}`).trim();
    if (!/^[0-9a-f]{128}$/.test(hex)) throw new Error('the TPM returned no P-256 signature');
    return Buffer.from(hex, 'hex');
  },
};

// ─── Linux: tpm2-tools ───────────────────────────────────────────────────────

const PRIMARY_ARGS = ['-C', 'o', '-g', 'sha256', '-G', 'ecc256'];
const KEY_ATTRS = 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign';

/** Raw 64-byte r||s from a TPMT_SIGNATURE (ECDSA) as tpm2_sign writes it. */
export function tpmtEcdsaToRaw(sig: Buffer): Buffer {
  if (sig.length < 8 || sig.readUInt16BE(0) !== 0x0018) throw new Error('not an ECDSA TPMT_SIGNATURE');
  let off = 4;
  const part = (): Buffer => {
    const n = sig.readUInt16BE(off); off += 2;
    if (n === 0 || n > 32 || off + n > sig.length) throw new Error('malformed ECDSA signature');
    const v = sig.subarray(off, off + n); off += n;
    return Buffer.concat([Buffer.alloc(32 - n), v]);
  };
  const r = part();
  const s = part();
  return Buffer.concat([r, s]);
}

/**
 * Why this Linux user cannot use the TPM, or null when it can open it. The TPM is reached through
 * the kernel's resource manager (/dev/tpmrm0), which belongs to the `tss` group.
 */
export function linuxTpmAccessProblem(devDir = '/dev'): string | null {
  const candidates = ['tpmrm0', 'tpm0'].map((n) => path.join(devDir, n)).filter((p) => fs.existsSync(p));
  if (candidates.length === 0) return 'this machine has no TPM';
  for (const p of candidates) {
    try { fs.accessSync(p, fs.constants.R_OK | fs.constants.W_OK); return null; } catch { /* next */ }
  }
  return `the TPM (${candidates[0]}) cannot be opened by this user: add the user to the tss group`;
}

export function linuxTpmKeyBackend(opts: { home?: string; toolsDir?: string; devDir?: string } = {}): TpmKeyBackend {
  const root = path.join(opts.home ?? os.homedir(), '.provian', 'tpm-keys');
  const tool = (n: string): string => (opts.toolsDir ? path.join(opts.toolsDir, n) : n);
  const run = (n: string, args: string[], cwd: string): void => {
    try {
      execFileSync(tool(n), args, { cwd, stdio: ['ignore', 'ignore', 'pipe'], timeout: 30_000 });
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') throw new Error('tpm2-tools is not installed (the tpm2-tools package)');
      throw err;
    }
  };
  const withLoadedKey = <T>(alias: string, fn: (dir: string, keyCtx: string) => T): T => {
    const dir = path.join(root, alias);
    const work = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-tpmkey-'));
    try {
      run('tpm2_createprimary', [...PRIMARY_ARGS, '-c', path.join(work, 'primary.ctx')], work);
      run('tpm2_load', ['-C', path.join(work, 'primary.ctx'), '-u', path.join(dir, 'key.pub'), '-r', path.join(dir, 'key.priv'), '-c', path.join(work, 'key.ctx')], work);
      return fn(work, path.join(work, 'key.ctx'));
    } finally {
      try { run('tpm2_flushcontext', ['-t'], work); } catch { /* best effort: free transient handles */ }
      fs.rmSync(work, { recursive: true, force: true });
    }
  };
  return {
    create(alias) {
      assertAlias(alias);
      const problem = linuxTpmAccessProblem(opts.devDir);
      if (problem) throw new Error(problem);
      fs.mkdirSync(root, { recursive: true, mode: 0o700 });
      const dir = path.join(root, alias);
      fs.mkdirSync(dir, { mode: 0o700 });
      const work = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-tpmkey-'));
      try {
        run('tpm2_createprimary', [...PRIMARY_ARGS, '-c', path.join(work, 'primary.ctx')], work);
        run('tpm2_create', ['-C', path.join(work, 'primary.ctx'), '-G', 'ecc256:ecdsa-sha256', '-a', KEY_ATTRS,
          '-u', path.join(dir, 'key.pub'), '-r', path.join(dir, 'key.priv')], work);
        try { run('tpm2_flushcontext', ['-t'], work); } catch { /* best effort */ }
      } catch (err) {
        fs.rmSync(dir, { recursive: true, force: true });
        throw err;
      } finally {
        fs.rmSync(work, { recursive: true, force: true });
      }
      return withLoadedKey(alias, (w, keyCtx) => {
        const pem = path.join(w, 'key.pem');
        run('tpm2_readpublic', ['-c', keyCtx, '-f', 'pem', '-o', pem], w);
        const jwk = createPublicKey(fs.readFileSync(pem)).export({ format: 'jwk' }) as { crv?: string; x?: string; y?: string };
        if (jwk.crv !== 'P-256' || !jwk.x || !jwk.y) throw new Error('the TPM key is not P-256');
        return `04${Buffer.from(jwk.x, 'base64url').toString('hex')}${Buffer.from(jwk.y, 'base64url').toString('hex')}`;
      });
    },
    signDigest(alias, digestHex) {
      assertAlias(alias);
      if (!/^[0-9a-f]{64}$/.test(digestHex)) throw new Error('digest must be sha256 hex');
      return withLoadedKey(alias, (w, keyCtx) => {
        const d = path.join(w, 'digest.bin');
        const s = path.join(w, 'sig.bin');
        fs.writeFileSync(d, Buffer.from(digestHex, 'hex'));
        run('tpm2_sign', ['-c', keyCtx, '-g', 'sha256', '-s', 'ecdsa', '-d', '-o', s, d], w);
        return tpmtEcdsaToRaw(fs.readFileSync(s));
      });
    },
  };
}

/** This platform's backend, or null where there is none (a Mac uses the Secure Enclave instead). */
export function tpmKeyBackendFor(platform: NodeJS.Platform = process.platform): TpmKeyBackend | null {
  if (platform === 'win32') return windowsTpmKeyBackend;
  if (platform === 'linux') return linuxTpmKeyBackend();
  return null;
}

/** sha256 hex of a UTF-8 message. */
export function sha256Hex(message: string): string {
  return createHash('sha256').update(message, 'utf8').digest('hex');
}
