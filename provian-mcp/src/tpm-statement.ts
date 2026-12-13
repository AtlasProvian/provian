/**
 * TPM signers for device statements in the local stdio server — the same two the agent SDK uses:
 *
 *   - `tpm_p256`: a non-exportable P-256 key inside this machine's TPM, made when the device was
 *     registered. Windows keeps it as a named user key in the Microsoft Platform Crypto Provider; Linux keeps its TPM-wrapped blobs in
 *     `~/.provian/tpm-keys/<alias>/` and loads them under the owner-hierarchy primary. Raw r||s over
 *     sha256(message). No certificate chain vouches for it: stated `asserted`.
 *   - `tpm2_quote` (Linux): a quote by the cloud vTPM's certified attestation key, qualifying data
 *     sha256(message). The attestation key is re-derived from the template the platform stores in
 *     NV, and a quote ships only when that key is the one the stored certificate names.
 *
 * Every program runs through quiet-child (hidden on Windows). Each call is synchronous, as the
 * server's statement hook is.
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createPublicKey, X509Certificate } from 'crypto';
import { spawnSync } from './quiet-child';

export const TPM_KEY_ALIAS_RE = /^provian-statement-[0-9a-f-]{36}$/;

/** Runs one program and returns its stdout; throws when it does not exit 0. The test seam. */
export type ProgramRunner = (file: string, args: string[], opts?: { cwd?: string; timeoutMs?: number }) => Buffer;

export const defaultProgramRunner: ProgramRunner = (file, args, opts = {}) => {
  const r = spawnSync(file, args, {
    ...(opts.cwd ? { cwd: opts.cwd } : {}),
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: opts.timeoutMs ?? 30_000,
    windowsHide: true,
  });
  if (r.status !== 0 || !Buffer.isBuffer(r.stdout)) throw new Error(`${path.basename(file)} exited ${String(r.status)}`);
  return r.stdout;
};

const HEX64 = /^[0-9a-f]{64}$/;

// ─── tpm_p256 on Windows ─────────────────────────────────────────────────────

const PCP = 'Microsoft Platform Crypto Provider';

/** Sign a sha256 digest with the TPM key a Windows device registered. Raw 64-byte r||s. */
export function windowsTpmSign(alias: string, digestHex: string, run: ProgramRunner = defaultProgramRunner): Buffer {
  if (!TPM_KEY_ALIAS_RE.test(alias)) throw new Error('invalid TPM key alias');
  if (!HEX64.test(digestHex)) throw new Error('digest must be sha256 hex');
  const script = `$ErrorActionPreference='Stop'
$prov=New-Object System.Security.Cryptography.CngProvider('${PCP}')
$k=[System.Security.Cryptography.CngKey]::Open('${alias}', $prov)
if ($k.Provider.Provider -ne '${PCP}') { throw 'key is not in the TPM' }
$e=New-Object System.Security.Cryptography.ECDsaCng($k)
$h=[byte[]]::new(32)
for ($i=0; $i -lt 32; $i++) { $h[$i]=[Convert]::ToByte('${digestHex}'.Substring($i*2,2),16) }
($e.SignHash($h) | ForEach-Object { $_.ToString('x2') }) -join ''`;
  const exe = path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const encoded = Buffer.from(script, 'utf16le').toString('base64');
  const hex = run(exe, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded], { timeoutMs: 60_000 })
    .toString('utf8').trim();
  if (!/^[0-9a-f]{128}$/.test(hex)) throw new Error('the TPM returned no P-256 signature');
  return Buffer.from(hex, 'hex');
}

// ─── tpm_p256 on Linux ───────────────────────────────────────────────────────

const PRIMARY_ARGS = ['-C', 'o', '-g', 'sha256', '-G', 'ecc256'];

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

/** Sign a sha256 digest with the TPM key a Linux device registered. Raw 64-byte r||s. */
export function linuxTpmSign(
  alias: string,
  digestHex: string,
  opts: { home?: string; toolsDir?: string; run?: ProgramRunner } = {},
): Buffer {
  if (!TPM_KEY_ALIAS_RE.test(alias)) throw new Error('invalid TPM key alias');
  if (!HEX64.test(digestHex)) throw new Error('digest must be sha256 hex');
  const run = opts.run ?? defaultProgramRunner;
  const tool = (n: string): string => (opts.toolsDir ? path.join(opts.toolsDir, n) : n);
  const dir = path.join(opts.home ?? os.homedir(), '.provian', 'tpm-keys', alias);
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-tpmkey-'));
  try {
    run(tool('tpm2_createprimary'), [...PRIMARY_ARGS, '-c', path.join(work, 'primary.ctx')], { cwd: work });
    run(tool('tpm2_load'), ['-C', path.join(work, 'primary.ctx'), '-u', path.join(dir, 'key.pub'), '-r', path.join(dir, 'key.priv'), '-c', path.join(work, 'key.ctx')], { cwd: work });
    const d = path.join(work, 'digest.bin');
    const s = path.join(work, 'sig.bin');
    fs.writeFileSync(d, Buffer.from(digestHex, 'hex'));
    run(tool('tpm2_sign'), ['-c', path.join(work, 'key.ctx'), '-g', 'sha256', '-s', 'ecdsa', '-d', '-o', s, d], { cwd: work });
    return tpmtEcdsaToRaw(fs.readFileSync(s));
  } finally {
    try { run(tool('tpm2_flushcontext'), ['-t'], { cwd: work }); } catch { /* best effort: free transient handles */ }
    fs.rmSync(work, { recursive: true, force: true });
  }
}

// ─── tpm2_quote on Linux (cloud vTPM with a certified attestation key) ───────

const TPMA_NAMES: ReadonlyArray<[number, string]> = [
  [0x00000002, 'fixedtpm'], [0x00000004, 'stclear'], [0x00000010, 'fixedparent'], [0x00000020, 'sensitivedataorigin'],
  [0x00000040, 'userwithauth'], [0x00000080, 'adminwithpolicy'], [0x00000400, 'noda'], [0x00000800, 'encryptedduplication'],
  [0x00010000, 'restricted'], [0x00020000, 'decrypt'], [0x00040000, 'sign'],
];

/** The RSA fields of a TPMT_PUBLIC template: attributes (tpm2-tools spelling), key bits, unique bytes. */
export function parseRsaAkTemplate(tmpl: Buffer): { attrs: string; keyBits: number; unique: Buffer; nameAlg: string } | null {
  try {
    let o = 0;
    if (tmpl.readUInt16BE(0) === tmpl.length - 2) o = 2; // TPM2B_PUBLIC wrapper
    const type = tmpl.readUInt16BE(o); o += 2;
    if (type !== 0x0001) return null; // TPM_ALG_RSA only
    const nameAlgCode = tmpl.readUInt16BE(o); o += 2;
    const attrBits = tmpl.readUInt32BE(o); o += 4;
    const policyLen = tmpl.readUInt16BE(o); o += 2 + policyLen;
    const sym = tmpl.readUInt16BE(o); o += 2;
    if (sym !== 0x0010) return null; // TPM_ALG_NULL symmetric
    const scheme = tmpl.readUInt16BE(o); o += 2;
    if (scheme !== 0x0014) return null; // RSASSA
    o += 2; // scheme hash
    const keyBits = tmpl.readUInt16BE(o); o += 2;
    o += 4; // exponent
    const uniqueLen = tmpl.readUInt16BE(o); o += 2;
    const unique = tmpl.subarray(o, o + uniqueLen);
    if (unique.length !== uniqueLen) return null;
    const attrs = TPMA_NAMES.filter(([bit]) => (attrBits & bit) !== 0).map(([, name]) => name).join('|');
    const nameAlg = nameAlgCode === 0x000b ? 'sha256' : nameAlgCode === 0x000c ? 'sha384' : 'sha256';
    return { attrs, keyBits, unique, nameAlg };
  } catch {
    return null;
  }
}

function publicKeysMatch(publicKeyPem: string, certPem: string): boolean {
  try {
    const a = createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' });
    const b = new X509Certificate(certPem).publicKey.export({ type: 'spki', format: 'der' });
    return a.equals(b);
  } catch {
    return false;
  }
}

function derToPem(der: Buffer): string {
  const b64 = der.toString('base64').match(/.{1,64}/g)?.join('\n') ?? '';
  return `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----`;
}

/**
 * A quote by the certified attestation key over `nonceHex` (base64 quote, signature, TPMT_PUBLIC),
 * or null when this machine has no certified key it can re-derive.
 */
export function linuxTpmQuote(
  nonceHex: string,
  opts: { toolsDir?: string; run?: ProgramRunner } = {},
): { quote: string; signature: string; ak_public: string } | null {
  if (!HEX64.test(nonceHex)) throw new Error('nonce must be sha256 hex');
  const run = opts.run ?? defaultProgramRunner;
  const tool = (n: string): string => (opts.toolsDir ? path.join(opts.toolsDir, n) : n);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-tpm-'));
  try {
    const akCrt = path.join(dir, 'ak.crt');
    const akTmpl = path.join(dir, 'ak.tmpl');
    run(tool('tpm2_nvread'), ['0x1c10000', '-o', akCrt], { cwd: dir, timeoutMs: 20_000 });
    run(tool('tpm2_nvread'), ['0x1c10001', '-o', akTmpl], { cwd: dir, timeoutMs: 20_000 });
    const template = parseRsaAkTemplate(fs.readFileSync(akTmpl));
    if (!template) return null;
    const certDer = fs.readFileSync(akCrt);
    const leafPem = certDer.subarray(0, 10).toString('utf8').includes('BEGIN') ? certDer.toString('utf8') : derToPem(certDer);
    let akCtx: string | null = null;
    for (const endian of ['LE', 'BE'] as const) {
      const uniqueFile = path.join(dir, `unique.${endian}`);
      const size = Buffer.alloc(2);
      if (endian === 'LE') size.writeUInt16LE(template.unique.length, 0); else size.writeUInt16BE(template.unique.length, 0);
      fs.writeFileSync(uniqueFile, Buffer.concat([size, template.unique]));
      const ctx = path.join(dir, `ak.${endian}.ctx`);
      try {
        run(tool('tpm2_createprimary'), ['-C', 'e', '-G', `rsa${template.keyBits}:rsassa-sha256:null`, '-g', template.nameAlg, '-a', template.attrs, '-u', uniqueFile, '-c', ctx], { cwd: dir, timeoutMs: 20_000 });
      } catch { continue; }
      const pemFile = path.join(dir, `ak.${endian}.pem`);
      run(tool('tpm2_readpublic'), ['-c', ctx, '-f', 'pem', '-o', pemFile], { cwd: dir, timeoutMs: 20_000 });
      if (publicKeysMatch(fs.readFileSync(pemFile, 'utf8'), leafPem)) { akCtx = ctx; break; }
    }
    if (!akCtx) return null;
    const akPub = path.join(dir, 'ak.pub');
    const msg = path.join(dir, 'quote.msg');
    const sig = path.join(dir, 'quote.sig');
    run(tool('tpm2_readpublic'), ['-c', akCtx, '-f', 'tpmt', '-o', akPub], { cwd: dir, timeoutMs: 20_000 });
    run(tool('tpm2_quote'), ['-c', akCtx, '-l', 'sha256:0,1,2,3,4,5,6,7', '-q', nonceHex, '-g', 'sha256', '-m', msg, '-s', sig], { cwd: dir, timeoutMs: 20_000 });
    return {
      quote: fs.readFileSync(msg).toString('base64'),
      signature: fs.readFileSync(sig).toString('base64'),
      ak_public: fs.readFileSync(akPub).toString('base64'),
    };
  } finally {
    try { run(tool('tpm2_flushcontext'), ['-t'], { cwd: dir }); } catch { /* best effort */ }
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
