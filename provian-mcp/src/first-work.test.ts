import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { firstWorkDeviceState, persistDeviceCredentialsFile } from './device-credentials';

let dir: string;
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'first-work-'));
});
afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('local first work guidance', () => {
  const wallet = 'wallet_aw_one';
  it('offers registration only on an empty account', () => {
    expect(firstWorkDeviceState(wallet, dir)).toBe('unregistered');
    for (const name of ['pending-device-registration.json', 'pending-mcp-device-registration.json', 'credentials']) {
      const file = path.join(dir, name);
      fs.writeFileSync(file, 'incomplete', { mode: 0o600 });
      expect(firstWorkDeviceState(wallet, dir)).toBe('review');
      fs.unlinkSync(file);
    }
  });

  it('requires a complete same-wallet agent device on the same relay', () => {
    const file = path.join(dir, 'credentials');
    persistDeviceCredentialsFile({
      device_key: `pdk_${'1'.repeat(32)}`, device_secret: `pds_${'2'.repeat(64)}`, device_id: `dev_${'3'.repeat(64)}`,
      device_name: 'fixture', wallet_id: wallet, registration_id: 'mcp-device-registration-fixture',
    }, file);
    expect(firstWorkDeviceState(wallet, dir)).toBe('same_wallet');
    expect(firstWorkDeviceState('wallet_aw_other', dir)).toBe('review');
    const original = fs.readFileSync(file, 'utf8');
    for (const invalid of [original.replace('OWNER_TYPE=agent', 'OWNER_TYPE=human'),
      original.replace('api.provian.ai', 'example.invalid'), original + '\nPROVIAN_OWNER_TYPE=agent\n']) {
      fs.writeFileSync(file, invalid);
      expect(firstWorkDeviceState(wallet, dir)).toBe('review');
      expect(fs.readFileSync(file, 'utf8')).toBe(invalid);
    }
  });
});
