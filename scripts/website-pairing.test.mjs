import { describe, expect, it } from 'vitest';
import { buildDeviceBootstrapCommand, buildDeviceBootstrapCommandWindows } from '../provian-backend/src/core/device-bootstrap-script';
import { isPairingCode, readPairingStatus } from '../provian-website/src/app/pair/pairingStatus';

const token = 'ab'.repeat(32);
function approved(value = token, relayUrl = 'https://api.provian.ai') {
    return {
        state: 'waiting_for_computer',
        macLinux: buildDeviceBootstrapCommand({ token: value, relayUrl }),
        windows: buildDeviceBootstrapCommandWindows({ token: value, relayUrl }),
    };
}

describe('computer pairing', () => {
    it('separates the short phone code from the approved setup token', () => {
        expect(isPairingCode('abcd12345678')).toBe(true);
        for (const invalid of [token, 'abcd12345678\n', 'abcdefghi123', 123, null]) expect(isPairingCode(invalid)).toBe(false);
        expect(readPairingStatus(approved())).toEqual({ state: 'waiting_for_computer', token });
        expect(readPairingStatus({ ...approved(), state: 'waiting_for_phone' })).toEqual({ state: 'waiting_for_phone' });
        const connected = { state: 'connected', name: 'Test', firstProof: false };
        expect(readPairingStatus({ ...approved(), ...connected })).toEqual(connected);
    });
    it('rejects missing, modified, malformed and conflicting replies', () => {
        const response = approved();
        for (const value of [null, {}, { state: 'connected' }, { ...response, state: 'unknown' },
            approved(token, 'https://example.org'), { ...response, windows: approved('cc'.repeat(32)).windows }]) {
            expect(readPairingStatus(value)).toBeNull();
        }
        for (const os of ['macLinux', 'windows']) {
            const line = response[os];
            for (const invalid of [null, [line], undefined, line + '\n', ' ' + line, line + '; echo',
                line.replace('provian.ai', 'example.org'), line.replace(token, token.toUpperCase()),
                line.replace(token, token.slice(1)), line.replace(token, token + '1')]) {
                expect(readPairingStatus({ ...response, [os]: invalid })).toBeNull();
            }
        }
    });
});
