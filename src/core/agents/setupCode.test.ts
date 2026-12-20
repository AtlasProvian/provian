import { describe, expect, it, vi } from 'vitest';
import { copySetupCode, INSTALLER_REVIEW, validSetupCode } from './setupCode';

const relay = 'https://api.provian.ai';
const agent = 'PROV-ABCD-2345';
const device = 'e3'.repeat(32);

describe('private setup code', () => {
    it('opens the same public review without a code', () => {
        expect(INSTALLER_REVIEW).toBe('https://provian.ai/library/manual/#review-the-installer');
    });

    for (const purpose of ['agent', 'device'] as const) {
        const token = purpose === 'agent' ? agent : device;
        const other = purpose === 'agent' ? device : agent;
        it(`copies only the existing ${purpose} code, including after secure cache reuse`, async () => {
            const invite = { token, expiresAt: Date.now() + 120000, relayUrl: relay + '/' };
            const write = vi.fn(async (_: string) => true);
            for (const code of [invite, JSON.parse(JSON.stringify(invite))]) {
                expect(await copySetupCode(purpose, code, relay, write)).toBe(true);
            }
            expect(write.mock.calls).toEqual([[token], [token]]);
            expect(await copySetupCode(purpose, invite, relay, async () => false)).toBe(false);
            expect(await copySetupCode(purpose, invite, relay, async () => { throw new Error(); })).toBe(false);
        });
        it(`refuses the wrong ${purpose} code, relay or expiry before touching the clipboard`, async () => {
            const invite = { token, expiresAt: Date.now() + 120000 };
            const write = vi.fn(async (_: string) => true);
            expect(validSetupCode(purpose, invite, relay, invite.expiresAt - 1)).toBe(true);
            expect(validSetupCode(purpose, invite, relay, invite.expiresAt)).toBe(false);
            for (const code of [other, '', token + '\n', token + ' sh', token.slice(1), token + ' ', 'PROV-ABCI-O012',
                'AB'.repeat(32), 'abcd12345678']) {
                expect(await copySetupCode(purpose, { ...invite, token: code }, relay, write)).toBe(false);
            }
            for (const expiresAt of [Date.now(), NaN, Infinity]) {
                expect(await copySetupCode(purpose, { ...invite, expiresAt }, relay, write)).toBe(false);
            }
            expect(await copySetupCode(purpose, invite, 'https://example.org', write)).toBe(false);
            expect(await copySetupCode(purpose, { ...invite, relayUrl: relay + '.example.org' }, relay, write)).toBe(false);
            expect(write).not.toHaveBeenCalled();
        });
    }
});
