vi.mock('../protocol/runtime', async () => (await import('../protocol/__test-helpers__/runtime')).protocolRuntimeFixture);
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../services/NotificationService', () => ({ default: { getBackendUrl: async () => 'https://relay.test' } }));
const fetched = vi.hoisted(() => vi.fn());
vi.mock('../network/apiFetch', () => ({ apiFetch: fetched }));

import relayService from '../../services/RelayAPIService';
import { claimHeading, readAgentBond } from './agentBond';

const answer = (status: number, body: unknown = {}) => ({ ok: status < 300, status, json: async () => body }) as Response;
const FULL = { claims: [{ claim_id: 'claim_1', description: 'The words of the claim', evidence_pe_ids: ['pe_1'] }] };
const OPEN = { claims: [{ claim_id: `0x${'ab'.repeat(32)}`, description: '', evidence_pe_ids: [] }] };

afterEach(() => { vi.restoreAllMocks(); fetched.mockReset(); });

describe('readAgentBond', () => {
    it('shows the signed-in answer and does not ask again openly', async () => {
        const open = vi.fn();
        await expect(readAgentBond('agent.one', { signedIn: async () => answer(200, FULL), open })).resolves.toEqual({ ...FULL, signInFailed: false });
        expect(open).not.toHaveBeenCalled();
    });

    it('shows the public answer when the phone cannot sign in or the relay refuses the sign-in', async () => {
        const open = async () => answer(200, OPEN);
        await expect(readAgentBond('agent.one', { signedIn: async () => null, open })).resolves.toEqual({ ...OPEN, signInFailed: false });
        for (const signedIn of [async () => { throw new Error('Not authenticated'); }, async () => answer(401), async () => answer(503)]) {
            await expect(readAgentBond('agent.one', { signedIn, open })).resolves.toEqual({ ...OPEN, signInFailed: true });
        }
    });

    it('does not call it "no bond" when the sign-in failed: the open read leaves out a bond that has ended', async () => {
        const open = async () => answer(404);
        for (const signedIn of [async () => { throw new Error('timeout'); }, async () => answer(401), async () => answer(503)]) {
            await expect(readAgentBond('agent.one', { signedIn, open })).rejects.toThrow('404');
        }
        await expect(readAgentBond('agent.one', { signedIn: async () => null, open })).resolves.toBeNull();
    });

    it('tells no bond apart from a failed read', async () => {
        await expect(readAgentBond('agent.one', { signedIn: async () => answer(404), open: vi.fn() })).resolves.toBeNull();
        await expect(readAgentBond('agent.one', { signedIn: async () => null, open: async () => answer(500) })).rejects.toThrow('500');
        await expect(readAgentBond('agent.one', { signedIn: async () => null, open: async () => { throw new Error('offline'); } })).rejects.toThrow('offline');
    });
});

describe('getAgentBond', () => {
    it('signs the read with this person\'s wallet', async () => {
        await relayService.setAuthSecret('secret', 'usr_owner');
        fetched.mockResolvedValue(answer(200, FULL));
        await expect(relayService.getAgentBond('agent.one')).resolves.toEqual({ ...FULL, signInFailed: false });
        expect(fetched).toHaveBeenCalledTimes(1);
        const [url, init] = fetched.mock.calls[0] as [string, { headers: Record<string, string> }];
        expect(url).toMatch(/\/v1\/bonds\/agent\.one$/);
        const [payload, signature] = init.headers.Authorization.replace('Bearer ', '').split('.');
        expect(JSON.parse(atob(payload))).toMatchObject({ sub: 'usr_owner', mth: 'GET', pth: '/v1/bonds/agent.one' });
        expect(signature).toMatch(/^[0-9a-f]{64}$/);
    });

    it('reads openly, and registers nobody, with no sign-in held', async () => {
        const service = relayService as unknown as { getAuthSecret(): Promise<string | null>; registerUser(): Promise<unknown> };
        vi.spyOn(service, 'getAuthSecret').mockResolvedValue(null);
        const register = vi.spyOn(service, 'registerUser');
        fetched.mockResolvedValue(answer(200, OPEN));
        await expect(relayService.getAgentBond('agent.one')).resolves.toEqual({ ...OPEN, signInFailed: false });
        expect(fetched).toHaveBeenCalledTimes(1);
        expect(fetched.mock.calls[0][1]).toBeUndefined();
        expect(register).not.toHaveBeenCalled();
    });
});

describe('the claim and bond screens', () => {
    const read = (name: string) => readFileSync(resolve(__dirname, '../../screens/Agent', name), 'utf8');

    it('read through the signed-in path and say when a read failed', () => {
        for (const name of ['ClaimsScreen.tsx', 'BondManagementScreen.tsx']) {
            const screen = read(name);
            expect(screen).toMatch(/RelayAPIService\.getAgentBond\(agentId\)/);
            expect(screen).not.toMatch(/\bfetch\(/);
            expect(screen).toMatch(/loadFailed \? \(\s*<LoadFailed/);
        }
    });

    it('offer a retry, not "no claims", when the sign-in failed and the open answer lists none', () => {
        expect(read('ClaimsScreen.tsx')).toMatch(/setLoadFailed\(details !== null && details\.signInFailed && details\.claims\.length === 0\)/);
        expect(read('BondManagementScreen.tsx')).toMatch(/signInFailed \? 'commons\.loadFailedTitle' : 'bondManagement\.noClaims'/);
    });

    it('never print an unknown amount as 0', () => {
        expect(read('BondManagementScreen.tsx')).toMatch(/amount_pvt === null\s*\? t\('bondManagement\.notAvailable'\)/);
    });

    it('show a claim\'s words and each piece of evidence', () => {
        const screen = read('ClaimsScreen.tsx');
        expect(screen).toMatch(/\{claimHeading\(claim\)\}/);
        expect(screen).toMatch(/claim\.evidence_pe_ids\.map\(\(peId\) => \(\s*<Text key=\{peId\}[^>]*selectable>\{peId\}/);
    });

    it('name a claim by its words, or by its short id for a reader who may not see them', () => {
        expect(claimHeading(FULL.claims[0])).toBe('The words of the claim');
        expect(claimHeading(OPEN.claims[0])).toBe('0xababab…abab');
    });
});
