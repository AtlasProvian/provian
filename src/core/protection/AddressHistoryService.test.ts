import { describe, it, expect, vi } from 'vitest';
import AsyncStorage from '@react-native-async-storage/async-storage';
import AddressHistoryService from './AddressHistoryService';

vi.mock('@react-native-async-storage/async-storage', () => {
    const storage = new Map<string, string>();
    return {
        default: {
            getItem: async (key: string) => storage.get(key) ?? null,
            setItem: async (key: string, value: string) => storage.set(key, value),
            removeItem: async (key: string) => { storage.delete(key); },
            multiGet: async (keys: string[]) => keys.map(key => [key, storage.get(key) ?? null]),
            multiSet: async (rows: [string, string][]) => rows.forEach(([key, value]) => storage.set(key, value)),
        },
    };
});

// Address-poisoning lookalike detection: an attacker crafts a vanity address
// sharing the same visible prefix + suffix as an address this wallet already
// knows (the exact substring formatAddressForDisplay/formatAddress show as
// "0x1234...abcd"), then dust-transfers from it so it appears in activity.
// findLookalikeMatch must catch that pattern - and must NOT flag an address
// that is genuinely unrelated, or the address itself re-typed/pasted again.
describe('AddressHistoryService.findLookalikeMatch', () => {
    const KNOWN = `0x1234${'0'.repeat(32)}abcd`;
    const LOOKALIKE = `0x1234${'9'.repeat(32)}abcd`; // same prefix + suffix, different middle
    const UNRELATED = `0x9999${'0'.repeat(32)}ffff`; // shares neither

    it('flags a lookalike sharing prefix+suffix with a known contact, and returns its name', async () => {
        await AddressHistoryService.saveContact(KNOWN, 'Alice Exchange');

        const match = await AddressHistoryService.findLookalikeMatch(LOOKALIKE);

        expect(match).not.toBeNull();
        expect(match?.address).toBe(KNOWN.toLowerCase());
        expect(match?.name).toBe('Alice Exchange');
    });

    it('flags a lookalike sharing prefix+suffix with a plain send-history address (no saved name)', async () => {
        const known = `0x5555${'1'.repeat(32)}eeee`;
        const lookalike = `0x5555${'2'.repeat(32)}eeee`;
        await AddressHistoryService.recordSend(known, 10);

        const match = await AddressHistoryService.findLookalikeMatch(lookalike);

        expect(match).not.toBeNull();
        expect(match?.address).toBe(known.toLowerCase());
        expect(match?.name).toBeUndefined();
    });

    // Negative control: a genuinely unrelated address (no shared prefix or
    // suffix) must never be flagged. Guards against a vacuous/always-match
    // implementation that would make every send look like a poisoning risk.
    it('does not flag an address that shares neither prefix nor suffix', async () => {
        await AddressHistoryService.saveContact(KNOWN, 'Bob');

        const match = await AddressHistoryService.findLookalikeMatch(UNRELATED);

        expect(match).toBeNull();
    });

    // Negative control: the known address itself (or a re-cased copy of it)
    // is not a "lookalike" - it IS the trusted address. Guards against a
    // broken exact-match exclusion that would flag every repeat send.
    it('does not flag the known address itself, including a different case', async () => {
        await AddressHistoryService.saveContact(KNOWN, 'Carol');

        expect(await AddressHistoryService.findLookalikeMatch(KNOWN)).toBeNull();
        expect(await AddressHistoryService.findLookalikeMatch(KNOWN.toUpperCase())).toBeNull();
    });
});

describe('AddressHistoryService contacts, Hermes UUID safety, and chain support', () => {
    const EVM_ADDR = `0xAbCd${'1'.repeat(32)}Ef01`;
    const SOL_ADDR = `4KBx2A${'Q'.repeat(34)}d8Lp`;
    const SOL_SENDER_A = `4AAaaA${'Z'.repeat(34)}b7Kp`;
    const SOL_SENDER_B = `4BBbbB${'Y'.repeat(34)}c6Mn`;

    it('saves contacts and records sends via expo-crypto even when global crypto.randomUUID is unavailable (Hermes)', async () => {
        const desc = Object.getOwnPropertyDescriptor(globalThis.crypto, 'randomUUID');
        Object.defineProperty(globalThis.crypto, 'randomUUID', {
            value: undefined,
            configurable: true,
        });
        try {
            const saved = await AddressHistoryService.saveContact(EVM_ADDR, 'Hermes Contact', 'evm');
            expect(saved.id).toBeTruthy();
            expect(saved.chain).toBe('evm');
            expect(saved.address).toBe(EVM_ADDR.toLowerCase());

            await expect(
                AddressHistoryService.recordSend(EVM_ADDR, 25, {
                    amount: 0.01,
                    asset: 'ETH',
                    chain: 'evm',
                    txHash: '0xtxhermes',
                })
            ).resolves.toBeUndefined();
        } finally {
            if (desc) {
                Object.defineProperty(globalThis.crypto, 'randomUUID', desc);
            }
            await AddressHistoryService.deleteContact(EVM_ADDR);
        }
    });

    it('preserves exact Base58 casing for Solana contacts across save, get, search, favorite, and delete', async () => {
        const saved = await AddressHistoryService.saveContact(SOL_ADDR, 'Solana Friend', 'solana');
        expect(saved.address).toBe(SOL_ADDR);
        expect(saved.chain).toBe('solana');

        const fetched = await AddressHistoryService.getContact(SOL_ADDR);
        expect(fetched?.address).toBe(SOL_ADDR);
        expect(fetched?.chain).toBe('solana');

        const searchByName = await AddressHistoryService.searchContacts('Solana Friend');
        expect(searchByName.some(c => c.address === SOL_ADDR)).toBe(true);

        const searchByAddr = await AddressHistoryService.searchContacts('4KBx2A');
        expect(searchByAddr.some(c => c.address === SOL_ADDR)).toBe(true);
        // Case-sensitive Solana search should not match wrong case
        const searchWrongCase = await AddressHistoryService.searchContacts('4kbx2a');
        expect(searchWrongCase.some(c => c.address === SOL_ADDR)).toBe(false);

        expect(await AddressHistoryService.toggleFavorite(SOL_ADDR)).toBe(true);
        const favs = await AddressHistoryService.getFavorites();
        expect(favs.some(c => c.address === SOL_ADDR)).toBe(true);

        expect(await AddressHistoryService.deleteContact(SOL_ADDR)).toBe(true);
        expect(await AddressHistoryService.getContact(SOL_ADDR)).toBeNull();
    });

    it('returns accurate display and short names for supported networks', () => {
        expect(AddressHistoryService.getChainDisplayName('evm')).toBe('EVM (Base, Arbitrum, Optimism)');
        expect(AddressHistoryService.getChainShortName('evm')).toBe('EVM');
        expect(AddressHistoryService.getChainDisplayName('solana')).toBe('Solana');
        expect(AddressHistoryService.getChainShortName('solana')).toBe('Solana');
        expect(AddressHistoryService.getChainShortName(undefined)).toBe('');
    });

    it('populates send history for EVM and merges Solana stats only for matching sender while keeping sender isolation', async () => {
        const evmHistAddr = `0x7777${'a'.repeat(32)}8888`;
        await AddressHistoryService.saveContact(evmHistAddr, 'EVM Peer', 'evm');
        await AddressHistoryService.recordSend(evmHistAddr, 40, {
            amount: 10,
            asset: 'PVT',
            chain: 'evm',
            txHash: '0xevmtx',
        });

        const evmHistory = await AddressHistoryService.getSendHistoryForAddress(evmHistAddr);
        expect(evmHistory.some(h => h.txHash === '0xevmtx' && h.asset === 'PVT' && h.amount === 10)).toBe(true);

        await AddressHistoryService.saveContact(SOL_ADDR, 'Sol Peer', 'solana');
        await AddressHistoryService.toggleFavorite(SOL_ADDR);
        await AddressHistoryService.recordSend(SOL_ADDR, 50, {
            amount: 2,
            asset: 'SOL',
            chain: 'solana',
            sender: SOL_SENDER_A,
            txHash: 'soltxA',
        });

        const contactsA = await AddressHistoryService.getContactsWithHistory(SOL_SENDER_A);
        const peerA = contactsA.find(c => c.address === SOL_ADDR);
        expect(peerA?.sendCount).toBe(1);
        expect(peerA?.totalSentUsd).toBe(50);

        const favsA = await AddressHistoryService.getFavorites(SOL_SENDER_A);
        expect(favsA.find(c => c.address === SOL_ADDR)?.sendCount).toBe(1);

        const contactsB = await AddressHistoryService.getContactsWithHistory(SOL_SENDER_B);
        const peerB = contactsB.find(c => c.address === SOL_ADDR);
        expect(peerB?.sendCount).toBe(0);

        // RiskEngine relies on strict sender isolation for Solana isFirstTimeSend
        expect(await AddressHistoryService.isFirstTimeSend(SOL_ADDR, SOL_SENDER_A)).toBe(false);
        expect(await AddressHistoryService.isFirstTimeSend(SOL_ADDR, SOL_SENDER_B)).toBe(true);

        await AddressHistoryService.deleteContact(evmHistAddr);
        await AddressHistoryService.deleteContact(SOL_ADDR);
    });

    it('rejects and rolls back in-memory contact state when AsyncStorage.setItem fails', async () => {
        const rollbackAddr = `0x9876${'b'.repeat(32)}5432`;
        const spy = vi.spyOn(AsyncStorage, 'setItem').mockRejectedValueOnce(new Error('disk full'));

        await expect(
            AddressHistoryService.saveContact(rollbackAddr, 'Should Rollback', 'evm')
        ).rejects.toThrow('disk full');

        expect(await AddressHistoryService.getContact(rollbackAddr)).toBeNull();
        spy.mockRestore();
    });
});
