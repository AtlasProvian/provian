import { describe, expect, it } from 'vitest';
import { parseAddressQr } from './addressQr';

const EVM = '0x52908400098527886e0f7030069857d2e4169ee7';
const EVM_CHECKSUMMED = '0x52908400098527886E0F7030069857D2E4169EE7';
const EVM_BAD_CHECKSUM = '0x52908400098527886E0F7030069857D2E4169Ee7';
const TOKEN = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913';
const SOL = 'So11111111111111111111111111111111111111112';

describe('parseAddressQr: accepted forms', () => {
    it('reads a bare EVM address (lowercase and checksummed)', () => {
        expect(parseAddressQr(EVM)).toEqual({ address: EVM, chain: 'evm' });
        expect(parseAddressQr(EVM_CHECKSUMMED)).toEqual({ address: EVM_CHECKSUMMED, chain: 'evm' });
        expect(parseAddressQr(`  ${EVM}\n`)).toEqual({ address: EVM, chain: 'evm' });
    });

    it('reads a bare Solana address', () => {
        expect(parseAddressQr(SOL)).toEqual({ address: SOL, chain: 'solana' });
    });

    it('reads ethereum: URIs with and without a chain id', () => {
        expect(parseAddressQr(`ethereum:${EVM}`)).toEqual({ address: EVM, chain: 'evm' });
        expect(parseAddressQr(`ethereum:${EVM}@8453`)).toEqual({ address: EVM, chain: 'evm', chainId: 8453 });
        expect(parseAddressQr(`ETHEREUM:${EVM}@42161?value=1e18`)).toEqual({ address: EVM, chain: 'evm', chainId: 42161 });
        expect(parseAddressQr(`ethereum:pay-${EVM}@10`)).toEqual({ address: EVM, chain: 'evm', chainId: 10 });
    });

    it('reads the payee of an EIP-681 ERC-20 transfer, not the token contract', () => {
        expect(parseAddressQr(`ethereum:${TOKEN}@8453/transfer?address=${EVM}&uint256=1e6`))
            .toEqual({ address: EVM, chain: 'evm', chainId: 8453 });
        expect(parseAddressQr(`ethereum:${TOKEN}/transfer?address=${EVM}`)).toEqual({ address: EVM, chain: 'evm' });
    });

    it('reads solana: URIs with and without parameters', () => {
        expect(parseAddressQr(`solana:${SOL}`)).toEqual({ address: SOL, chain: 'solana' });
        expect(parseAddressQr(`solana:${SOL}?amount=1&label=Coffee`)).toEqual({ address: SOL, chain: 'solana' });
    });
});

describe('parseAddressQr: refused inputs', () => {
    it.each([
        ['empty', ''],
        ['whitespace', '   '],
        ['garbage', 'hello world'],
        ['random text', 'not-an-address'],
        ['too short hex', '0x1234'],
        ['bad EIP-55 checksum', EVM_BAD_CHECKSUM],
        ['bad checksum in a URI', `ethereum:${EVM_BAD_CHECKSUM}`],
        ['javascript scheme', `javascript:alert(1)//${EVM}`],
        ['javascript scheme with address', `javascript:${EVM}`],
        ['http URL', `https://example.com/${EVM}`],
        ['bitcoin URI', 'bitcoin:1BoatSLRHtKNngkdXEeobR76b53LETtpyT'],
        ['WalletConnect pairing URI', `wc:7f6e504bfad60b485450578e05678ed3e8e8c4751d3c6160be17160d63ec90f9@2?relay-protocol=irn&symKey=587d5484ce2a2a6ee3ba1962fdd7e8588e06200c46823bd18fbd67def96ad303`],
        ['Solana Pay transaction request', 'solana:https://example.com/pay'],
        ['ENS name', 'ethereum:vitalik.eth'],
        ['contract call other than transfer', `ethereum:${TOKEN}/approve?address=${EVM}&uint256=1`],
        ['transfer without a payee', `ethereum:${TOKEN}/transfer?uint256=1`],
        ['transfer with a bad payee', `ethereum:${TOKEN}/transfer?address=0xdead`],
        ['transfer with a repeated payee', `ethereum:${TOKEN}/transfer?address=${EVM}&address=${TOKEN}`],
        ['non-numeric chain id', `ethereum:${EVM}@base`],
        ['zero chain id', `ethereum:${EVM}@0`],
        ['negative chain id', `ethereum:${EVM}@-1`],
        ['overlong chain id', `ethereum:${EVM}@99999999999999999999`],
        ['empty chain id', `ethereum:${EVM}@`],
        ['EVM address under the solana scheme', `solana:${EVM}`],
        ['Solana address under the ethereum scheme', `ethereum:${SOL}`],
        ['embedded newline', `${EVM}\n${SOL}`],
        ['embedded NUL', `ethereum:${EVM}\u0000`],
        ['address with trailing junk', `${EVM}x`],
        ['scheme only', 'ethereum:'],
        ['leading colon', `:${EVM}`],
        ['overlong payload', `ethereum:${EVM}?label=${'a'.repeat(600)}`],
        ['huge payload', 'A'.repeat(100_000)],
    ])('%s returns null', (_label, data) => {
        expect(parseAddressQr(data)).toBeNull();
    });

    it('refuses a non-string at runtime', () => {
        expect(parseAddressQr(undefined as unknown as string)).toBeNull();
        expect(parseAddressQr(42 as unknown as string)).toBeNull();
    });
});
