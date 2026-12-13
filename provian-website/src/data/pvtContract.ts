import { BUILT_IN_PROTOCOL_PROOF } from './protocol-proof.generated'

// The PVT token is the protocol kernel named by the permanent protocol pointer on Base.
// The address comes from the generated protocol proof, so a new protocol set changes it in one place.
// An address that does not parse fails the build rather than publishing a wrong contract.
const kernel: unknown = (JSON.parse(BUILT_IN_PROTOCOL_PROOF) as { addresses?: { kernel?: unknown } }).addresses?.kernel
if (typeof kernel !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(kernel) || /^0x0{40}$/.test(kernel)) {
  throw new Error('protocol proof names no PVT kernel address')
}

export const PVT_CONTRACT_ADDRESS: string = kernel
export const PVT_CONTRACT_URL: string = `https://basescan.org/token/${kernel}`
