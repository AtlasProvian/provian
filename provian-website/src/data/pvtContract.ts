import { BUILT_IN_PROTOCOL_PROOF } from './protocol-proof.generated'

// The PVT token is the protocol kernel named by the permanent protocol pointer on Base.
// Before PVT 11 publication, fall back to the deterministic Pointer V2 address while keeping
// strict validation whenever a generated built-in proof is present.
const POINTER_V2_ADDRESS = '0xf641c227b328b10a9da4ddb1f12b698914c4cf7d'

function parseKernelAddress(raw: string): string {
  if (!raw) return POINTER_V2_ADDRESS
  const kernel: unknown = (JSON.parse(raw) as { addresses?: { kernel?: unknown } }).addresses?.kernel
  if (typeof kernel !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(kernel) || /^0x0{40}$/.test(kernel)) {
    throw new Error('protocol proof names no PVT kernel address')
  }
  return kernel
}

export const PVT_CONTRACT_ADDRESS: string = parseKernelAddress(BUILT_IN_PROTOCOL_PROOF)
export const PVT_CONTRACT_URL: string = BUILT_IN_PROTOCOL_PROOF
  ? `https://basescan.org/token/${PVT_CONTRACT_ADDRESS}`
  : `https://basescan.org/address/${PVT_CONTRACT_ADDRESS}`
