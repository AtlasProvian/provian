import { BUILT_IN_PROTOCOL_PROOF } from './protocol-proof.generated'

// Display the kernel from the verified Pointer V2 proof. A missing proof fails the build.
function parseKernelAddress(raw: string): string {
  const kernel: unknown = (JSON.parse(raw) as { addresses?: { kernel?: unknown } }).addresses?.kernel
  if (typeof kernel !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(kernel) || /^0x0{40}$/.test(kernel)) {
    throw new Error('protocol proof names no PVT kernel address')
  }
  return kernel
}

export const PVT_CONTRACT_ADDRESS: string = parseKernelAddress(BUILT_IN_PROTOCOL_PROOF)
export const PVT_CONTRACT_URL: string = `https://basescan.org/token/${PVT_CONTRACT_ADDRESS}`
