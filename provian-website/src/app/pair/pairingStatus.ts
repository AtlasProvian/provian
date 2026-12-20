export type PairingStatus =
  | { state: 'waiting_for_phone' }
  | { state: 'waiting_for_computer'; token: string }
  | { state: 'connected'; name: string; firstProof: boolean }

export function isPairingCode(value: unknown): value is string {
  return typeof value === 'string' && value.length === 12 && /^[0-9a-f]+$/.test(value)
}

// Older clients still receive two installer lines. Accept only the exact production
// pair for one token. Never pass the lines to the UI, clipboard or a shell.
export function readPairingStatus(value: unknown): PairingStatus | null {
  if (!value || typeof value !== 'object') return null
  const { state, name, firstProof, macLinux, windows } = value as Record<string, unknown>
  if (state === 'waiting_for_phone') return { state }
  if (state === 'connected' && typeof name === 'string' && name && typeof firstProof === 'boolean') {
    return { state, name, firstProof }
  }
  if (state !== 'waiting_for_computer' || typeof macLinux !== 'string' || typeof windows !== 'string') return null
  const prefix = 'curl -fsSL https://provian.ai/install.sh | PROVIAN_SETUP_TOKEN='
  const token = macLinux.slice(prefix.length, prefix.length + 64)
  if (!/^[0-9a-f]{64}$/.test(token) ||
      macLinux !== prefix + token + ' sh' ||
      windows !== "$env:PROVIAN_SETUP_TOKEN='" + token + "'; irm https://provian.ai/install.ps1 | iex") return null
  return { state, token }
}
