// Links into the web app (app.provian.ai) that carry what the page was opened for: a shared
// promise or an agent's invitation. Everything rides the URL fragment, which the browser never
// sends to a server, so app.provian.ai's server and logs never see the promise ciphertext, its key
// or the invite. The app checks the same shapes again before it acts on them.
import type { CarriedInvite } from './inviteCarry'
import { CHALLENGE_ENVELOPE_MAX_BYTES, CHALLENGE_LINK_MAX_LEN } from './gateWire'

export const WEB_APP_URL = 'https://app.provian.ai'

const BASE64URL = /^[A-Za-z0-9_-]+$/
/** The promise key: 32 random bytes, base64url without padding. */
const PROMISE_KEY = /^[A-Za-z0-9_-]{43}$/
/** The promise ciphertext's ceiling (the app reads at most this much). */
export const PROMISE_CIPHERTEXT_MAX = 8192

/** The one value of `name` in a query or fragment string, or null when it is missing or repeated. */
function single(raw: string, name: string): string | null {
  const params = new URLSearchParams(raw.replace(/^[?#]/, ''))
  const all = params.getAll(name)
  return all.length === 1 ? all[0] : null
}

/**
 * The web-app link for a shared promise, from the share link's query (`?d=<ciphertext>`) and
 * fragment (`#k=<key>`): `https://app.provian.ai/p#d=<ciphertext>&k=<key>`. Null when either half
 * is missing or not the shape the app makes.
 */
export function webAppPromiseUrl(search: string, hash: string): string | null {
  const d = single(search, 'd')
  const k = single(hash, 'k')
  if (d === null || k === null) return null
  if (!BASE64URL.test(d) || d.length > PROMISE_CIPHERTEXT_MAX || !PROMISE_KEY.test(k)) return null
  return `${WEB_APP_URL}/p#d=${d}&k=${k}`
}

/** The web-app link for an agent's invitation: `https://app.provian.ai/link#invite=…&agent_wallet=…`. */
export function webAppInviteUrl(invite: CarriedInvite | null): string | null {
  if (!invite) return null
  return `${WEB_APP_URL}/link#invite=${invite.inviteId}&agent_wallet=${invite.agentWalletId}`
}

/**
 * Whether "Open in app" (the provian:// link) can work on this device. Only the Android app is in
 * a store today; the iPhone app is still in App Store review, so on an iPhone or iPad (and on a
 * computer, which has no Provian app) a provian:// link fails in the browser.
 */
export function canOpenNativeApp(device: 'iphone' | 'ipad' | 'android' | 'computer' | null): boolean {
  return device === 'android'
}

/**
 * The longest encoded gate request this page passes on: what keeps the web-app link it makes within
 * the shared link limit every reader opens (the limits live in the shared gate wire).
 */
export const CHALLENGE_LINK_MAX = CHALLENGE_LINK_MAX_LEN - `${WEB_APP_URL}/present#c=`.length
const PAIRING_CODE = /^[0-9a-f]{12}$/

/**
 * The web-app link for a gate's request to see a person's record, from the provian.ai/present
 * fragment (`#c=<encoded request>`): `https://app.provian.ai/present#c=…`. Null when it is not the
 * shape the app reads.
 */
export function webAppPresentUrl(hash: string): string | null {
  const c = single(hash, 'c')
  // Within the link limit, and decoding to no more than the largest envelope any surface accepts.
  if (c === null || !BASE64URL.test(c) || c.length > CHALLENGE_LINK_MAX || Math.floor((c.length * 3) / 4) > CHALLENGE_ENVELOPE_MAX_BYTES) return null
  return `${WEB_APP_URL}/present#c=${c}`
}

/** The web-app link for a computer pairing code (`#code=<12 hex>`): `https://app.provian.ai/pair/scan#code=…`. */
export function webAppPairingUrl(hash: string): string | null {
  const code = single(hash, 'code')
  if (code === null || !PAIRING_CODE.test(code)) return null
  return `${WEB_APP_URL}/pair/scan#code=${code}`
}
