'use client'

import { useEffect, useState } from 'react'
import { Check, ChevronRight, Monitor } from 'lucide-react'
import QRCode from 'qrcode'
import { isPairingCode, readPairingStatus, type PairingStatus } from './pairingStatus'

const ENDPOINT = 'https://api.provian.ai/v1/computer-pairing'

function SetupToken({ token }: { token: string }) {
  const [shown, setShown] = useState(false)
  const [feedback, setFeedback] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!feedback) return
    const timeout = setTimeout(() => setFeedback(''), 5000)
    return () => clearTimeout(timeout)
  }, [feedback])

  async function copyToken() {
    setBusy(true)
    try {
      await navigator.clipboard.writeText(token)
      setFeedback('Setup token copied.')
    } catch {
      setFeedback('Choose Show token, then select and copy the value.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <p className="mb-5 text-lg text-slate-300">Your phone confirmed the pairing. Now install the program that witnesses work on this computer.</p>
      <ol className="mb-6 list-decimal space-y-4 pl-5 text-slate-300">
        <li><a className="text-sky-300 underline" href="/library/manual/#review-the-installer" target="_blank" rel="noopener noreferrer">Open the installer instructions</a> in a new tab. Download the file for your system and read it before you run it.</li>
        <li>If you approve, use the <strong>Your computer</strong> block to run that same file. When you see <strong>Setup token</strong>, come back here.</li>
        <li>Copy the setup token below and paste it at that prompt. The characters stay hidden. Press Enter. Keep the token private and out of chat.</li>
      </ol>
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" className="rounded-xl bg-sky-300 px-5 py-3 font-semibold text-slate-950" disabled={busy} onClick={copyToken}>Copy setup token</button>
        <button type="button" className="px-2 py-3 text-sky-300 underline" aria-expanded={shown} onClick={() => setShown(!shown)}>{shown ? 'Hide token' : 'Show token'}</button>
      </div>
      {shown && <code className="mt-3 block select-all break-all rounded-xl border border-slate-700 bg-slate-950 p-4 text-sm">{token}</code>}
      <p className="mt-3 text-sky-300" role="status">{feedback}</p>
      <p className="mt-5 text-sm text-slate-300" role="status">Waiting for your computer</p>
    </>
  )
}

async function request<T>(operation: string, browserKey: string, signal: AbortSignal): Promise<T> {
  const response = await fetch(`${ENDPOINT}/${operation}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ browserKey }),
    cache: 'no-store',
    redirect: 'error',
    signal,
  })
  if (!response.ok) throw new Error(String(response.status))
  return response.json() as Promise<T>
}

export default function PairComputerPage() {
  const [generation, setGeneration] = useState(0)
  const [code, setCode] = useState('')
  const [qr, setQr] = useState('')
  const [status, setStatus] = useState<PairingStatus | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    const key = Array.from(crypto.getRandomValues(new Uint8Array(32)),
      byte => byte.toString(16).padStart(2, '0')).join('')
    let timer: ReturnType<typeof setTimeout> | undefined

    let approvedToken: string | undefined
    async function poll() {
      let delay = 5000
      try {
        const next = readPairingStatus(await request<unknown>('browser-status', key, signal))
        if (signal.aborted) return
        if (!next || (approvedToken && next.state !== 'connected' &&
            (next.state !== 'waiting_for_computer' || next.token !== approvedToken))) {
          setStatus(null)
          setError('Couldn’t verify this setup token. Start again.')
          return
        }
        if (next.state === 'waiting_for_computer') approvedToken = next.token
        setStatus(next)
        setError('')
        if (next.state === 'connected') return
      } catch (failure) {
        if (signal.aborted) return
        if (failure instanceof Error && failure.message === '404') {
          setError('This code expired. Start again to get a new one.')
          setStatus(null)
          return
        }
        setStatus(null)
        setError('Reconnecting…')
        delay = 10_000
      }
      timer = setTimeout(poll, delay)
    }

    async function start() {
      try {
        const next = await request<{ code: string }>('start', key, signal)
        if (!isPairingCode(next?.code)) throw new Error('Invalid pairing code')
        const displayCode = next.code.toUpperCase().match(/.{4}/g)?.join(' ') ?? next.code
        const image = await QRCode.toDataURL(`https://provian.ai/pair/scan#code=${next.code.toLowerCase()}`, { width: 224, margin: 4 })
        if (signal.aborted) return
        setCode(displayCode)
        setQr(image)
        setStatus({ state: 'waiting_for_phone' })
        timer = setTimeout(poll, 2000)
      } catch {
        if (!signal.aborted) setError('Couldn’t start pairing. Try again.')
      }
    }

    setCode('')
    setQr('')
    setStatus(null)
    setError('')
    void start()
    return () => {
      controller.abort()
      clearTimeout(timer)
    }
  }, [generation])

  return (
    <section className="mx-auto min-h-[70vh] w-full max-w-2xl px-6 pb-24 pt-28">
      <div className="mb-6 flex h-14 w-14 items-center justify-center rounded-2xl border border-current text-sky-300">
        {status?.state === 'connected' ? <Check aria-hidden /> : <Monitor aria-hidden />}
      </div>
      <h1 className="mb-4 text-4xl font-semibold tracking-tight sm:text-5xl">Connect your computer</h1>

      {status?.state === 'waiting_for_phone' && (
        <>
          <p className="mb-7 max-w-md text-lg text-slate-300">On your phone, open Earn and choose Your computer. Scan this code or type it there. Confirm only if the codes match.</p>
          {qr && <img src={qr} width={224} height={224} alt="Scan this pairing code with Provian" className="rounded-xl" />}
          <p className="mt-5 font-mono text-2xl tabular-nums tracking-widest">{code}</p>
          <p className="mt-5 text-sm text-slate-300" role="status">Waiting for your phone</p>
        </>
      )}

      {status?.state === 'waiting_for_computer' && <SetupToken token={status.token} />}

      {status?.state === 'connected' && (
        <div role="status">
          <p className="text-xl text-sky-300">{status.name} connected</p>
          {status.firstProof && <p className="mt-2 text-slate-300">First proof arrived</p>}
        </div>
      )}

      {(!status || error) && <p className="mt-5 text-slate-300" role="status">{error || 'Getting your pairing code…'}</p>}
      {!status && error && (
        <button type="button" className="mt-4 inline-flex items-center gap-2 rounded-xl bg-sky-300 px-5 py-3 font-semibold text-slate-950"
          onClick={() => setGeneration(value => value + 1)}>Get a new code <ChevronRight size={16} aria-hidden /></button>
      )}
    </section>
  )
}
