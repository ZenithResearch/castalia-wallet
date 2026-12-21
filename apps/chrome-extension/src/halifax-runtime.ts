import { channel, createSession, nodeOrigin, nodeRequest, validSender, type Signer } from './halifax.js'

declare const __HALIFAX_PINS__: string
declare const __HALIFAX_VERIFIER__: string
const decode = (raw: string) => Uint8Array.from(raw, (x) => x.charCodeAt(0))

// ABI of the SHA-pinned, import-free mixed-history verifier. Never reuse guest memory.
export function verifier(bytes: Uint8Array<ArrayBuffer>) {
  const module = new WebAssembly.Module(bytes)
  if (WebAssembly.Module.imports(module).length) throw Error('verifier_import')
  return (pins: Uint8Array, input: Uint8Array) => {
    const wasm = new WebAssembly.Instance(module).exports as unknown as {
      memory: WebAssembly.Memory
      __wbindgen_export(size: number, alignment: number): number
      __wbindgen_add_to_stack_pointer(delta: number): number
      mixed_json(out: number, p: number, np: number, i: number, ni: number): void
    }
    const copy = (b: Uint8Array) => {
      const p = wasm.__wbindgen_export(b.length, 1)
      new Uint8Array(wasm.memory.buffer, p, b.length).set(b)
      return p
    }
    const out = wasm.__wbindgen_add_to_stack_pointer(-16)
    wasm.mixed_json(out, copy(pins), pins.length, copy(input), input.length)
    const buf = wasm.memory.buffer,
      view = new DataView(buf)
    const n = view.getUint32(out + 4, true)
    if (n > 65536) throw Error('oversized')
    return JSON.parse(
      new TextDecoder('utf-8', { fatal: true }).decode(
        new Uint8Array(buf, view.getUint32(out, true), n),
      ),
    )
  }
}
type Session = Parameters<typeof createSession>[0]
type Custody = Pick<Session, 'guard' | 'serial'> & { epoch(): number; onChange(f: () => void): unknown }
export function installHalifax(api: any, core: Signer, custody: Custody) {
  let replay: Session['replay'] | undefined
  installHalifaxPorts(api, core, custody, () => {
    replay ??= verifier(decode(atob(__HALIFAX_VERIFIER__)))
    return { pins: decode(atob(__HALIFAX_PINS__)), replay, request: nodeRequest }
  })
}

export function installHalifaxPorts(
  api: any,
  core: Signer,
  custody: Custody,
  network: () => Pick<Session, 'pins' | 'replay' | 'request'>,
) {
  let current: { owner: boolean; stop(): void } | undefined
  const permission = { origins: [nodeOrigin + '/*'] }
  custody.onChange(() => {
    if (current?.owner) current.stop()
  })
  api.permissions.onRemoved.addListener(() => current?.stop())
  api.runtime.onConnect.addListener((port: any) => {
    if (port.name !== channel) return
    if (current || !validSender(port.sender, api.runtime.id)) {
      port.disconnect()
      return
    }
    const controller = new AbortController(),
      epoch = custody.epoch()
    const { signal } = controller
    function stop() {
      if (signal.aborted) return
      controller.abort()
      current = undefined
      if (connection.owner) core.cancelDirectJoin()
      port.disconnect()
    }
    const connection = { owner: false, stop }
    current = connection
    port.onDisconnect.addListener(stop)
    function check() {
      if (signal.aborted || (connection.owner && epoch !== custody.epoch())) throw Error('closed')
    }
    const local = api.storage.local
    let busy = false
    let run: ReturnType<typeof createSession> | undefined
    port.onMessage.addListener(async (input: unknown) => {
      const op = (input as { op?: string })?.op
      if (op === 'reading') return
      if (busy || signal.aborted) {
        stop()
        return
      }
      // Bind the first operation before awaiting permission. Only a viewer can
      // outlive a startup lock, and that port can never acquire owner authority.
      if (!run) connection.owner = op !== 'view'
      else if (connection.owner ? op === 'view' : op !== 'refresh') {
        stop()
        return
      }
      busy = true
      try {
        if (!(await api.permissions.contains(permission))) throw Error('permission')
        check()
        run ??= createSession(
          {
            ...custody,
            core,
            ...network(),
            check,
            get: async (k) => (await local.get(k))[k],
            set: (k, v) => local.set({ [k]: v }),
          },
          signal,
        )
        const data = await run(input)
        check()
        port.postMessage({ ok: true, data })
      } catch {
        stop()
      } finally {
        busy = false
      }
    })
  })
}
