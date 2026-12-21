import dgram from 'node:dgram'
import http from 'node:http'
import os from 'node:os'
import { randomBytes } from 'node:crypto'
import { MeshError, wireError } from './errors.js'
import {
  PROTOCOL_VERSION,
  beaconContext,
  open,
  requestAad,
  responseAad,
  seal,
  sha256Hex,
  signBeacon,
  signRequest,
  verifyBeacon,
  verifyRequest,
} from './crypto.js'

export const RPC_PATH = '/v1/rpc'
export const DEFAULT_MAX_REQUEST_BODY_BYTES = 128 * 1024 * 1024

export function normalizePeerUrl(input) {
  let value = String(input ?? '').trim()
  if (!value) throw new MeshError('invalid_peer_url', 'A peer URL such as http://192.168.1.20:47821 is required.')
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) value = `http://${value}`
  let url
  try {
    url = new URL(value)
  } catch {
    throw new MeshError('invalid_peer_url', `Invalid peer URL: ${input}`)
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new MeshError('invalid_peer_url', 'Peer URLs must use http:// or https://.')
  }
  if (url.username || url.password) {
    throw new MeshError('invalid_peer_url', 'Peer URLs must not contain credentials.')
  }
  if (url.pathname && url.pathname !== '/') {
    throw new MeshError('invalid_peer_url', 'Use a peer origin only, without a path or query string.')
  }
  if (url.search || url.hash) throw new MeshError('invalid_peer_url', 'Peer URLs must not contain a query or fragment.')
  return `${url.protocol}//${url.host}`
}

function sendPlain(res, status, value) {
  if (res.writableEnded) return
  const body = Buffer.from(JSON.stringify(value), 'utf8')
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': body.length,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  })
  res.end(body)
}

function readRequestBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let total = 0
    let settled = false
    const fail = (error) => {
      if (settled) return
      settled = true
      reject(error)
    }
    req.on('data', (chunk) => {
      if (settled) return
      total += chunk.length
      if (total > limit) {
        fail(new MeshError('payload_too_large', `Request body exceeds the ${limit} byte limit.`))
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => {
      if (settled) return
      settled = true
      resolve(Buffer.concat(chunks))
    })
    req.on('error', fail)
    req.on('aborted', () => fail(new MeshError('request_aborted', 'Request was aborted.')))
  })
}

/**
 * Authenticated, encrypted JSON RPC server. Every accepted request must
 * carry a fresh HMAC-signed envelope; payloads use AES-256-GCM bound to
 * that envelope, and nonces are retained to reject replays.
 */
export class MeshServer {
  constructor(options) {
    this.host = options.host ?? '0.0.0.0'
    this.port = options.port ?? 47821
    this.keys = options.keys
    this.resolvePeerKeys = options.resolvePeerKeys ?? (() => null)
    this.handlePairing = options.handlePairing ?? null
    this.nodeId = options.nodeId
    this.handle = options.handle
    this.maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_REQUEST_BODY_BYTES
    this.maxSkewMs = options.maxSkewMs ?? 120_000
    this.nonceCache = new Map()
    this.server = null
    this.actualPort = null
    this.onError = options.onError ?? (() => {})
  }

  async start() {
    if (this.server) return this.actualPort
    const server = http.createServer((req, res) => {
      this.#handleHttp(req, res).catch((error) => {
        this.onError(error)
        sendPlain(res, 500, { error: 'internal_error' })
      })
    })
    server.requestTimeout = 180_000
    server.headersTimeout = 30_000
    server.keepAliveTimeout = 5_000
    this.server = server
    await new Promise((resolve, reject) => {
      const onError = (error) => {
        server.off('listening', onListening)
        this.server = null
        reject(error)
      }
      const onListening = () => {
        server.off('error', onError)
        resolve()
      }
      server.once('error', onError)
      server.once('listening', onListening)
      server.listen(this.port, this.host)
    })
    const address = server.address()
    this.actualPort = typeof address === 'object' && address ? address.port : this.port
    server.on('error', (error) => this.onError(error))
    return this.actualPort
  }

  async stop() {
    const server = this.server
    this.server = null
    if (!server) return
    await new Promise((resolve) => {
      server.close(() => resolve())
      server.closeAllConnections?.()
    })
  }

  #pruneNonces(now) {
    for (const [key, expiry] of this.nonceCache) {
      if (expiry <= now) this.nonceCache.delete(key)
    }
    while (this.nonceCache.size > 50_000) {
      const first = this.nonceCache.keys().next().value
      this.nonceCache.delete(first)
    }
  }

  #authenticate(req, rawBody) {
    const header = (name) => {
      const value = req.headers[name]
      return Array.isArray(value) ? value[0] : value
    }
    const nodeId = header('x-dsh-mesh-node')
    const timestampText = header('x-dsh-mesh-timestamp')
    const nonce = header('x-dsh-mesh-nonce')
    const signature = header('x-dsh-mesh-signature')
    if (
      typeof nodeId !== 'string' || !/^[A-Za-z0-9_-]{6,80}$/.test(nodeId)
      || typeof timestampText !== 'string' || !/^\d{13,16}$/.test(timestampText)
      || typeof nonce !== 'string' || !/^[A-Za-z0-9_-]{12,100}$/.test(nonce)
      || typeof signature !== 'string'
    ) return null
    const timestamp = Number(timestampText)
    const now = Date.now()
    if (!Number.isSafeInteger(timestamp) || Math.abs(now - timestamp) > this.maxSkewMs) return null
    this.#pruneNonces(now)
    const replayKey = `${nodeId}:${nonce}`
    if (this.nonceCache.has(replayKey)) return null
    const parts = {
      method: req.method,
      path: RPC_PATH,
      timestamp: timestampText,
      nonce,
      nodeId,
      bodyHash: sha256Hex(rawBody),
    }
    const candidates = []
    if (this.keys) candidates.push(this.keys)
    const peerKeys = this.resolvePeerKeys?.(nodeId)
    if (peerKeys) candidates.push(peerKeys)
    let matched = null
    for (const candidate of candidates) {
      if (verifyRequest(candidate, parts, signature)) { matched = candidate; break }
    }
    if (!matched) return null
    this.nonceCache.set(replayKey, now + this.maxSkewMs * 2)
    return { nodeId, timestamp, nonce, keys: matched }
  }

  async #handleHttp(req, res) {
    let url
    try {
      url = new URL(req.url ?? '/', 'http://mesh.local')
    } catch {
      sendPlain(res, 400, { error: 'bad_request' })
      return
    }
    const pathname = url.pathname
    if (pathname.startsWith('/pair/')) {
      if (this.handlePairing) {
        await this.handlePairing(req, res, url)
      } else {
        sendPlain(res, 404, { error: 'not_found' })
      }
      return
    }
    if (req.method !== 'POST' || pathname !== RPC_PATH) {
      sendPlain(res, 404, { error: 'not_found' })
      return
    }
    let rawBody
    try {
      rawBody = await readRequestBody(req, this.maxBodyBytes)
    } catch (error) {
      if (error instanceof MeshError && error.code === 'payload_too_large') {
        res.setHeader('connection', 'close')
      }
      sendPlain(res, error instanceof MeshError && error.code === 'payload_too_large' ? 413 : 400, {
        error: error instanceof MeshError ? error.code : 'bad_request',
      })
      return
    }
    const auth = this.#authenticate(req, rawBody)
    if (!auth) {
      sendPlain(res, 401, { error: 'unauthorized' })
      return
    }
    let responseValue
    try {
      let envelope
      try {
        envelope = open(auth.keys, rawBody, requestAad({
          method: req.method,
          path: RPC_PATH,
          timestamp: String(auth.timestamp),
          nonce: auth.nonce,
          nodeId: auth.nodeId,
          bodyHash: sha256Hex(rawBody),
        }))
      } catch (error) {
        throw new MeshError('invalid_payload', error instanceof Error ? error.message : 'Payload could not be opened.')
      }
      if (!envelope || typeof envelope !== 'object' || typeof envelope.action !== 'string') {
        throw new MeshError('bad_request', 'RPC envelope requires an action.')
      }
      const params = envelope.params && typeof envelope.params === 'object' && !Array.isArray(envelope.params)
        ? envelope.params
        : {}
      const result = await this.handle(envelope.action, params, { nodeId: auth.nodeId })
      responseValue = { ok: true, result: result ?? null }
    } catch (error) {
      responseValue = { ok: false, error: wireError(error) }
    }
    const packet = seal(auth.keys, responseValue, responseAad(auth.nonce))
    res.writeHead(200, {
      'content-type': 'application/octet-stream',
      'content-length': packet.length,
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
    })
    res.end(packet)
  }
}

/** Send one authenticated, encrypted RPC request to a peer origin. */
export async function rpcCall(options) {
  const { keys, selfNodeId, url, action, params = {}, timeoutMs = 15_000 } = options
  const maxResponseBytes = options.maxResponseBytes ?? 256 * 1024 * 1024
  let origin
  try {
    origin = normalizePeerUrl(url)
  } catch (error) {
    throw error
  }
  const timestamp = String(Date.now())
  const nonce = randomBytes(18).toString('base64url')
  const plaintext = { action, params }
  const aad = requestAad({
    method: 'POST',
    path: RPC_PATH,
    timestamp,
    nonce,
    nodeId: selfNodeId,
    bodyHash: '',
  })
  const packet = seal(keys, plaintext, aad)
  const bodyHash = sha256Hex(packet)
  const signature = signRequest(keys, {
    method: 'POST',
    path: RPC_PATH,
    timestamp,
    nonce,
    nodeId: selfNodeId,
    bodyHash,
  })
  let response
  let raw
  try {
    response = await fetch(`${origin}${RPC_PATH}`, {
      method: 'POST',
      redirect: 'error',
      headers: {
        'content-type': 'application/octet-stream',
        'content-length': String(packet.length),
        'x-dsh-mesh-version': String(PROTOCOL_VERSION),
        'x-dsh-mesh-node': selfNodeId,
        'x-dsh-mesh-timestamp': timestamp,
        'x-dsh-mesh-nonce': nonce,
        'x-dsh-mesh-signature': signature,
      },
      body: packet,
      signal: AbortSignal.timeout(timeoutMs),
    })
    if (response.status === 401) {
      throw new MeshError('unauthorized', `Peer ${origin} rejected authentication. Both nodes must use the same group passphrase.`)
    }
    if (response.status !== 200) {
      throw new MeshError('peer_http_error', `Peer ${origin} answered HTTP ${response.status}.`)
    }
    const declaredLength = Number(response.headers.get('content-length') ?? '0')
    if (Number.isFinite(declaredLength) && declaredLength > maxResponseBytes) {
      throw new MeshError('response_too_large', `Peer ${origin} response exceeds the ${maxResponseBytes} byte limit.`)
    }
    raw = Buffer.from(await response.arrayBuffer())
  } catch (error) {
    if (error instanceof MeshError) throw error
    if (error?.name === 'TimeoutError' || error?.name === 'AbortError') {
      throw new MeshError('peer_timeout', `Peer ${origin} did not answer within ${timeoutMs} ms.`)
    }
    const cause = error?.cause?.code ?? error?.code ?? ''
    throw new MeshError('peer_unreachable', `Could not reach peer ${origin}${cause ? ` (${cause})` : ''}. Check the LAN address, firewall, and that DSH is running there.`)
  }
  if (raw.length > maxResponseBytes) {
    throw new MeshError('response_too_large', `Peer ${origin} response exceeds the ${maxResponseBytes} byte limit.`)
  }
  let value
  try {
    value = open(keys, raw, responseAad(nonce))
  } catch {
    throw new MeshError('invalid_payload', `Peer ${origin} returned a payload that failed authentication.`)
  }
  if (!value || typeof value !== 'object') {
    throw new MeshError('invalid_payload', `Peer ${origin} returned an invalid response.`)
  }
  if (value.ok !== true) {
    const info = value.error && typeof value.error === 'object' ? value.error : {}
    throw new MeshError(
      typeof info.code === 'string' ? info.code : 'peer_error',
      typeof info.message === 'string' ? info.message : `Peer ${origin} reported an error.`,
      info.details,
    )
  }
  return value.result
}

/** Create a signed discovery announcement. */
export function makeBeacon(keys, node, now = Date.now()) {
  const beacon = {
    protocol: PROTOCOL_VERSION,
    nodeId: node.nodeId,
    name: node.name,
    platform: node.platform,
    port: node.port,
    timestamp: now,
    nonce: randomBytes(12).toString('base64url'),
  }
  beacon.signature = signBeacon(keys, beacon)
  return beacon
}

/** Validate a signed UDP announcement without keeping nonce state. A
 * captured beacon stays valid only inside the short timestamp window. */
export function validateBeacon(keys, beacon, now = Date.now(), maxSkewMs = 120_000) {
  if (!beacon || typeof beacon !== 'object') return null
  if (beacon.protocol !== PROTOCOL_VERSION) return null
  if (typeof beacon.nodeId !== 'string' || !/^[A-Za-z0-9_-]{6,80}$/.test(beacon.nodeId)) return null
  if (typeof beacon.name !== 'string' || beacon.name.length === 0 || beacon.name.length > 100) return null
  if (typeof beacon.platform !== 'string' || !/^[a-z0-9_-]{1,24}$/i.test(beacon.platform)) return null
  if (!Number.isInteger(beacon.port) || beacon.port < 1 || beacon.port > 65535) return null
  if (!Number.isFinite(beacon.timestamp) || Math.abs(now - beacon.timestamp) > maxSkewMs) return null
  if (typeof beacon.nonce !== 'string' || !/^[A-Za-z0-9_-]{12,64}$/.test(beacon.nonce)) return null
  if (!verifyBeacon(keys, beacon)) return null
  return {
    nodeId: beacon.nodeId,
    name: beacon.name,
    platform: beacon.platform,
    port: beacon.port,
    timestamp: beacon.timestamp,
    nonce: beacon.nonce,
  }
}

function ipv4Broadcasts() {
  const targets = new Set(['255.255.255.255'])
  let interfaces
  try {
    interfaces = os.networkInterfaces()
  } catch {
    return [...targets]
  }
  for (const entries of Object.values(interfaces)) {
    for (const item of entries ?? []) {
      if (item.family !== 'IPv4' || item.internal || !item.address || !item.netmask) continue
      try {
        const ip = item.address.split('.').reduce((acc, part) => (acc << 8) + Number(part), 0) >>> 0
        const mask = item.netmask.split('.').reduce((acc, part) => (acc << 8) + Number(part), 0) >>> 0
        const broadcast = (ip | (~mask >>> 0)) >>> 0
        targets.add([24, 16, 8, 0].map((shift) => (broadcast >>> shift) & 255).join('.'))
      } catch {
        // Ignore malformed interface metadata.
      }
    }
  }
  return [...targets]
}

/**
 * Best-effort UDP broadcast discovery on the local L2 network. Peers are
 * authenticated by the beacon HMAC before they enter the directory.
 */
export class Discovery {
  constructor(options) {
    this.announcePort = options.announcePort ?? 47822
    this.keys = options.keys
    this.node = options.node
    this.intervalMs = options.intervalMs ?? 15_000
    this.targets = options.targets ?? ipv4Broadcasts
    this.onBeacon = options.onBeacon ?? (() => {})
    this.pairing = options.pairing ?? null
    this.onError = options.onError ?? (() => {})
    this.socket = null
    this.timer = null
    this.closed = false
  }

  async start() {
    if (this.socket) return
    const socket = dgram.createSocket({ type: 'udp4', reuseAddr: true })
    this.socket = socket
    await new Promise((resolve, reject) => {
      const onError = (error) => {
        socket.off('listening', onListening)
        this.socket = null
        try { socket.close() } catch {}
        reject(error)
      }
      const onListening = () => {
        socket.off('error', onError)
        resolve()
      }
      socket.once('error', onError)
      socket.once('listening', onListening)
      socket.bind(this.announcePort)
    })
    try { socket.setBroadcast(true) } catch (error) { this.onError(error) }
    socket.on('error', (error) => this.onError(error))
    socket.on('message', (message, rinfo) => {
      if (this.closed || message.length > 2048) return
      let parsed
      try {
        parsed = JSON.parse(message.toString('utf8'))
      } catch {
        return
      }
      const host = rinfo.address.includes(':') ? `[${rinfo.address}]` : rinfo.address
      if (this.keys) {
        const beacon = validateBeacon(this.keys, parsed)
        if (beacon && beacon.nodeId !== this.node.nodeId) {
          try {
            this.onBeacon({ ...beacon, address: rinfo.address, url: `http://${host}:${beacon.port}` })
          } catch (error) {
            this.onError(error)
          }
        }
      }
      if (this.pairing && parsed?.kind === 'pair-announce') {
        try {
          const peer = this.pairing.accept(parsed, rinfo.address, `http://${host}:${parsed.port}`)
          if (peer) this.pairing.onPeer(peer)
        } catch (error) {
          this.onError(error)
        }
      }
    })
    socket.unref()
    this.announce()
    this.timer = setInterval(() => this.announce(), this.intervalMs)
    this.timer.unref?.()
  }

  announce() {
    if (!this.socket || this.closed) return
    let targets
    try {
      targets = typeof this.targets === 'function' ? this.targets() : this.targets
    } catch (error) {
      this.onError(error)
      return
    }
    const packets = []
    try {
      if (this.keys) packets.push(makeBeacon(this.keys, this.node))
      if (this.pairing?.make) {
        const card = this.pairing.make()
        if (card) packets.push(card)
      }
    } catch (error) { this.onError(error); return }
    const messages = packets.map((packet) => Buffer.from(JSON.stringify(packet), 'utf8'))
    for (const target of targets ?? []) {
      for (const message of messages) {
        try {
          this.socket.send(message, this.announcePort, target, () => {})
        } catch (error) {
          this.onError(error)
        }
      }
    }
  }

  async stop() {
    this.closed = true
    if (this.timer) clearInterval(this.timer)
    this.timer = null
    const socket = this.socket
    this.socket = null
    if (!socket) return
    await new Promise((resolve) => {
      try {
        socket.close(() => resolve())
      } catch {
        resolve()
      }
    })
  }
}

export { beaconContext }
