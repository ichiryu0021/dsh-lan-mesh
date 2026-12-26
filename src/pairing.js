import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  randomUUID,
  sign,
  verify,
} from 'node:crypto'
import { MeshError } from './errors.js'
import { normalizePeerUrl } from './transport.js'
import { anchorLabel, anchorsMatch } from './accountAnchor.js'

export const IDENTITY_CREDENTIAL_KEY = 'dsh-lan-mesh/identity'
const PAIR_REQUEST_TTL = 5 * 60 * 1000
const TOUCH_TTL = 120_000
const AUTO_SWEEP_MS = 10_000
const AUTO_WINDOW_MS = 10 * 60 * 1000
const AUTO_MAX_APPROVALS = 8
const ACCOUNT_REFRESH_MS = 60_000

/** Same-account pairing is only trusted on addresses that cannot be reached from the internet. */
export function isPrivateAddress(value) {
  const ip = String(value ?? '').replace(/^\[|\]$/g, '').replace(/^::ffff:/i, '').toLowerCase()
  if (!ip) return false
  if (ip === '::1' || ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('fe80:')) return true
  if (ip.startsWith('127.')) return true
  if (ip.startsWith('10.') || ip.startsWith('192.168.')) return true
  if (ip.startsWith('169.254.')) return true
  const cgp = /^172\.(\d{1,3})\./.exec(ip)
  if (cgp) {
    const second = Number(cgp[1])
    return second >= 16 && second <= 31
  }
  return false
}

function keyObjectFromPublic(b64, type) {
  return createPublicKey({ key: Buffer.from(b64, 'base64'), format: 'der', type: 'spki' })
}

function publicKeyBase64(keyObject) {
  return keyObject.export({ format: 'der', type: 'spki' }).toString('base64')
}

function privateKeyBase64(keyObject) {
  return keyObject.export({ format: 'der', type: 'pkcs8' }).toString('base64')
}

function canonicalCard(card) {
  return JSON.stringify([
    'dsh-lan-mesh/pair-card/v1',
    card.kind,
    card.protocol,
    card.nodeId,
    card.name,
    card.platform,
    card.arch,
    card.port,
    card.urls,
    card.publicKey,
    card.timestamp,
    card.nonce,
  ])
}

function requestMessage(input) {
  return JSON.stringify([
    'dsh-lan-mesh/pair-request/v1',
    input.requestId,
    input.from.nodeId,
    input.from.publicKey,
    input.fromEphemeralPublicKey,
    input.fromNonce,
    input.createdAt,
  ])
}

function decisionMessage(input) {
  return JSON.stringify([
    'dsh-lan-mesh/pair-decision/v1',
    input.decision,
    input.requestId,
    input.fromNodeId,
    input.fromPublicKey,
    input.fromEphemeralPublicKey,
    input.fromNonce,
    input.toNodeId,
    input.toPublicKey,
    input.toEphemeralPublicKey,
    input.toNonce,
  ])
}

/**
 * Proves knowledge of the account anchor without ever transmitting it: the tag
 * is an HMAC keyed by the anchor and bound to this node's identity, so an
 * eavesdropper cannot replay it for a different node and a peer only matches if
 * both sides derived the anchor from the same DeepSeek account id.
 *
 * Kept out of `canonicalCard` so v0.3.2 nodes still verify cards carrying it.
 */
function anchorTagFor(anchor, nodeId, publicKey) {
  if (typeof anchor !== 'string' || !anchor) return null
  let key
  try { key = Buffer.from(anchor, 'base64url') } catch { return null }
  if (key.length < 16) return null
  return createHmac('sha256', key)
    .update(JSON.stringify(['dsh-lan-mesh/anchor-tag/v1', nodeId, publicKey]))
    .digest()
    .subarray(0, 16)
    .toString('base64url')
}

function sasCode(requestId, fromEph, toEph, fromNonce, toNonce) {
  const digest = createHash('sha256')
    .update(['dsh-lan-mesh/pair-sas/v1', requestId, ...[fromEph, toEph].sort(), ...[fromNonce, toNonce].sort()].join('|'))
    .digest()
  return String(digest.readUInt32BE(0) % 1_000_000).padStart(6, '0')
}

function deriveLinkKey(sharedSecret, decision) {
  const material = Buffer.from(hkdfSync(
    'sha256',
    sharedSecret,
    Buffer.from(decision),
    Buffer.from('dsh-lan-mesh/pair-v1-link'),
    64,
  ))
  return { encKey: material.subarray(0, 32).toString('base64'), macKey: material.subarray(32, 64).toString('base64') }
}

function canonicalUrlMaybe(value) {
  try { return normalizePeerUrl(value) } catch { return null }
}

async function readJson(req, limit = 32 * 1024) {
  const chunks = []
  let total = 0
  for await (const chunk of req) {
    total += chunk.length
    if (total > limit) throw new MeshError('payload_too_large', 'Pairing request body is too large.')
    chunks.push(chunk)
  }
  try {
    const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'))
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('not object')
    return parsed
  } catch {
    throw new MeshError('invalid_json', 'Pairing request body must be a JSON object.')
  }
}

function sendJson(res, status, payload) {
  if (res.writableEnded) return
  const body = Buffer.from(JSON.stringify(payload), 'utf8')
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': body.length,
    'cache-control': 'no-store',
  })
  res.end(body)
}

async function httpJson(url, options = {}) {
  let response
  try {
    response = await fetch(url, {
      method: options.method ?? 'GET',
      headers: { accept: 'application/json', ...(options.body ? { 'content-type': 'application/json' } : {}) },
      body: options.body ? JSON.stringify(options.body) : undefined,
      signal: AbortSignal.timeout(options.timeoutMs ?? 5000),
      redirect: 'error',
    })
  } catch (error) {
    const code = error?.cause?.code ?? error?.code ?? ''
    throw new MeshError('pair_network_error', `Could not reach pairing endpoint ${url}${code ? ` (${code})` : ''}.`)
  }
  let body
  try { body = await response.json() } catch { body = null }
  if (!response.ok || body?.ok === false) {
    const err = body?.error ?? {}
    throw new MeshError(typeof err.code === 'string' ? err.code : 'pair_request_failed', typeof err.message === 'string' ? err.message : `Pairing endpoint returned HTTP ${response.status}.`)
  }
  return body
}

export class PairingService {
  /**
   * Passwordless pairing. Each node holds a persistent Ed25519 identity and a
   * short-lived X25519 exchange creates a per-pair link key. Approval is the
   * human path; when `autoPair` is on and both nodes carry the same DeepSeek
   * account anchor, the exchange completes without a click.
   */
  constructor({ service, getUrls, onPaired, onRevoked, getAccount, autoPair = true }) {
    this.service = service
    this.getUrls = getUrls
    this.onPaired = onPaired
    this.onRevoked = onRevoked
    this.getAccount = typeof getAccount === 'function' ? getAccount : null
    this.autoPair = autoPair === true
    this.identity = null
    this.identityError = null
    this.incoming = new Map()
    this.outgoing = new Map()
    this.discovered = new Map()
    this.account = { status: 'unknown', anchor: null, error: null, at: 0 }
    this.accountPending = null
    this.autoApprovals = []
    this.autoInitiated = new Map()
    this.autoSweepAt = 0
    this.recent = []
    this.pollTimer = null
    this.polling = false
  }

  get store() { return this.service.store }
  get data() { return this.service.store.get() }
  get nodeId() { return this.service.nodeId }
  get nodeName() { return this.service.nodeName }

  async init() {
    await this.#loadIdentity()
    await this.refreshAccount(true).catch(() => {})
    if (this.identity && !this.pollTimer) {
      this.pollTimer = setInterval(() => {
        void this.#pollOutgoing().catch(() => {})
        void this.#autoTick().catch(() => {})
      }, 1500)
      this.pollTimer.unref?.()
    }
  }

  async dispose() {
    if (this.pollTimer) clearInterval(this.pollTimer)
    this.pollTimer = null
    this.incoming.clear()
    this.outgoing.clear()
    this.discovered.clear()
  }

  async #loadIdentity() {
    this.identityError = null
    const credentials = this.service.ctx?.get?.('credentials')
    if (!credentials?.readRecord || !credentials?.modifyRecord) {
      this.identityError = 'The DSH credentials service is unavailable, so approval pairing cannot persist an identity.'
      return
    }
    try {
      let record = await credentials.readRecord(IDENTITY_CREDENTIAL_KEY)
      let privateKey
      let publicKey
      let createdAt
      if (record?.kind === 'grant' && typeof record.payload?.privateKey === 'string' && typeof record.payload?.publicKey === 'string') {
        try {
          privateKey = createPrivateKey({ key: Buffer.from(record.payload.privateKey, 'base64'), format: 'der', type: 'pkcs8' })
          publicKey = keyObjectFromPublic(record.payload.publicKey, 'ed25519')
          createdAt = record.payload.createdAt ?? Date.now()
        } catch {
          privateKey = null
        }
      }
      if (!privateKey) {
        const generated = generateKeyPairSync('ed25519')
        privateKey = generated.privateKey
        publicKey = generated.publicKey
        createdAt = Date.now()
        await credentials.modifyRecord(IDENTITY_CREDENTIAL_KEY, async () => ({
          kind: 'grant',
          payload: {
            version: 1,
            privateKey: privateKeyBase64(privateKey),
            publicKey: publicKeyBase64(publicKey),
            createdAt,
          },
        }))
      }
      this.identity = { privateKey, publicKey, publicKeyText: publicKeyBase64(publicKey), createdAt }
    } catch (error) {
      this.identity = null
      this.identityError = error instanceof Error ? error.message : String(error)
    }
  }

  get ready() { return Boolean(this.identity) }

  /**
   * Read (and cache) the DeepSeek account anchor. A missing account service or a
   * signed-out user is normal: pairing simply stays manual.
   */
  async refreshAccount(force = false) {
    const now = Date.now()
    if (!force && now - this.account.at < ACCOUNT_REFRESH_MS) return this.account
    if (this.accountPending) return this.accountPending
    if (!this.getAccount) {
      this.account = { status: 'unavailable', anchor: null, error: null, at: now }
      return this.account
    }
    this.accountPending = (async () => {
      try {
        const next = await this.getAccount()
        this.account = {
          status: typeof next?.status === 'string' ? next.status : (next?.anchor ? 'ready' : 'signed-out'),
          anchor: typeof next?.anchor === 'string' ? next.anchor : null,
          error: typeof next?.error === 'string' ? next.error : null,
          at: Date.now(),
        }
      } catch (error) {
        this.account = {
          status: 'error',
          anchor: this.account.anchor ?? null,
          error: error instanceof Error ? error.message : String(error),
          at: Date.now(),
        }
      } finally {
        this.accountPending = null
      }
      return this.account
    })()
    return this.accountPending
  }

  /** Whether same-account pairing may skip the human approval click. */
  get autoPairActive() {
    return this.autoPair && this.identity !== null && Boolean(this.account.anchor)
  }

  /** Anchor label the panel can show without revealing the account id. */
  get anchorLabel() {
    return anchorLabel(this.account.anchor)
  }

  /** Verify a peer card's anchor tag against this node's own anchor. */
  matchesAnchor(card) {
    if (!this.account.anchor || typeof card?.anchorTag !== 'string' || !card.anchorTag) return false
    const expected = anchorTagFor(this.account.anchor, card.nodeId, card.publicKey)
    return Boolean(expected) && anchorsMatch(expected, card.anchorTag)
  }

  #card(kind = 'pair-identity') {
    const card = {
      kind,
      protocol: 1,
      nodeId: this.nodeId,
      name: this.nodeName,
      platform: this.service.runtimePlatform,
      arch: process.arch,
      port: this.service.port ?? this.service.config.port,
      urls: this.getUrls(),
      publicKey: this.identity.publicKeyText,
      timestamp: Date.now(),
      nonce: randomBytes(12).toString('base64url'),
    }
    card.signature = sign(null, Buffer.from(canonicalCard(card)), this.identity.privateKey).toString('base64url')
    const tag = anchorTagFor(this.account.anchor, card.nodeId, card.publicKey)
    if (tag) card.anchorTag = tag
    return card
  }

  #verifyCard(card, expectedKind) {
    if (!card || typeof card !== 'object' || card.protocol !== 1 || card.kind !== expectedKind) return null
    if (typeof card.nodeId !== 'string' || !/^[A-Za-z0-9_-]{6,80}$/.test(card.nodeId)) return null
    if (typeof card.name !== 'string' || card.name.length === 0 || card.name.length > 100) return null
    if (typeof card.publicKey !== 'string' || typeof card.signature !== 'string') return null
    if (!Number.isFinite(card.timestamp) || Math.abs(Date.now() - card.timestamp) > TOUCH_TTL) return null
    if (typeof card.nonce !== 'string' || !/^[A-Za-z0-9_-]{12,64}$/.test(card.nonce)) return null
    if (!Array.isArray(card.urls) || !card.urls.every((u) => typeof u === 'string')) return null
    try {
      const key = keyObjectFromPublic(card.publicKey, 'ed25519')
      const ok = verify(null, Buffer.from(canonicalCard(card)), key, Buffer.from(card.signature, 'base64url'))
      if (!ok) return null
      return {
        ...card,
        urls: card.urls.map((u) => canonicalUrlMaybe(u)).filter(Boolean).slice(0, 8),
      }
    } catch {
      return null
    }
  }

  /** Called by the UDP discovery layer for identity-signed pairing announcements. */
  makeAnnounce() {
    if (!this.identity) return null
    return this.#card('pair-announce')
  }

  acceptAnnounce(raw, address, url) {
    const card = this.#verifyCard(raw, 'pair-announce')
    if (!card || card.nodeId === this.nodeId) return null
    const peer = { ...card, address, url, seenAt: Date.now() }
    this.discovered.set(card.nodeId, peer)
    return peer
  }

  keysFor(nodeId) {
    const record = this.data.pairedPeers?.[nodeId]
    if (!record?.linkKey?.encKey || !record?.linkKey?.macKey) return null
    return { encKey: Buffer.from(record.linkKey.encKey, 'base64'), macKey: Buffer.from(record.linkKey.macKey, 'base64') }
  }

  #prune() {
    const now = Date.now()
    for (const [id, item] of this.incoming) {
      if (now - item.createdAt > 10 * 60 * 1000) this.incoming.delete(id)
    }
    for (const [id, item] of this.discovered) {
      if (now - item.seenAt > 3 * 60 * 1000) this.discovered.delete(id)
    }
    for (const [id, item] of this.outgoing) {
      if (now > item.expiresAt) this.outgoing.delete(id)
    }
    if (this.recent.length > 6) this.recent = this.recent.slice(-6)
  }

  #remember(kind, target, status) {
    this.recent.push({ kind, target, status, at: Date.now() })
    if (this.recent.length > 6) this.recent = this.recent.slice(-6)
  }

  /** A node the user unpaired stays excluded from auto pairing until they act again. */
  isAutoSuppressed(nodeId) {
    return Boolean(this.data.autoSuppressed?.[nodeId])
  }

  #clearAutoSuppression(nodeId) {
    if (!this.data.autoSuppressed?.[nodeId]) return
    this.store.update((state) => {
      if (state.autoSuppressed) delete state.autoSuppressed[nodeId]
    })
  }

  #suppressAuto(nodeId) {
    this.store.update((state) => {
      if (!state.autoSuppressed) state.autoSuppressed = {}
      state.autoSuppressed[nodeId] = Date.now()
    })
  }

  /** Rate-limit automatic approvals so one window cannot hand out unlimited trust. */
  #autoBudgetOk() {
    const now = Date.now()
    this.autoApprovals = this.autoApprovals.filter((at) => now - at < AUTO_WINDOW_MS)
    if (this.autoApprovals.length >= AUTO_MAX_APPROVALS) return false
    this.autoApprovals.push(now)
    return true
  }

  hasOutgoingTo(nodeId) {
    for (const item of this.outgoing.values()) {
      if (item.target.nodeId === nodeId && Date.now() < item.expiresAt) return true
    }
    return false
  }

  /** Receive `POST /pair/v1/request` from an initiator. */
  async handlePairRequest(body, sourceIp) {
    if (!this.identity) throw new MeshError('pairing_unavailable', this.identityError ?? 'Pairing identity is unavailable.')
    if (body.protocol !== 1 || typeof body.requestId !== 'string' || !/^[A-Za-z0-9_-]{8,100}$/.test(body.requestId)) {
      throw new MeshError('invalid_pair_request', 'Invalid pairing request envelope.')
    }
    const from = this.#verifyCard(body.from, 'pair-identity')
    if (!from) throw new MeshError('invalid_pair_request', 'Pairing requester identity signature is invalid or expired.')
    if (from.nodeId === this.nodeId) throw new MeshError('self_pair', 'A node cannot pair with itself.')
    if (typeof body.fromEphemeralPublicKey !== 'string' || typeof body.fromNonce !== 'string' || !Number.isFinite(body.createdAt)) {
      throw new MeshError('invalid_pair_request', 'Pairing request is missing its key exchange fields.')
    }
    try {
      keyObjectFromPublic(body.fromEphemeralPublicKey, 'x25519')
    } catch {
      throw new MeshError('invalid_pair_request', 'Pairing ephemeral key is invalid.')
    }
    let ok = false
    try {
      ok = verify(null, Buffer.from(requestMessage({ ...body, from })), keyObjectFromPublic(from.publicKey, 'ed25519'), Buffer.from(body.signature ?? '', 'base64url'))
    } catch {}
    if (!ok) throw new MeshError('invalid_pair_request', 'Pairing request signature is invalid.')
    if (Math.abs(Date.now() - body.createdAt) > TOUCH_TTL) throw new MeshError('pair_request_expired', 'Pairing request is too old or too far in the future.')
    const already = this.data.pairedPeers?.[from.nodeId]
    if (already && already.publicKey !== from.publicKey) {
      throw new MeshError('pair_identity_changed', 'That node is already paired with a different identity. Revoke the old pairing first.')
    }
    if (already) throw new MeshError('already_paired', `${from.name} is already paired with this node.`)
    this.#prune()
    for (const [id, item] of this.incoming) {
      if (item.from.nodeId === from.nodeId && item.status === 'pending') this.incoming.delete(id)
    }
    const responder = generateKeyPairSync('x25519')
    const toEphemeralPublicKey = publicKeyBase64(responder.publicKey)
    const toNonce = randomBytes(16).toString('base64url')
    const code = sasCode(body.requestId, body.fromEphemeralPublicKey, toEphemeralPublicKey, body.fromNonce, toNonce)
    const ip = String(sourceIp ?? '').replace(/^::ffff:/, '') || '127.0.0.1'
    const now = Date.now()
    const pending = {
      requestId: body.requestId,
      from: { ...from, urls: from.urls ?? [] },
      fromEphemeralPublicKey: body.fromEphemeralPublicKey,
      fromNonce: body.fromNonce,
      responderPrivateKey: responder.privateKey,
      toEphemeralPublicKey,
      toNonce,
      sasCode: code,
      sourceIp: ip,
      createdAt: now,
      expiresAt: now + PAIR_REQUEST_TTL,
      status: 'pending',
      anchorMatch: this.matchesAnchor(from),
    }
    this.incoming.set(body.requestId, pending)
    if (pending.anchorMatch && this.autoPairActive && isPrivateAddress(ip)
      && !this.hasOutgoingTo(from.nodeId) && !this.isAutoSuppressed(from.nodeId) && this.#autoBudgetOk()) {
      try {
        this.approve(body.requestId, { auto: true })
        const completed = this.incoming.get(body.requestId)
        if (completed) {
          return { ...this.#statusPayload(completed), autoApproved: true, pairedBy: 'account' }
        }
      } catch {
        // Anything unexpected falls back to the human approval path.
      }
    }
    return { ok: true, requestId: body.requestId, sasCode: code, to: { identity: this.#card('pair-identity'), ephemeralPublicKey: toEphemeralPublicKey, nonce: toNonce } }
  }

  #statusPayload(pending) {
    const base = {
      ok: true,
      requestId: pending.requestId,
      status: pending.status,
      sasCode: pending.sasCode,
      to: this.statusCard(pending),
    }
    if (pending.decisionSignature) base.approval = { signature: pending.decisionSignature }
    return base
  }

  statusCard(pending) {
    return {
      identity: this.#card('pair-identity'),
      ephemeralPublicKey: pending.toEphemeralPublicKey,
      nonce: pending.toNonce,
    }
  }

  async handleStatus(requestId, nodeId) {
    const pending = typeof requestId === 'string' ? this.incoming.get(requestId) : null
    if (!pending || pending.from.nodeId !== nodeId) throw new MeshError('pair_request_not_found', 'No such pairing request.')
    if (pending.status === 'pending' && Date.now() > pending.expiresAt) pending.status = 'expired'
    return this.#statusPayload(pending)
  }

  /** User-only authority action, invoked only by the authenticated Client route. */
  approve(requestId, options = {}) {
    const pending = this.incoming.get(requestId)
    if (!pending) throw new MeshError('pair_request_not_found', 'No such pairing request.')
    if (pending.status === 'pending' && Date.now() > pending.expiresAt) {
      pending.status = 'expired'
      throw new MeshError('pair_request_expired', 'The pairing request has expired.')
    }
    if (pending.status === 'approved') return this.pairById(pending.from.nodeId)
    if (pending.status === 'rejected') throw new MeshError('pair_request_rejected', 'This pairing request was already rejected.')
    const from = pending.from
    const decision = decisionMessage({
      decision: 'approved',
      requestId: pending.requestId,
      fromNodeId: from.nodeId,
      fromPublicKey: from.publicKey,
      fromEphemeralPublicKey: pending.fromEphemeralPublicKey,
      fromNonce: pending.fromNonce,
      toNodeId: this.nodeId,
      toPublicKey: this.identity.publicKeyText,
      toEphemeralPublicKey: pending.toEphemeralPublicKey,
      toNonce: pending.toNonce,
    })
    let shared
    try {
      shared = diffieHellman({
        privateKey: pending.responderPrivateKey,
        publicKey: keyObjectFromPublic(pending.fromEphemeralPublicKey, 'x25519'),
      })
    } catch {
      throw new MeshError('pair_exchange_failed', 'Could not complete the pairing key exchange.')
    }
    const linkKey = deriveLinkKey(shared, decision)
    const now = Date.now()
    const record = {
      nodeId: from.nodeId,
      name: from.name,
      platform: from.platform,
      arch: from.arch,
      publicKey: from.publicKey,
      url: `http://${pending.sourceIp.includes(':') ? `[${pending.sourceIp}]` : pending.sourceIp}:${from.port}`,
      port: from.port,
      linkKey,
      pairedAt: now,
      lastSeen: now,
      pairedBy: options.auto === true ? 'account' : 'approval',
      accountAnchor: options.auto === true ? this.account.anchor : null,
    }
    this.store.update((state) => {
      if (!state.pairedPeers) state.pairedPeers = {}
      state.pairedPeers[from.nodeId] = record
    })
    pending.status = 'approved'
    pending.decisionSignature = sign(null, Buffer.from(decision), this.identity.privateKey).toString('base64url')
    if (options.auto !== true) this.#clearAutoSuppression(from.nodeId)
    this.onPaired?.(record)
    this.#remember('paired', from.name, options.auto === true ? 'auto-approved' : 'approved')
    return record
  }

  reject(requestId) {
    const pending = this.incoming.get(requestId)
    if (!pending) throw new MeshError('pair_request_not_found', 'No such pairing request.')
    if (pending.status === 'pending') {
      const decision = decisionMessage({
        decision: 'rejected',
        requestId: pending.requestId,
        fromNodeId: pending.from.nodeId,
        fromPublicKey: pending.from.publicKey,
        fromEphemeralPublicKey: pending.fromEphemeralPublicKey,
        fromNonce: pending.fromNonce,
        toNodeId: this.nodeId,
        toPublicKey: this.identity.publicKeyText,
        toEphemeralPublicKey: pending.toEphemeralPublicKey,
        toNonce: pending.toNonce,
      })
      pending.status = 'rejected'
      pending.decisionSignature = sign(null, Buffer.from(decision), this.identity.privateKey).toString('base64url')
      this.#remember('paired', pending.from.name, 'rejected')
    }
    return { status: pending.status, requestId }
  }

  revoke(nodeId) {
    const record = this.data.pairedPeers?.[nodeId]
    if (!record) throw new MeshError('pair_not_found', 'No paired device with that nodeId.')
    this.store.update((state) => {
      if (state.pairedPeers) delete state.pairedPeers[nodeId]
    })
    this.#suppressAuto(nodeId)
    this.onRevoked?.(nodeId, record)
    this.#remember('paired', record.name, 'revoked')
    return { revoked: true, nodeId, name: record.name }
  }

  pairById(nodeId) {
    const record = this.data.pairedPeers?.[nodeId]
    if (!record) throw new MeshError('pair_not_found', 'No paired device with that nodeId.')
    return record
  }

  async #resolveTarget(ref) {
    const value = String(ref ?? '').trim()
    if (!value) throw new MeshError('invalid_arguments', 'Specify a discovered device name/id or a pairing URL such as http://192.168.1.20:47821.')
    this.#prune()
    const discovered = [...this.discovered.values()]
    let match = discovered.find((item) => item.nodeId === value)
      ?? discovered.find((item) => item.name.toLowerCase() === value.toLowerCase())
      ?? discovered.find((item) => item.url === value)
    if (match) return { url: match.url, identity: match, expectedNodeId: match.nodeId }
    const peer = Object.values(this.data.peers ?? {}).find((item) => item.nodeId === value || item.name?.toLowerCase() === value.toLowerCase() || item.url === value)
    let url = peer?.url ?? null
    if (!url) {
      try { url = normalizePeerUrl(value) } catch {
        throw new MeshError('pair_peer_not_found', `No discovered pairing device matches "${value}". Ask the peer to open LAN Mesh or provide its URL.`)
      }
    }
    const response = await httpJson(`${url}/pair/v1/identity`, { timeoutMs: 5000 })
    const identity = this.#verifyCard(response?.identity, 'pair-identity')
    if (!identity) throw new MeshError('invalid_pair_identity', `Pairing identity from ${url} could not be verified.`)
    if (identity.nodeId === this.nodeId) throw new MeshError('self_pair', 'That address is this node itself.')
    if (peer && identity.nodeId !== peer.nodeId) throw new MeshError('pair_identity_changed', 'The device at that address now has a different identity.')
    return { url, identity, expectedNodeId: identity.nodeId }
  }

  async request(ref, options = {}) {
    if (!this.identity) throw new MeshError('pairing_unavailable', this.identityError ?? 'Pairing identity is unavailable.')
    const target = await this.#resolveTarget(ref)
    if (this.data.pairedPeers?.[target.identity.nodeId]) throw new MeshError('already_paired', `${target.identity.name} is already paired. Revoke the pairing in the LAN Mesh panel first to pair again.`)
    const manual = options.manual !== false
    if (manual) this.#clearAutoSuppression(target.identity.nodeId)
    for (const item of this.outgoing.values()) {
      if (item.target.nodeId === target.identity.nodeId && Date.now() < item.expiresAt) return this.#outgoingSummary(item)
    }
    const ephemeral = generateKeyPairSync('x25519')
    const fromEphemeralPublicKey = publicKeyBase64(ephemeral.publicKey)
    const fromNonce = randomBytes(16).toString('base64url')
    const requestId = randomUUID()
    const from = this.#card('pair-identity')
    const createdAt = Date.now()
    const signature = sign(null, Buffer.from(requestMessage({ requestId, from, fromEphemeralPublicKey, fromNonce, createdAt })), this.identity.privateKey).toString('base64url')
    const response = await httpJson(`${target.url}/pair/v1/request`, {
      method: 'POST',
      timeoutMs: 5000,
      body: { protocol: 1, requestId, from, fromEphemeralPublicKey, fromNonce, createdAt, signature },
    })
    const to = response?.to
    const toIdentity = this.#verifyCard(to?.identity, 'pair-identity')
    if (!toIdentity || toIdentity.nodeId !== target.identity.nodeId) throw new MeshError('invalid_pair_response', 'Peer pairing response identity could not be verified.')
    if (typeof to.ephemeralPublicKey !== 'string' || typeof to.nonce !== 'string') throw new MeshError('invalid_pair_response', 'Peer pairing response is missing key exchange fields.')
    try { keyObjectFromPublic(to.ephemeralPublicKey, 'x25519') } catch { throw new MeshError('invalid_pair_response', 'Peer pairing ephemeral key is invalid.') }
    const code = sasCode(requestId, fromEphemeralPublicKey, to.ephemeralPublicKey, fromNonce, to.nonce)
    if (code !== response.sasCode) throw new MeshError('pair_code_mismatch', 'Pairing confirmation code did not match.')
    const item = {
      requestId,
      target: { nodeId: toIdentity.nodeId, name: toIdentity.name, platform: toIdentity.platform, arch: toIdentity.arch, url: target.url, publicKey: toIdentity.publicKey, port: toIdentity.port },
      identity: from,
      ephemeralPrivateKey: ephemeral.privateKey,
      fromEphemeralPublicKey,
      fromNonce,
      toEphemeralPublicKey: to.ephemeralPublicKey,
      toNonce: to.nonce,
      sasCode: code,
      createdAt,
      expiresAt: createdAt + PAIR_REQUEST_TTL,
    }
    if (response.autoApproved === true) {
      const record = this.#finalize(item, response)
      this.#remember('pair', record.name, 'auto-approved')
      return {
        status: 'paired',
        pairedBy: 'account',
        nodeId: record.nodeId,
        name: record.name,
        url: record.url,
        sasCode: code,
        message: `${record.name} is signed into the same DeepSeek account, so pairing completed without a click.`,
      }
    }
    this.outgoing.set(requestId, item)
    return this.#outgoingSummary(item)
  }

  /** Complete the key exchange from an approval payload and store the per-device link key. */
  #finalize(item, response) {
    const to = response.to
    const toIdentity = this.#verifyCard(to?.identity, 'pair-identity')
    if (!toIdentity || toIdentity.nodeId !== item.target.nodeId || to.ephemeralPublicKey !== item.toEphemeralPublicKey || to.nonce !== item.toNonce) {
      throw new MeshError('invalid_pair_response', 'Peer identity or key exchange fields changed during pairing.')
    }
    const signature = response.approval?.signature
    if (typeof signature !== 'string') throw new MeshError('invalid_pair_response', 'Missing approval signature.')
    const decision = decisionMessage({
      decision: 'approved',
      requestId: item.requestId,
      fromNodeId: this.nodeId,
      fromPublicKey: this.identity.publicKeyText,
      fromEphemeralPublicKey: item.fromEphemeralPublicKey,
      fromNonce: item.fromNonce,
      toNodeId: item.target.nodeId,
      toPublicKey: item.target.publicKey,
      toEphemeralPublicKey: item.toEphemeralPublicKey,
      toNonce: item.toNonce,
    })
    const ok = verify(null, Buffer.from(decision), keyObjectFromPublic(item.target.publicKey, 'ed25519'), Buffer.from(signature, 'base64url'))
    if (!ok) throw new MeshError('invalid_pair_response', 'Approval signature did not verify.')
    let shared
    try {
      shared = diffieHellman({ privateKey: item.ephemeralPrivateKey, publicKey: keyObjectFromPublic(item.toEphemeralPublicKey, 'x25519') })
    } catch {
      throw new MeshError('pair_exchange_failed', 'Could not complete the pairing key exchange.')
    }
    const linkKey = deriveLinkKey(shared, decision)
    const now = Date.now()
    const record = {
      nodeId: item.target.nodeId,
      name: item.target.name,
      platform: item.target.platform,
      arch: item.target.arch,
      publicKey: item.target.publicKey,
      url: item.target.url,
      port: item.target.port,
      linkKey,
      pairedAt: now,
      lastSeen: now,
      pairedBy: response.pairedBy === 'account' ? 'account' : 'approval',
      accountAnchor: response.pairedBy === 'account' ? this.account.anchor : null,
    }
    this.store.update((state) => {
      if (!state.pairedPeers) state.pairedPeers = {}
      state.pairedPeers[item.target.nodeId] = record
    })
    this.onPaired?.(record)
    return record
  }

  #outgoingSummary(item) {
    return {
      status: 'pending',
      requestId: item.requestId,
      sasCode: item.sasCode,
      target: { ...item.target },
      expiresAt: item.expiresAt,
      message: `Pairing request sent to ${item.target.name}. On that computer open LAN Mesh and click Allow after confirming code ${item.sasCode}.`,
    }
  }

  async #pollOutgoing() {
    if (this.polling) return
    this.polling = true
    try {
      this.#prune()
      for (const [requestId, item] of [...this.outgoing]) {
        if (Date.now() > item.expiresAt) {
          this.outgoing.delete(requestId)
          this.#remember('pair', item.target.name, 'expired')
          continue
        }
        let response
        try {
          const url = `${item.target.url}/pair/v1/status?requestId=${encodeURIComponent(requestId)}&nodeId=${encodeURIComponent(this.nodeId)}`
          response = await httpJson(url, { timeoutMs: 4000 })
        } catch {
          continue
        }
        if (response.status === 'pending') continue
        if (response.status !== 'approved') {
          this.outgoing.delete(requestId)
          this.#remember('pair', item.target.name, String(response.status))
          continue
        }
        try {
          const record = this.#finalize(item, response)
          this.outgoing.delete(requestId)
          this.#remember('paired', record.name, response.pairedBy === 'account' ? 'auto-approved' : 'approved')
        } catch (error) {
          this.outgoing.delete(requestId)
          this.#remember('pair', item.target.name, error instanceof Error ? error.message : 'invalid approval')
        }
      }
    } finally {
      this.polling = false
    }
  }

  /**
   * Same-account auto pairing on the initiating side. The lower node id starts
   * the exchange so two nodes never pair twice in opposite directions, and each
   * node is attempted on a cooldown instead of every announcement.
   */
  async #autoTick() {
    if (!this.autoPair) return
    const now = Date.now()
    if (now < this.autoSweepAt) return
    this.autoSweepAt = now + AUTO_SWEEP_MS
    await this.refreshAccount().catch(() => {})
    if (!this.autoPairActive) return
    this.#prune()
    const paired = this.data.pairedPeers ?? {}
    for (const [nodeId, at] of [...this.autoInitiated]) {
      if (now - at > 30 * 60 * 1000) this.autoInitiated.delete(nodeId)
    }
    for (const peer of [...this.discovered.values()]) {
      if (peer.nodeId === this.nodeId || paired[peer.nodeId]) continue
      if (this.hasOutgoingTo(peer.nodeId)) continue
      if (this.isAutoSuppressed(peer.nodeId)) continue
      if (this.nodeId >= peer.nodeId) continue
      if (!this.matchesAnchor(peer)) continue
      const host = (() => { try { return new URL(peer.url).hostname } catch { return '' } })()
      if (!isPrivateAddress(host)) continue
      const lastAttempt = this.autoInitiated.get(peer.nodeId) ?? 0
      if (now - lastAttempt < 5 * 60 * 1000) continue
      if (!this.#autoBudgetOk()) break
      this.autoInitiated.set(peer.nodeId, now)
      try {
        const result = await this.request(peer.nodeId, { manual: false })
        this.#remember('pair', peer.name, result.status === 'paired' ? 'auto-approved' : 'auto request pending')
      } catch (error) {
        this.#remember('pair', peer.name, error instanceof Error ? error.message : 'auto request failed')
      }
    }
  }

  /** Test seam: run one same-account sweep immediately. */
  async autoSweepNow() {
    this.autoSweepAt = 0
    await this.#autoTick()
  }

  async handleHttp(req, res, url) {
    const pathname = url.pathname
    try {
      if (pathname === '/pair/v1/identity' && req.method === 'GET') {
        if (!this.identity) throw new MeshError('pairing_unavailable', this.identityError ?? 'Pairing identity is unavailable.')
        sendJson(res, 200, { ok: true, identity: this.#card('pair-identity') })
        return
      }
      if (pathname === '/pair/v1/request' && req.method === 'POST') {
        const body = await readJson(req)
        const sourceIp = String(req.socket?.remoteAddress ?? '').replace(/^::ffff:/, '')
        sendJson(res, 200, await this.handlePairRequest(body, sourceIp))
        return
      }
      if (pathname === '/pair/v1/status' && req.method === 'GET') {
        const requestId = url.searchParams.get('requestId') ?? ''
        const nodeId = url.searchParams.get('nodeId') ?? ''
        sendJson(res, 200, await this.handleStatus(requestId, nodeId))
        return
      }
      sendJson(res, 404, { ok: false, error: { code: 'not_found', message: 'Unknown pairing endpoint.' } })
    } catch (error) {
      const code = error instanceof MeshError ? error.code : 'pair_failed'
      const status = code === 'already_paired' || code === 'pair_identity_changed' ? 409 : code === 'pair_request_not_found' ? 404 : code === 'invalid_pair_request' ? 400 : 500
      sendJson(res, status, { ok: false, error: { code, message: error instanceof Error ? error.message : String(error) } })
    }
  }

  async snapshot() {
    await this.#pollOutgoing()
    this.#prune()
    const now = Date.now()
    const pairedPeers = this.data.pairedPeers ?? {}
    const peers = this.data.peers ?? {}
    const paired = Object.values(pairedPeers).map((item) => ({
      nodeId: item.nodeId,
      name: item.name,
      platform: item.platform,
      arch: item.arch,
      pairedAt: item.pairedAt,
      lastSeen: item.lastSeen ?? item.pairedAt,
      url: item.url ?? peers[item.nodeId]?.url ?? null,
      pairedBy: item.pairedBy ?? 'approval',
      online: Boolean(peers[item.nodeId]?.online && (this.service.keys || this.service.server)),
    }))
    const incoming = [...this.incoming.values()]
      .filter((item) => item.status === 'pending' && item.expiresAt > now)
      .map((item) => ({
        requestId: item.requestId,
        sasCode: item.sasCode,
        from: { nodeId: item.from.nodeId, name: item.from.name, platform: item.from.platform, arch: item.from.arch, ip: item.sourceIp },
        sameAccount: Boolean(item.anchorMatch),
        createdAt: item.createdAt,
        expiresAt: item.expiresAt,
      }))
    const outgoing = [...this.outgoing.values()].filter((item) => item.expiresAt > now).map((item) => this.#outgoingSummary(item))
    const discovered = [...this.discovered.values()]
      .filter((item) => item.nodeId !== this.nodeId && !pairedPeers[item.nodeId])
      .map((item) => ({
        nodeId: item.nodeId,
        name: item.name,
        platform: item.platform,
        arch: item.arch,
        url: item.url,
        address: item.address,
        seenAt: item.seenAt,
        sameAccount: this.matchesAnchor(item),
      }))
    return {
      pairingEnabled: true,
      identityReady: Boolean(this.identity),
      identityError: this.identityError,
      account: {
        status: this.account.status,
        label: anchorLabel(this.account.anchor),
        error: this.account.error,
      },
      autoPair: {
        enabled: this.autoPair,
        active: this.autoPairActive,
        approvalsInWindow: this.autoApprovals.filter((at) => now - at < AUTO_WINDOW_MS).length,
        limit: AUTO_MAX_APPROVALS,
        suppressed: Object.keys(this.data.autoSuppressed ?? {}),
      },
      node: this.identity ? { nodeId: this.nodeId, name: this.nodeName, platform: this.service.runtimePlatform, arch: process.arch, port: this.service.port ?? this.service.config.port } : null,
      legacy: { secretConfigured: Boolean(this.service.keys), networkRunning: Boolean(this.service.server), discoveryRunning: Boolean(this.service.discovery) },
      incoming,
      outgoing,
      paired,
      discovered,
      recent: [...this.recent],
    }
  }
}
