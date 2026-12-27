import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { JsonStore } from './store.js'
import { deriveKeys, sha256Hex } from './crypto.js'
import { MeshError, wireError } from './errors.js'
import { Discovery, MeshServer, normalizePeerUrl, rpcCall } from './transport.js'
import {
  DEFAULT_MAX_ARCHIVE_BYTES,
  DEFAULT_MAX_FILE_BYTES,
  DEFAULT_MAX_FILES,
  DEFAULT_MAX_UNCOMPRESSED_BYTES,
  buildBundle,
  decodeBundle,
  hasSymlinkComponent,
  manifestToBaseline,
  safeResolve,
} from './archive.js'
import { applySnapshot } from './sync.js'
import { inspectOsFirewall, listLanInterfaces } from './networkCheck.js'
import { GitMode } from './gitMode.js'
import { PairingService } from './pairing.js'
import { anchorLabel, readAccountAnchor } from './accountAnchor.js'
import { isPrivateAddress } from './pairing.js'

export const CREDENTIAL_KEY = 'dsh-lan-mesh/group'
export const TASK_STATUSES = ['todo', 'in_progress', 'blocked', 'review', 'done']
export const JOB_FINAL_STATES = new Set(['completed', 'failed', 'interrupted'])
const DEFAULT_SECRET_ENV = 'DSH_LAN_MESH_SECRET'

function intOption(value, fallback, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (value === undefined || value === null) return fallback
  const number = Number(value)
  if (!Number.isSafeInteger(number) || number < min || number > max) return fallback
  return number
}

function cleanName(value, fallback = 'DSH node', max = 64) {
  const cleaned = String(value ?? '').replace(/[\x00-\x1f\x7f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max)
  return cleaned || fallback
}

function safeProjectName(value) {
  let name = String(value ?? '')
    .replace(/[\x00-\x1f\x7f]/g, ' ')
    .replace(/[\\/:*?"<>|]/g, '-')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/^\.+|\.+$/g, '')
    .slice(0, 60)
  return name || 'project'
}

function normalizeExcludes(value) {
  if (!Array.isArray(value)) return []
  return value.filter((item) => typeof item === 'string' && item.trim()).map((item) => item.trim()).slice(0, 100)
}

/** Public policies name the winner relative to the snapshot being applied;
 * the lower-level applier uses its target-relative internal names. Legacy
 * aliases remain accepted on the wire for forward compatibility. */
function normalizeConflictPolicy(value) {
  switch (value) {
    case undefined:
    case null:
    case '':
    case 'abort':
      return 'abort'
    case 'prefer_source':
    case 'overwrite':
      return 'overwrite'
    case 'prefer_target':
    case 'keep_local':
      return 'keep_local'
    default:
      throw new MeshError('invalid_arguments', 'onConflict must be one of: abort, prefer_source, prefer_target.')
  }
}

function requireString(params, key, max = 20000) {
  const value = params?.[key]
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new MeshError('invalid_arguments', `${key} must be a non-empty string.`)
  }
  if (value.length > max) throw new MeshError('invalid_arguments', `${key} exceeds ${max} characters.`)
  return value
}

function optionalString(params, key, max = 20000) {
  const value = params?.[key]
  if (value === undefined || value === null || value === '') return undefined
  if (typeof value !== 'string') throw new MeshError('invalid_arguments', `${key} must be a string.`)
  if (value.length > max) throw new MeshError('invalid_arguments', `${key} exceeds ${max} characters.`)
  return value
}

function errorSummary(error) {
  if (error instanceof MeshError) return { code: error.code, message: error.message }
  return { code: 'internal_error', message: error instanceof Error ? error.message : String(error) }
}

function comparablePath(value) {
  const resolved = path.resolve(String(value))
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved
}

function titleFromProjection(summary) {
  const values = summary?.projections?.values ?? summary?.projections
  if (!values || typeof values !== 'object') return undefined
  for (const key of ['sessionTitle', 'title', 'session/title']) {
    const item = values[key]
    if (typeof item === 'string' && item.trim()) return item
    if (item && typeof item === 'object' && typeof item.title === 'string' && item.title.trim()) return item.title
  }
  return undefined
}

function assistantTextFromEvent(event) {
  const content = event?.data?.message?.content
  if (!Array.isArray(content)) return ''
  return content
    .filter((block) => block && block.type === 'text' && typeof block.text === 'string')
    .map((block) => block.text)
    .join('')
}

function taskSort(a, b) {
  return (b.updatedAt ?? 0) - (a.updatedAt ?? 0)
}

function summarizeTask(task) {
  return {
    taskId: task.id,
    title: task.title,
    status: task.status,
    percent: task.percent,
    note: task.note,
    projectId: task.projectId ?? null,
    updatedAt: task.updatedAt,
    updatedByNode: task.updatedByNode,
    updatedByName: task.updatedByName,
    revision: task.revision,
  }
}

function summarizeJob(job) {
  const jobId = job.jobId ?? job.id
  return {
    jobId,
    title: job.title,
    state: job.state,
    note: job.note,
    output: job.output,
    projectId: job.projectId ?? null,
    sessionId: job.sessionId,
    originNodeId: job.originNodeId,
    originName: job.originName,
    runnerNodeId: job.runnerNodeId,
    runnerName: job.runnerName,
    createdAt: job.createdAt,
    updatedAt: job.updatedAt,
    completedAt: job.completedAt ?? null,
    ...(job.stale === true ? { stale: true, lastKnownState: job.lastKnownState ?? null } : {}),
  }
}

function summarizePeer(peer, now = Date.now()) {
  return {
    nodeId: peer.nodeId,
    name: peer.name,
    platform: peer.platform,
    arch: peer.arch ?? null,
    version: peer.version ?? null,
    url: peer.url,
    port: peer.port,
    online: Boolean(peer.online),
    source: peer.source,
    manual: Boolean(peer.manual),
    lastSeen: peer.lastSeen ?? null,
    lastCheckedAt: peer.lastCheckedAt ?? null,
    staleSeconds: peer.lastSeen ? Math.max(0, Math.round((now - peer.lastSeen) / 1000)) : null,
    lastError: peer.lastError ?? null,
  }
}

/**
 * Read a workspace's main directory across the DSH 0.4 workspace-environment
 * change. 0.4 replaced `Workspace.path` with a default environment whose
 * resources hold the directories; older hosts still expose `workspace.path`.
 */
export function workspaceDirectory(workspace, registry, fallback) {
  const environments = registry?.environments
  if (typeof workspace?.defaultEnvironmentId === 'string' && typeof environments?.mainDirectory === 'function') {
    try {
      const directory = environments.mainDirectory(workspace.defaultEnvironmentId)
      if (typeof directory === 'string' && directory) return directory
    } catch {}
  }
  return typeof workspace?.path === 'string' && workspace.path ? workspace.path : fallback
}

function normalizeConfig(config = {}) {
  const dshHome = path.resolve(process.env.DSH_HOME || path.join(os.homedir(), '.dsh'))
  const dataDir = typeof config.dataDir === 'string' && config.dataDir.trim()
    ? path.resolve(config.dataDir)
    : path.join(dshHome, 'lan-mesh')
  const workspaceRoot = typeof config.workspaceRoot === 'string' && config.workspaceRoot.trim()
    ? path.resolve(config.workspaceRoot)
    : path.join(os.homedir(), 'DSH-Mesh')
  const maxFileBytes = intOption(config.maxFileBytes, DEFAULT_MAX_FILE_BYTES, { min: 1024, max: 1024 * 1024 * 1024 })
  const maxArchiveBytes = intOption(config.maxArchiveBytes, DEFAULT_MAX_ARCHIVE_BYTES, { min: 64 * 1024, max: 512 * 1024 * 1024 })
  const maxUncompressedBytes = Math.max(
    maxArchiveBytes * 2,
    intOption(config.maxUncompressedBytes, DEFAULT_MAX_UNCOMPRESSED_BYTES, { min: maxArchiveBytes, max: 2 * 1024 * 1024 * 1024 }),
  )
  const neededPayload = Math.ceil(maxArchiveBytes * 1.4) + 2 * 1024 * 1024
  const maxPayloadBytes = Math.max(
    neededPayload,
    intOption(config.maxPayloadBytes, 128 * 1024 * 1024, { min: 1024 * 1024, max: 1024 * 1024 * 1024 }),
  )
  return {
    name: typeof config.name === 'string' && config.name.trim() ? cleanName(config.name) : undefined,
    host: typeof config.host === 'string' && config.host.trim() ? config.host.trim() : '0.0.0.0',
    port: intOption(config.port, 47821, { min: 0, max: 65535 }),
    announcePort: intOption(config.announcePort, 47822, { min: 1, max: 65535 }),
    announceMs: intOption(config.announceMs, 15_000, { min: 100, max: 3_600_000 }),
    discovery: config.discovery !== false,
    pairing: config.pairing !== false,
    // Same-account auto pairing is on by default; "off" restores click-to-allow only.
    autoPair: config.autoPair === 'off' || config.autoPair === false ? 'off' : 'account',
    discoveryTargets: Array.isArray(config.discoveryTargets) ? config.discoveryTargets.filter((item) => typeof item === 'string') : undefined,
    secretEnv: typeof config.secretEnv === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/.test(config.secretEnv) ? config.secretEnv : DEFAULT_SECRET_ENV,
    dataDir,
    dshHome,
    workspaceRoot,
    maxFileBytes,
    maxArchiveBytes,
    maxUncompressedBytes,
    maxFiles: intOption(config.maxFiles, DEFAULT_MAX_FILES, { min: 1, max: 200_000 }),
    maxPayloadBytes,
    rpcTimeoutMs: intOption(config.rpcTimeoutMs, 15_000, { min: 500, max: 600_000 }),
    pushTimeoutMs: intOption(config.pushTimeoutMs, 120_000, { min: 1000, max: 900_000 }),
  }
}

/** Owns one node's identity, network endpoint, peer directory, shared task
 * board, project snapshots, and jobs that drive remote DSH sessions. */
export class MeshService {
  constructor(options) {
    this.ctx = options.ctx
    this.version = options.version ?? '0.4.1'
    this.platform = process.platform
    this.config = normalizeConfig(options.config ?? {})
    this.now = options.now ?? (() => Date.now())
    this.keys = null
    this.secretSource = null
    this.server = null
    this.discovery = null
    this.port = null
    this.networkError = null
    this.discoveryError = null
    this.credentialsError = null
    this.initPromise = null
    this.disposed = false
    this.offSessionEvent = null
    this.startupRefreshTimer = null
    this.autoPairTimer = null
    this.autoPairPausedUntil = null
    this.runtimePlatform = options.platform ?? process.platform
    this.osFirewallProbe = options.osFirewallProbe ?? inspectOsFirewall
    this.store = null
    this.git = new GitMode({
      service: this,
      rpcToPeer: (peer, action, params, rpcOptions) => this.#rpcToPeer(peer, action, params, rpcOptions),
      resolvePeer: (ref) => this.#resolvePeer(ref),
      registerWorkspace: async (dir, title) => {
        const registry = this.ctx?.get?.('workspaceRegistry')
        if (!registry?.create) return null
        return registry.create(dir, title)
      },
    })
    this.pairing = new PairingService({
      service: this,
      getUrls: () => this.#advertisedUrls(),
      onPaired: (record) => this.registerPairedPeer(record),
      onRevoked: (nodeId, record) => this.unregisterPairedPeer(nodeId, record),
      autoPair: this.config.autoPair === 'account',
      getAccount: () => this.readAccountAnchor(),
    })
  }

  get nodeId() {
    return this.store?.get().node?.id
  }

  get nodeName() {
    return this.store?.get().node?.name
  }

  init() {
    if (!this.initPromise) this.initPromise = this.#initialize()
    return this.initPromise
  }

  async #initialize() {
    const cfg = this.config
    fs.mkdirSync(cfg.dataDir, { recursive: true })
    fs.mkdirSync(cfg.workspaceRoot, { recursive: true })
    const createdAt = this.now()
    const defaults = () => ({
      version: 1,
      node: { id: '', name: cfg.name ?? cleanName(os.hostname(), 'DSH node'), platform: this.runtimePlatform, createdAt },
      peers: {},
      manualUrls: [],
      tasks: {},
      projects: {},
      jobs: {},
      blockedNodes: {},
      gitRepos: {},
      gitWorkspaces: {},
      pairedPeers: {},
      autoSuppressed: {},
    })
    this.store = new JsonStore(path.join(cfg.dataDir, 'state.json'), defaults)
    const data = this.store.get()
    let dirty = false
    if (typeof data.node.id !== 'string' || !/^[A-Za-z0-9_-]{6,80}$/.test(data.node.id)) {
      data.node.id = randomUUID()
      dirty = true
    }
    const configuredName = cfg.name ?? cleanName(os.hostname(), 'DSH node')
    if (!data.node.name || cfg.name) {
      data.node.name = configuredName
      dirty = true
    }
    if (!data.node.createdAt) {
      data.node.createdAt = createdAt
      dirty = true
    }
    if (!Array.isArray(data.manualUrls)) data.manualUrls = []
    if (dirty) this.store.save()

    if (typeof this.ctx?.on === 'function') {
      this.offSessionEvent = this.ctx.on('session/event', (session, event) => {
        try {
          this.#onSessionEvent(session, event)
        } catch {
          // Event observation must never disturb the host's commit feed.
        }
      })
    }

    await this.#reloadSecret()
    await this.pairing.init()
    if (this.keys || (this.config.pairing && this.pairing.ready)) await this.#startNetwork()
    this.startupRefreshTimer = setTimeout(() => {
      void this.refreshPeers().catch(() => {})
    }, 400)
    this.startupRefreshTimer.unref?.()
  }

  async dispose() {
    if (this.disposed) return
    this.disposed = true
    if (this.startupRefreshTimer) clearTimeout(this.startupRefreshTimer)
    this.startupRefreshTimer = null
    if (this.autoPairTimer) clearTimeout(this.autoPairTimer)
    this.autoPairTimer = null
    try { this.offSessionEvent?.() } catch {}
    this.offSessionEvent = null
    await this.pairing.dispose()
    await this.#stopNetwork()
  }

  #credentialService() {
    return this.ctx?.get?.('credentials') ?? null
  }

  /** DeepSeek account anchor used by same-account auto pairing. */
  async readAccountAnchor() {
    return readAccountAnchor(this.ctx, { version: this.version })
  }

  async #reloadSecret() {
    this.credentialsError = null
    let stored = null
    const credentials = this.#credentialService()
    if (credentials?.readRecord) {
      try {
        const record = await credentials.readRecord(CREDENTIAL_KEY)
        if (record?.kind === 'grant' && typeof record.payload?.secret === 'string' && record.payload.secret) {
          stored = { secret: record.payload.secret, source: 'credentials' }
        }
      } catch (error) {
        this.credentialsError = errorSummary(error)
      }
    }
    const environment = process.env[this.config.secretEnv]
    const chosen = stored ?? (typeof environment === 'string' && environment.length > 0
      ? { secret: environment, source: 'environment' }
      : null)
    if (!chosen) {
      this.keys = null
      this.secretSource = null
      return
    }
    try {
      this.keys = deriveKeys(chosen.secret)
      this.secretSource = chosen.source
    } catch (error) {
      this.keys = null
      this.secretSource = null
      this.credentialsError = errorSummary(error)
    }
  }

  async #startNetwork() {
    await this.#stopNetwork()
    if (this.disposed || (!this.keys && !(this.config.pairing && this.pairing.ready))) return
    const cfg = this.config
    const server = new MeshServer({
      host: cfg.host,
      port: cfg.port,
      keys: this.keys,
      resolvePeerKeys: (nodeId) => this.pairing.keysFor(nodeId),
      handlePairing: (req, res, url) => this.pairing.handleHttp(req, res, url),
      nodeId: this.nodeId,
      maxBodyBytes: cfg.maxPayloadBytes,
      handle: (action, params, meta) => this.handleRpc(action, params, meta),
      onError: () => {},
    })
    try {
      this.port = await server.start()
      this.server = server
      this.networkError = null
    } catch (error) {
      this.port = null
      this.networkError = errorSummary(error)
      return
    }
    if (!cfg.discovery) return
    const discovery = new Discovery({
      announcePort: cfg.announcePort,
      intervalMs: cfg.announceMs,
      keys: this.keys,
      pairing: this.config.pairing && this.pairing.ready ? {
        make: () => this.pairing.makeAnnounce(),
        accept: (raw, address, url) => this.pairing.acceptAnnounce(raw, address, url),
        onPeer: () => {},
      } : null,
      node: {
        nodeId: this.nodeId,
        name: this.nodeName,
        platform: this.runtimePlatform,
        port: this.port,
      },
      ...(cfg.discoveryTargets ? { targets: cfg.discoveryTargets } : {}),
      onBeacon: (beacon) => this.#onBeacon(beacon),
      onError: (error) => {
        this.discoveryError = errorSummary(error)
      },
    })
    try {
      await discovery.start()
      if (this.discovery === null) this.discovery = discovery
      this.discoveryError = null
    } catch (error) {
      this.discoveryError = errorSummary(error)
      try { await discovery.stop() } catch {}
    }
  }

  async #stopNetwork() {
    const discovery = this.discovery
    this.discovery = null
    if (discovery) {
      try { await discovery.stop() } catch {}
    }
    const server = this.server
    this.server = null
    this.port = null
    if (server) {
      try { await server.stop() } catch {}
    }
  }

  async #onBeacon(beacon) {
    if (this.disposed || !this.keys || beacon.nodeId === this.nodeId) return
    const now = this.now()
    let isNew = false
    this.store.update((state) => {
      if (state.blockedNodes?.[beacon.nodeId]) return
      const existing = state.peers[beacon.nodeId]
      if (!existing) isNew = true
      const manual = Boolean(existing?.manual)
      state.peers[beacon.nodeId] = {
        ...(existing ?? {}),
        nodeId: beacon.nodeId,
        name: cleanName(beacon.name, 'DSH peer'),
        platform: beacon.platform,
        port: beacon.port,
        url: manual && existing?.url ? existing.url : beacon.url,
        manual,
        source: manual ? 'manual' : 'discovery',
        online: true,
        lastSeen: now,
        lastCheckedAt: existing?.lastCheckedAt ?? null,
        addedAt: existing?.addedAt ?? now,
      }
    })
    if (isNew) {
      // Confirm HTTP reachability without blocking the UDP receive loop.
      void this.#pingPeerById(beacon.nodeId, 2000).catch(() => {})
    }
  }

  registerPairedPeer(record) {
    const now = this.now()
    this.store.update((state) => {
      const existing = state.peers[record.nodeId]
      state.peers[record.nodeId] = {
        ...(existing ?? {}),
        nodeId: record.nodeId,
        name: cleanName(record.name, 'DSH peer'),
        platform: record.platform ?? existing?.platform ?? 'unknown',
        arch: record.arch ?? existing?.arch ?? null,
        port: record.port ?? existing?.port ?? null,
        url: record.url ?? existing?.url ?? null,
        manual: false,
        paired: true,
        source: existing?.source === 'manual' || existing?.source === 'discovery' ? existing.source : 'paired',
        online: true,
        lastSeen: now,
        lastCheckedAt: now,
        addedAt: existing?.addedAt ?? now,
        lastError: null,
      }
    })
  }

  unregisterPairedPeer(nodeId, record) {
    this.store.update((state) => {
      const peer = state.peers[nodeId]
      if (!peer) return
      if (peer.source === 'paired' && !peer.manual) delete state.peers[nodeId]
      else {
        peer.paired = false
        peer.online = false
        peer.lastError = { code: 'pair_revoked', message: 'Approval pairing was revoked locally.' }
      }
    })
  }

  async setSecret(secret) {
    await this.init()
    if (typeof secret !== 'string' || secret.length < 12) {
      throw new MeshError('weak_secret', 'The group passphrase must contain at least 12 characters.')
    }
    if (secret.length > 256) throw new MeshError('invalid_secret', 'The group passphrase is limited to 256 characters.')
    const credentials = this.#credentialService()
    if (!credentials?.modifyRecord) {
      throw new MeshError('credentials_unavailable', 'The credentials service is unavailable, so the passphrase cannot be saved. Set DSH_LAN_MESH_SECRET in the launch environment instead.')
    }
    await credentials.modifyRecord(CREDENTIAL_KEY, async () => ({ kind: 'grant', payload: { secret } }))
    await this.#reloadSecret()
    await this.#startNetwork()
    if (this.networkError) {
      throw new MeshError('network_start_failed', `Passphrase saved, but the node server could not start: ${this.networkError.message}`, { networkError: this.networkError })
    }
    return this.status()
  }

  async forgetSecret() {
    await this.init()
    const credentials = this.#credentialService()
    if (credentials?.deleteRecord) {
      await credentials.deleteRecord(CREDENTIAL_KEY)
    } else if (this.secretSource === 'credentials') {
      throw new MeshError('credentials_unavailable', 'The credentials service is unavailable; the saved passphrase could not be removed.')
    }
    await this.#reloadSecret()
    if (this.keys || (this.config.pairing && this.pairing.ready)) await this.#startNetwork()
    else await this.#stopNetwork()
    return {
      removed: true,
      secretConfigured: Boolean(this.keys),
      secretSource: this.secretSource,
      ...(this.keys ? { warning: `The ${this.config.secretEnv} environment variable still supplies a passphrase.` } : {}),
    }
  }

  #requireKeys() {
    if (!this.keys) {
      throw new MeshError('secret_not_configured', 'This node has no LAN Mesh passphrase yet. On every participating computer, call lan_mesh with action "set_secret" and the same passphrase, or launch DSH with DSH_LAN_MESH_SECRET set.')
    }
  }

  status() {
    const data = this.store.get()
    const now = this.now()
    return {
      node: {
        nodeId: data.node.id,
        name: data.node.name,
        platform: data.node.platform,
        arch: process.arch,
        version: this.version,
        protocol: 1,
        origin: this.port ? `http://${this.#advertisedHost()}:${this.port}` : null,
        listeningPort: this.port,
        workspaceRoot: this.config.workspaceRoot,
        dataDir: this.config.dataDir,
      },
      secretConfigured: Boolean(this.keys),
      secretSource: this.secretSource,
      secretEnv: this.config.secretEnv,
      network: {
        running: Boolean(this.server && this.port),
        error: this.networkError,
        host: this.config.host,
        port: this.config.port,
        actualPort: this.port,
      },
      discovery: {
        enabled: this.config.discovery,
        running: Boolean(this.discovery),
        announcePort: this.config.announcePort,
        error: this.discoveryError,
      },
      credentialsError: this.credentialsError,
      pairing: {
        enabled: this.config.pairing,
        identityReady: this.pairing.ready,
        identityError: this.pairing.identityError,
        incomingPending: [...this.pairing.incoming.values()].filter((item) => item.status === 'pending').length,
        outgoingPending: this.pairing.outgoing.size,
        pairedCount: Object.keys(data.pairedPeers ?? {}).length,
        autoPair: this.config.autoPair,
        autoPairActive: this.pairing.autoPairActive,
        accountStatus: this.pairing.account.status,
        accountLabel: anchorLabel(this.pairing.account.anchor),
      },
      peers: this.listKnownPeers(),
      counts: {
        peers: Object.keys(data.peers).length,
        tasks: Object.keys(data.tasks).length,
        projects: Object.keys(data.projects).length,
        jobs: Object.keys(data.jobs).length,
      },
    }
  }

  #advertisedHost() {
    if (this.config.host === '0.0.0.0' || this.config.host === '::') return '127.0.0.1'
    return this.config.host
  }

  #advertisedUrls() {
    if (!this.port) return []
    const urls = new Set()
    const host = this.config.host
    const lower = host.toLowerCase()
    if (!['0.0.0.0', '::', '[::]'].includes(lower)) {
      const formatted = lower.includes(':') && !lower.startsWith('[') ? `[${host}]` : host
      urls.add(`http://${formatted}:${this.port}`)
    }
    for (const item of listLanInterfaces()) urls.add(`http://${item.address}:${this.port}`)
    if (urls.size === 0) urls.add(`http://127.0.0.1:${this.port}`)
    return [...urls].slice(0, 8)
  }

  async addPeer(rawUrl) {
    await this.init()
    this.#requireKeys()
    const url = normalizePeerUrl(rawUrl)
    let info
    try {
      info = await this.#rpcUrl(url, 'info', {}, { timeoutMs: Math.min(this.config.rpcTimeoutMs, 5000) })
    } catch (error) {
      const summary = errorSummary(error)
      this.store.update((state) => {
        if (!state.manualUrls.includes(url)) state.manualUrls.push(url)
        state.manualUrls = state.manualUrls.slice(-64)
      })
      return { status: 'saved_offline', url, error: summary }
    }
    if (info?.nodeId === this.nodeId) throw new MeshError('self_peer', 'That address is this node itself.')
    const peer = this.#upsertPeerFromInfo(info, url, true)
    let mutual = false
    let mutualError = null
    try {
      const mirrored = await this.#rpcToPeer(peer, 'peers.remember', {
        nodeId: this.nodeId,
        urls: this.#advertisedUrls(),
      }, { timeoutMs: Math.min(this.config.rpcTimeoutMs, 5000) })
      mutual = mirrored?.added === true
      if (!mutual) {
        mutualError = mirrored?.blocked
          ? 'The peer has explicitly blocked this node.'
          : mirrored?.error ?? 'The peer did not accept reciprocal registration.'
      }
    } catch (error) {
      mutualError = errorSummary(error).message
    }
    return {
      status: 'online',
      peer,
      mutual,
      ...(mutual ? {} : { mutualError, reciprocalHint: 'The peer may be running an older plugin version. Update both nodes, or add this node on the peer as well.' }),
    }
  }

  async removePeer(ref) {
    await this.init()
    const value = String(ref ?? '').trim()
    if (!value) throw new MeshError('invalid_arguments', 'node (id, name, or URL) is required.')
    let removed = 0
    let normalized = null
    try { normalized = normalizePeerUrl(value) } catch {}
    this.store.update((state) => {
      if (normalized) {
        state.manualUrls = state.manualUrls.filter((url) => url !== normalized)
      }
      for (const [id, peer] of Object.entries(state.peers)) {
        const matches = id === value
          || peer.name.toLowerCase() === value.toLowerCase()
          || (normalized !== null && (peer.url === normalized || normalizeSafe(peer.url) === normalized))
        if (matches) {
          delete state.peers[id]
          state.manualUrls = state.manualUrls.filter((url) => url !== peer.url)
          if (!state.blockedNodes) state.blockedNodes = {}
          state.blockedNodes[id] = this.now()
          removed += 1
        }
      }
      if (normalized && removed === 0) {
        const before = state.manualUrls.length
        state.manualUrls = state.manualUrls.filter((url) => url !== normalized)
        removed += before - state.manualUrls.length
      }
    })
    return { removed, ref: value }
  }

  #upsertPeerFromInfo(info, url, manual = false) {
    if (!info || typeof info.nodeId !== 'string' || !/^[A-Za-z0-9_-]{6,80}$/.test(info.nodeId)) {
      throw new MeshError('invalid_peer_info', 'Peer returned an invalid node identity.')
    }
    if (info.nodeId === this.nodeId) throw new MeshError('self_peer', 'That address is this node itself.')
    const now = this.now()
    let result
    this.store.update((state) => {
      const existing = state.peers[info.nodeId]
      result = {
        ...(existing ?? {}),
        nodeId: info.nodeId,
        name: cleanName(info.name, 'DSH peer'),
        platform: typeof info.platform === 'string' ? info.platform : 'unknown',
        arch: typeof info.arch === 'string' ? info.arch : null,
        version: typeof info.version === 'string' ? info.version : null,
        url,
        port: info.port ?? existing?.port ?? null,
        manual: manual || Boolean(existing?.manual),
        source: manual || existing?.manual ? 'manual' : 'discovery',
        online: true,
        lastSeen: now,
        lastCheckedAt: now,
        addedAt: existing?.addedAt ?? now,
        lastError: null,
      }
      state.peers[info.nodeId] = result
      if (state.blockedNodes?.[info.nodeId]) delete state.blockedNodes[info.nodeId]
      if (manual && !state.manualUrls.includes(url)) {
        state.manualUrls.push(url)
        state.manualUrls = state.manualUrls.slice(-64)
      }
    })
    return summarizePeer(result, now)
  }

  #markPeerResult(nodeId, result, url) {
    const now = this.now()
    let summary = null
    this.store.update((state) => {
      const peer = state.peers[nodeId]
      if (!peer) return
      if (result.ok) {
        const info = result.info
        if (info?.nodeId && info.nodeId !== nodeId) {
          // The address now belongs to another authenticated node.
          peer.online = false
          peer.lastError = { code: 'peer_identity_changed', message: 'This address now identifies another node.' }
          return
        }
        peer.name = cleanName(info?.name ?? peer.name, 'DSH peer')
        peer.platform = info?.platform ?? peer.platform
        peer.arch = info?.arch ?? peer.arch ?? null
        peer.version = info?.version ?? peer.version ?? null
        peer.port = info?.port ?? peer.port
        peer.online = true
        peer.lastSeen = now
        peer.lastCheckedAt = now
        peer.lastError = null
      } else {
        peer.online = false
        peer.lastCheckedAt = now
        peer.lastError = result.error
      }
      summary = summarizePeer(peer, now)
    })
    return summary
  }

  async #rpcUrl(url, action, params = {}, options = {}) {
    const keys = options.keys ?? this.keys
    if (!keys) {
      throw new MeshError('authentication_unavailable', 'No paired-peer link or shared group passphrase is available for this connection. Pair the devices or set a passphrase first.')
    }
    return rpcCall({
      keys,
      selfNodeId: this.nodeId,
      url,
      action,
      params,
      timeoutMs: options.timeoutMs ?? this.config.rpcTimeoutMs,
      maxResponseBytes: options.maxResponseBytes ?? this.config.maxPayloadBytes,
    })
  }

  async #rpcToPeer(peer, action, params = {}, options = {}) {
    const pairedKeys = this.pairing.keysFor(peer.nodeId)
    return this.#rpcUrl(peer.url, action, params, { ...options, keys: pairedKeys ?? this.keys })
  }

  async #pingPeerById(nodeId, timeoutMs) {
    const peer = this.store.get().peers[nodeId]
    if (!peer) return null
    try {
      const info = await this.#rpcUrl(peer.url, 'info', {}, {
        timeoutMs: timeoutMs ?? this.config.rpcTimeoutMs,
        keys: this.pairing.keysFor(nodeId) ?? this.keys,
      })
      return this.#markPeerResult(nodeId, { ok: true, info }, peer.url)
    } catch (error) {
      return this.#markPeerResult(nodeId, { ok: false, error: errorSummary(error) }, peer.url)
    }
  }

  async refreshPeers() {
    await this.init()
    const state = this.store.get()
    const peerIds = Object.keys(state.peers)
    const mappedUrls = new Set(Object.values(state.peers).map((peer) => peer.url))
    const pendingManual = state.manualUrls.filter((url) => !mappedUrls.has(url))
    const peerJobs = peerIds.map((id) => this.#pingPeerById(id))
    const manualJobs = pendingManual.map(async (url) => {
      try {
        const info = await this.#rpcUrl(url, 'info', {}, { timeoutMs: Math.min(this.config.rpcTimeoutMs, 5000) })
        if (info?.nodeId === this.nodeId) {
          this.store.update((s) => { s.manualUrls = s.manualUrls.filter((item) => item !== url) })
          return { url, ok: false, error: { code: 'self_peer', message: 'Address is this node.' } }
        }
        const peer = this.#upsertPeerFromInfo(info, url, true)
        return { url, ok: true, peer }
      } catch (error) {
        return { url, ok: false, error: errorSummary(error) }
      }
    })
    const [peers, manual] = await Promise.all([
      Promise.allSettled(peerJobs),
      Promise.allSettled(manualJobs),
    ])
    const errors = []
    for (let i = 0; i < peers.length; i += 1) {
      if (peers[i].status === 'rejected') errors.push({ nodeId: peerIds[i], error: errorSummary(peers[i].reason) })
    }
    for (let i = 0; i < manual.length; i += 1) {
      const value = manual[i].status === 'fulfilled' ? manual[i].value : { url: pendingManual[i], ok: false, error: errorSummary(manual[i].reason) }
      if (!value.ok) errors.push({ url: value.url, error: value.error })
    }
    return { nodes: this.listKnownPeers(), errors }
  }

  listKnownPeers() {
    const now = this.now()
    const networkActive = Boolean(this.server)
    return Object.values(this.store.get().peers)
      .map((peer) => summarizePeer({ ...peer, online: Boolean(peer.online && networkActive) }, now))
      .sort((a, b) => a.name.localeCompare(b.name))
  }

  #resolvePeer(ref) {
    const value = String(ref ?? '').trim()
    if (!value) throw new MeshError('node_required', 'Specify a peer node by its name, nodeId, or URL. Run list_sessions or refresh_peers to see known nodes.')
    if (value.toLowerCase() === 'local' || value === this.nodeId) {
      throw new MeshError('remote_node_required', 'This action needs a remote peer, not the local node.')
    }
    let normalized = null
    try { normalized = normalizePeerUrl(value) } catch {}
    const peers = Object.values(this.store.get().peers)
    let matches = peers.filter((peer) => peer.nodeId === value)
    if (matches.length === 0) matches = peers.filter((peer) => peer.url === value || (normalized !== null && normalizeSafe(peer.url) === normalized))
    if (matches.length === 0) matches = peers.filter((peer) => peer.name.toLowerCase() === value.toLowerCase())
    if (matches.length === 1) return matches[0]
    if (matches.length > 1) {
      throw new MeshError('ambiguous_node', `More than one peer is named "${value}". Use a nodeId or URL.`, {
        matches: matches.map((peer) => ({ nodeId: peer.nodeId, name: peer.name, url: peer.url })),
      })
    }
    const localName = (this.nodeName ?? '').toLowerCase()
    if (value.toLowerCase() === localName) throw new MeshError('remote_node_required', 'This action needs a remote peer, not the local node.')
    throw new MeshError('peer_not_found', `No known peer matches "${value}". Run refresh_peers, or add_peer with its LAN URL such as http://192.168.1.20:47821.`, {
      knownNodes: peers.map((peer) => ({ nodeId: peer.nodeId, name: peer.name, url: peer.url })),
    })
  }

  async listNodes() {
    await this.init()
    if (this.server) await this.refreshPeers()
    return {
      local: this.status().node,
      peers: this.listKnownPeers(),
    }
  }

  async checkNetwork() {
    await this.init()
    const cfg = this.config
    if (this.keys) {
      try { await this.refreshPeers() } catch {}
    }
    const now = this.now()
    const checks = []
    const remediation = []
    const addCheck = (id, title, status, detail, data) => {
      checks.push({ id, title, status, detail, ...(data === undefined ? {} : { data }) })
    }
    const addRemediation = (id, title, steps) => {
      if (!Array.isArray(steps) || steps.length === 0) return
      if (remediation.some((item) => item.id === id)) return
      remediation.push({ id, title, steps })
    }
    const interfaces = listLanInterfaces()
    const tcpPort = this.port ?? (cfg.port === 0 ? 47821 : cfg.port)
    const udpPort = cfg.announcePort

    if (this.keys) {
      addCheck('passphrase', 'Shared group passphrase', 'pass', `Configured via ${this.secretSource}.`, { secretSource: this.secretSource })
    } else if (cfg.pairing && this.pairing.ready) {
      addCheck('passphrase', 'Shared group passphrase', 'info', 'No legacy group passphrase is set; approval pairing is available. Use the LAN Mesh panel to approve devices, or set a passphrase for the optional legacy mode.', { secretSource: null })
    } else {
      addCheck('passphrase', 'Shared group passphrase', 'fail', 'Neither approval pairing nor a group passphrase is available.', { secretSource: null })
      addRemediation('passphrase', 'Configure the shared passphrase', [
        `Recommended: launch DSH with the same ${cfg.secretEnv} value on every participating computer.`,
        'Alternatively call lan_mesh with action "set_secret"; the passphrase will appear in the tool call record, so use a dedicated non-production value and never repeat it in replies.',
      ])
    }

    if (interfaces.length > 0) {
      addCheck('lan_interface', 'LAN interface', 'pass', `Found ${interfaces.length} non-loopback IPv4 interface(s): ${interfaces.map((item) => `${item.name} ${item.address}`).join(', ')}.`, { interfaces })
    } else {
      addCheck('lan_interface', 'LAN interface', 'fail', 'No non-loopback IPv4 LAN interface was found. Connect this computer to the same LAN as its peers.', { interfaces })
      addRemediation('lan_interface', 'Connect to the LAN', ['Join a local network with a non-loopback IPv4 address, then run check_network again.'])
    }

    const account = await this.pairing.refreshAccount(true).catch(() => this.pairing.account)
    const autoPair = cfg.autoPair
    const autoData = { autoPair, accountStatus: account.status, accountLabel: anchorLabel(account.anchor) }
    if (autoPair === 'off') {
      addCheck('account_anchor', 'DeepSeek account anchor', 'info', 'Same-account auto pairing is disabled by config, so every pairing waits for a click in the panel.', autoData)
    } else if (account.status === 'ready') {
      addCheck('account_anchor', 'DeepSeek account anchor', 'pass', `Auto pairing is anchored to account ${anchorLabel(account.anchor)}. A discovered node signed into the same DeepSeek account pairs itself without a click, but only over private-network addresses.`, autoData)
    } else if (account.status === 'unavailable') {
      addCheck('account_anchor', 'DeepSeek account anchor', 'info', 'The DSH account service is not mounted in this profile, so auto pairing has nothing to anchor on. Approval pairing still works.', autoData)
    } else if (account.status === 'signed-out') {
      addCheck('account_anchor', 'DeepSeek account anchor', 'info', 'No DeepSeek account is signed in on this computer, so auto pairing stays idle. Manual approval still works.', autoData)
      addRemediation('account_anchor', 'Sign into the same DeepSeek account', [
        'Sign into the same DeepSeek account on every computer that should pair automatically, then open the LAN Mesh panel once so the profile id is read.',
        'Devices on the same account pair without a click; different accounts still need the confirmation code.',
      ])
    } else {
      addCheck('account_anchor', 'DeepSeek account anchor', 'info', `Account anchor could not be read${account.error ? `: ${account.error}` : ''}. Auto pairing stays idle until it is available; manual approval still works.`, autoData)
    }

    let loopback = null
    if (this.server && this.port) {
      const host = cfg.host.toLowerCase()
      const probeHost = host === '0.0.0.0'
        ? '127.0.0.1'
        : host === '::' || host === '[::]'
          ? '[::1]'
          : host.includes(':') && !host.startsWith('[') ? `[${cfg.host}]` : cfg.host
      const url = `http://${probeHost}:${this.port}`
      try {
        if (this.keys) {
          const info = await rpcCall({ keys: this.keys, selfNodeId: this.nodeId, url, action: 'info', params: {}, timeoutMs: Math.min(cfg.rpcTimeoutMs, 2500), maxResponseBytes: cfg.maxPayloadBytes })
          loopback = { url, ok: info?.nodeId === this.nodeId, returnedNodeId: info?.nodeId ?? null }
        } else {
          const response = await fetch(`${url}/pair/v1/identity`, { signal: AbortSignal.timeout(Math.min(cfg.rpcTimeoutMs, 2500)), redirect: 'error' })
          const info = response.ok ? await response.json() : null
          loopback = { url, ok: info?.ok === true && info?.identity?.nodeId === this.nodeId, returnedNodeId: info?.identity?.nodeId ?? null }
        }
      } catch (error) {
        loopback = { url, ok: false, error: errorSummary(error) }
      }
    }
    const loopbackHost = ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(cfg.host.toLowerCase())
    if (!this.server || !this.port) {
      addCheck('tcp_listener', 'TCP listener', 'fail', `The RPC server is not running${this.networkError ? `: ${this.networkError.message}` : '.'}`, { port: null, host: cfg.host, error: this.networkError })
      addRemediation('tcp_listener', 'Start the LAN listener', [
        `Check that port ${cfg.port} is not occupied by another process and that "host" in plugin config is valid.`,
        'Correct the problem, then restart DSH or call set_secret again.',
      ])
    } else if (loopbackHost) {
      addCheck('tcp_listener', 'TCP listener', 'fail', `The listener is bound to ${cfg.host}:${this.port}, which only accepts local loopback connections. Other computers on the LAN cannot connect.`, { host: cfg.host, port: this.port, loopback })
      addRemediation('lan_binding', 'Listen on the LAN interface', [
        'Set the plugin config field "host" to "0.0.0.0" (all interfaces) or to this computer\'s active LAN address.',
        'Reload the plugin or restart DSH, then run check_network again.',
      ])
    } else if (loopback && !loopback.ok) {
      addCheck('tcp_listener', 'TCP listener', 'fail', `The listener is bound on ${cfg.host}:${this.port}, but the local authenticated RPC self-check failed: ${loopback.error?.message ?? 'returned a different node identity'}.`, { host: cfg.host, port: this.port, loopback })
      addRemediation('tcp_listener', 'Inspect the listening service', ['Check the network error in status, restart DSH, and confirm the configured host address can be reached locally.'])
    } else {
      addCheck('tcp_listener', 'TCP listener', 'pass', `Listening on ${cfg.host}:${this.port} (TCP); the local authenticated RPC self-check passed. LAN inbound access still depends on the firewall check below and the network path.`, { host: cfg.host, port: this.port, loopback })
    }

    if (!cfg.discovery) {
      addCheck('udp_discovery', 'UDP discovery', 'warn', 'UDP broadcast discovery is disabled in plugin config; peers must be added manually with add_peer.', { enabled: false, running: false, announcePort: udpPort })
      addRemediation('udp_discovery', 'Optional: enable automatic discovery', ['Set plugin config "discovery" to true and reload DSH, or keep it disabled and add peer URLs with add_peer.'])
    } else if (this.discovery) {
      addCheck('udp_discovery', 'UDP discovery', 'pass', `The UDP discovery socket is bound on port ${udpPort}. Broadcast is sent to local IPv4 networks; inbound UDP permission depends on the firewall check below.`, { enabled: true, running: true, announcePort: udpPort, ports: interfaces.map((item) => ({ name: item.name, broadcast: item.broadcast })) })
    } else {
      addCheck('udp_discovery', 'UDP discovery', 'warn', `UDP discovery is not running${this.discoveryError ? `: ${this.discoveryError.message}` : '.'} TCP peer connections can still work if you add peers manually with add_peer.`, { enabled: true, running: false, announcePort: udpPort, error: this.discoveryError })
      addRemediation('udp_discovery', 'Free or change the UDP discovery port', [
        `Make sure UDP port ${udpPort} is available and not blocked by another process; change "announcePort" in plugin config if needed.`,
        'TCP manual peers still work with add_peer even if UDP discovery is unavailable.',
      ])
    }

    let firewallResult
    try {
      firewallResult = await this.osFirewallProbe({
        platform: this.runtimePlatform,
        tcpPort,
        udpPort,
        discovery: cfg.discovery,
        execPath: process.execPath,
      })
    } catch (error) {
      firewallResult = {
        supported: false,
        platform: this.runtimePlatform,
        status: 'info',
        tcp: 'unknown',
        udp: cfg.discovery ? 'unknown' : 'ignored',
        detail: `The firewall probe failed: ${errorSummary(error).message}`,
        remediation: [{ title: 'Verify firewall manually', steps: [`Verify inbound TCP ${tcpPort}${cfg.discovery ? ` and UDP ${udpPort}` : ''} in your OS firewall, then confirm from a peer.`] }],
      }
    }
    const firewallStatus = ['pass', 'warn', 'fail', 'info'].includes(firewallResult?.status) ? firewallResult.status : 'info'
    addCheck('os_firewall', 'OS firewall and local network permission', firewallStatus, firewallResult?.detail ?? 'Firewall state could not be determined.', firewallResult)
    for (const item of Array.isArray(firewallResult?.remediation) ? firewallResult.remediation : []) {
      addRemediation(`os_firewall:${item.title}`, item.title, item.steps)
    }

    const peerSummaries = this.listKnownPeers()
    const onlinePeers = peerSummaries.filter((peer) => peer.online)
    if (onlinePeers.length > 0) {
      addCheck('peer_reachability', 'Peer reachability', 'pass', `Authenticated RPC succeeded with ${onlinePeers.length} peer(s): ${onlinePeers.map((peer) => peer.name).join(', ')}.`, { peers: peerSummaries })
    } else if (peerSummaries.length > 0) {
      addCheck('peer_reachability', 'Peer reachability', 'warn', `${peerSummaries.length} known peer(s), but none answered the latest authenticated probe. This may be a firewall, routing, passphrase, or peer-offline problem.`, { peers: peerSummaries })
      addRemediation('peer_reachability', 'Verify cross-computer reachability', [
        'Confirm DSH is running with the same passphrase on the peer, the LAN addresses route to each other, and the peer firewall allows the configured ports.',
        'On the peer computer, run lan_mesh action "check_network"; then ping this node from it (or run add_peer/refresh_peers here) to confirm both directions.',
      ])
    } else {
      addCheck('peer_reachability', 'Peer reachability', 'info', 'No peers are known yet, so end-to-end reachability from another computer has not been verified. Passing local checks proves configuration and local listener health, not that a firewall or AP isolation permits LAN traffic.', { peers: [] })
      addRemediation('peer_reachability', 'Confirm from another computer', [
        ...(account.status === 'ready' && cfg.autoPair === 'account'
          ? [
            `Both computers are expected to share account anchor ${anchorLabel(account.anchor)}: upgrade the peer to v0.4.0 or newer, sign into the same DeepSeek account, and keep DSH running — pairing completes without a click once it listens on TCP ${tcpPort}.`,
            'If it never appears, run lan_mesh action "check_network" on that computer: "signed-out" or a different anchor label means auto pairing stays manual there.',
          ]
          : ['Sign into the same DeepSeek account on both computers (or set a shared passphrase) so they can pair automatically.']),
        'Otherwise configure the same passphrase on another computer on this LAN, run lan_mesh action "check_network" there, then use refresh_peers or add_peer here.',
        'A peer marked online is the strongest functional confirmation that the OS firewall and LAN path allow encrypted traffic.',
      ])
    }

    const counts = { pass: 0, warn: 0, fail: 0, info: 0 }
    for (const check of checks) counts[check.status] = (counts[check.status] ?? 0) + 1
    let overall = 'ready'
    if (!this.keys && !(cfg.pairing && this.pairing.ready)) overall = 'not_configured'
    else if (counts.fail > 0) overall = 'blocked'
    else if (counts.warn > 0) overall = 'warnings'
    else if (firewallStatus !== 'pass' && onlinePeers.length === 0) overall = 'warnings'
    return {
      checkedAt: now,
      overall,
      counts,
      checks,
      remediation,
      readOnly: true,
      facts: {
        platform: this.runtimePlatform,
        arch: process.arch,
        host: cfg.host,
        ports: { tcp: tcpPort, udp: udpPort },
        discoveryEnabled: cfg.discovery,
        interfaces,
        secretConfigured: Boolean(this.keys),
        secretSource: this.secretSource,
        networkError: this.networkError,
        discoveryError: this.discoveryError,
        peers: peerSummaries,
        firewall: {
          platform: firewallResult?.platform ?? this.runtimePlatform,
          status: firewallStatus,
          tcp: firewallResult?.tcp ?? 'unknown',
          udp: firewallResult?.udp ?? (cfg.discovery ? 'unknown' : 'ignored'),
          activeProfiles: firewallResult?.activeProfiles ?? [],
          localNetworkPrivacy: firewallResult?.localNetworkPrivacy ?? 'unverifiable',
          confirmedByPeerReachability: onlinePeers.length > 0,
        },
        autoPair: {
          policy: cfg.autoPair,
          enabled: this.pairing.autoPair,
          anchored: account.status === 'ready',
          accountLabel: anchorLabel(account.anchor),
          privateOnly: true,
          pausedUntil: this.autoPairPausedUntil || null,
        },
      },
    }
  }

  async gitHost(args, cwd) {
    await this.init()
    this.#checkActive()
    return this.git.host(args, cwd)
  }

  async requestPairing(ref) {
    await this.init()
    await this.pairing.refreshAccount().catch(() => {})
    return this.pairing.request(ref)
  }

  /**
   * Turn same-account auto pairing on or off at runtime. An off switch is
   * sticky for the session; an optional window restores the configured policy.
   */
  setAutoPair(enabled, minutes) {
    if (this.autoPairTimer) {
      clearTimeout(this.autoPairTimer)
      this.autoPairTimer = null
    }
    this.pairing.autoPair = Boolean(enabled)
    if (!enabled) {
      this.autoPairPausedUntil = null
    } else if (Number.isFinite(minutes) && minutes > 0) {
      const span = Math.min(Math.max(minutes, 1), 720) * 60_000
      this.autoPairPausedUntil = Date.now() + span
      this.autoPairTimer = setTimeout(() => {
        this.autoPairTimer = null
        this.autoPairPausedUntil = null
        this.pairing.autoPair = this.config.autoPair === 'account'
      }, span)
      this.autoPairTimer.unref?.()
    } else {
      this.autoPairPausedUntil = null
    }
    return {
      autoPair: this.pairing.autoPair ? 'account' : 'off',
      configured: this.config.autoPair,
      pausedUntil: this.autoPairPausedUntil,
    }
  }

  async pairingState() {
    await this.init()
    const state = await this.pairing.snapshot()
    try {
      const graph = this.ctx?.get?.('clientModules')?.graph?.()
      const entry = graph?.entries?.find((item) => item.id === 'dsh-lan-mesh')
      state.client = entry
        ? { registered: true, id: entry.id, url: entry.url, rev: entry.rev, immediately: entry.immediately ?? null }
        : { registered: false, entryCount: graph?.entries?.length ?? null }
    } catch (error) {
      state.client = { registered: false, error: errorSummary(error).message }
    }
    return state
  }

  async approvePairing(requestId) {
    await this.init()
    const record = this.pairing.approve(requestId)
    return { status: 'paired', nodeId: record.nodeId, name: record.name, platform: record.platform }
  }

  async rejectPairing(requestId) {
    await this.init()
    return this.pairing.reject(requestId)
  }

  async revokePairing(nodeId) {
    await this.init()
    return this.pairing.revoke(nodeId)
  }

  async gitClone(args, cwd) {
    await this.init()
    this.#checkActive()
    const peer = this.#resolvePeer(args.node)
    return this.git.clone(peer, args, cwd)
  }

  async gitPush(args, cwd) {
    await this.init()
    this.#checkActive()
    return this.git.push(args, cwd)
  }

  async gitPull(args, cwd) {
    await this.init()
    this.#checkActive()
    return this.git.pull(args, cwd)
  }

  async handleRpc(action, params, meta) {
    if (this.disposed) throw new MeshError('node_stopping', 'This node is shutting down.')
    switch (action) {
      case 'info':
        return this.#rpcInfo()
      case 'peers.remember':
        return this.#rpcPeersRemember(params, meta.nodeId)
      case 'sessions.list':
        return { nodeId: this.nodeId, nodeName: this.nodeName, sessions: await this.#localSessions(intOption(params.limit, 30, { min: 1, max: 100 })) }
      case 'tasks.list':
        return { nodeId: this.nodeId, tasks: Object.values(this.store.get().tasks).map(summarizeTask).sort(taskSort) }
      case 'tasks.merge':
        return this.#mergeTasks([params.task], { save: true })
      case 'jobs.list':
        return {
          nodeId: this.nodeId,
          jobs: Object.values(this.store.get().jobs)
            .filter((job) => job.runnerNodeId === this.nodeId)
            .map(summarizeJob)
            .sort(taskSort),
        }
      case 'jobs.run':
        return this.#rpcJobsRun(params, meta.nodeId)
      case 'projects.push':
        return this.#rpcProjectsPush(params, meta.nodeId)
      case 'projects.pull':
        return this.#rpcProjectsPull(params, meta.nodeId)
      case 'git.repos':
        return this.git.rpcRepos()
      case 'git.repoInfo':
        return this.git.rpcRepoInfo(params)
      case 'git.bundle':
        return this.git.rpcBundle(params)
      case 'git.pushBundle':
        return this.git.rpcPushBundle(params)
      default:
        throw new MeshError('unknown_action', `Unknown LAN Mesh RPC action: ${action}`)
    }
  }

  #rpcInfo() {
    return {
      protocol: 1,
      version: this.version,
      nodeId: this.nodeId,
      name: this.nodeName,
      platform: this.runtimePlatform,
      arch: process.arch,
      port: this.port,
      capabilities: ['sessions', 'tasks', 'jobs', 'projects'],
    }
  }

  async #rpcPeersRemember(params, callerNodeId) {
    if (params?.nodeId !== callerNodeId) {
      throw new MeshError('invalid_arguments', 'Reciprocal registration must name the authenticated calling node.')
    }
    if (this.store.get().blockedNodes?.[callerNodeId]) {
      return { added: false, blocked: true, error: 'This node was previously removed here.' }
    }
    if (!this.keys || !this.server) return { added: false, error: 'This node is not listening.' }
    const candidates = [...new Set((Array.isArray(params.urls) ? params.urls : []).filter((item) => typeof item === 'string'))].slice(0, 8)
    for (const candidate of candidates) {
      let url
      try { url = normalizePeerUrl(candidate) } catch { continue }
      try {
        const info = await this.#rpcUrl(url, 'info', {}, { timeoutMs: Math.min(this.config.rpcTimeoutMs, 2500) })
        if (info?.nodeId !== callerNodeId) continue
        if (this.store.get().blockedNodes?.[callerNodeId]) {
          return { added: false, blocked: true, error: 'This node was previously removed here.' }
        }
        const peer = this.#upsertPeerFromInfo(info, url, true)
        return { added: true, peer }
      } catch {
        // Try the caller's next advertised LAN address.
      }
    }
    return { added: false, error: 'None of the caller\'s advertised LAN addresses was reachable from this node.' }
  }

  async #localSessions(limit = 30) {
    const controller = this.ctx?.get?.('sessionController')
    const agents = this.ctx?.get?.('agents')
    const sessions = this.ctx?.get?.('sessions')
    const titles = this.ctx?.get?.('sessionTitle')
    const live = agents?.list?.() ?? []
    const liveById = new Map(live.map((agent) => [String(agent.id), agent]))
    let summaries = []
    if (controller?.list) {
      try {
        const value = await controller.list({}, AbortSignal.timeout(5000))
        summaries = Array.isArray(value?.items) ? value.items : []
      } catch {
        summaries = []
      }
    }
    const rows = []
    const seen = new Set()
    for (const summary of summaries) {
      const sessionId = String(summary.sessionId ?? '')
      if (!sessionId) continue
      seen.add(sessionId)
      const liveAgent = liveById.get(sessionId)
      const session = liveAgent?.session ?? sessions?.get?.(sessionId)
      let title
      try { title = session ? titles?.get?.(session)?.title : undefined } catch {}
      title = title || titleFromProjection(summary) || '(untitled)'
      const cwd = summary.cwd ?? session?.header?.cwd ?? null
      rows.push({
        sessionId,
        title: cleanName(title, '(untitled)', 160),
        cwd,
        workspace: cwd ? path.basename(cwd) : null,
        running: Boolean(summary.running),
        blank: Boolean(summary.blank),
        origin: summary.origin ?? null,
        updatedAt: typeof summary.updatedAt === 'number' ? summary.updatedAt : 0,
        live: liveById.has(sessionId),
        agentAvailable: summary.agentAvailable ?? liveById.has(sessionId),
      })
    }
    for (const [id, agent] of liveById) {
      if (seen.has(id)) continue
      const session = agent.session ?? sessions?.get?.(id)
      let title
      try { title = session ? titles?.get?.(session)?.title : undefined } catch {}
      let running = false
      if (controller?.state) {
        try {
          const state = await controller.state({ sessionId: id }, AbortSignal.timeout(2000))
          running = Boolean(state?.running)
        } catch {}
      }
      const cwd = session?.header?.cwd ?? null
      rows.push({
        sessionId: id,
        title: cleanName(title ?? '(untitled)', '(untitled)', 160),
        cwd,
        workspace: cwd ? path.basename(cwd) : null,
        running,
        blank: false,
        origin: session?.header?.origin ?? null,
        updatedAt: 0,
        live: true,
        agentAvailable: true,
      })
    }
    rows.sort((a, b) => Number(b.running) - Number(a.running) || b.updatedAt - a.updatedAt)
    return rows.slice(0, limit)
  }

  async listSessions(nodeRef) {
    await this.init()
    const value = typeof nodeRef === 'string' ? nodeRef.trim() : ''
    const localResult = async () => ({
      nodeId: this.nodeId,
      nodeName: this.nodeName,
      online: true,
      local: true,
      sessions: await this.#localSessions(30),
    })
    if (value.toLowerCase() === 'local') {
      return { nodes: [await localResult()], errors: [] }
    }
    if (value) {
      const peer = this.#resolvePeer(value)
      try {
        const result = await this.#rpcToPeer(peer, 'sessions.list', { limit: 30 }, { timeoutMs: Math.min(this.config.rpcTimeoutMs, 8000) })
        return { nodes: [{ ...result, online: true, local: false }], errors: [] }
      } catch (error) {
        throw new MeshError(error instanceof MeshError ? error.code : 'peer_failed', `Could not list sessions on ${peer.name}: ${errorSummary(error).message}`, { nodeId: peer.nodeId })
      }
    }
    const peers = Object.values(this.store.get().peers)
    const [local, ...remote] = await Promise.all([
      localResult(),
      ...peers.map(async (peer) => {
        try {
          const result = await this.#rpcToPeer(peer, 'sessions.list', { limit: 30 }, { timeoutMs: Math.min(this.config.rpcTimeoutMs, 8000) })
          return { ok: true, value: { ...result, nodeName: result.nodeName ?? peer.name, online: true, local: false } }
        } catch (error) {
          return { ok: false, peer, error: errorSummary(error) }
        }
      }),
    ])
    const nodes = [local]
    const errors = []
    for (const item of remote) {
      if (item.ok) nodes.push(item.value)
      else errors.push({ nodeId: item.peer.nodeId, name: item.peer.name, error: item.error })
    }
    return { nodes, errors }
  }

  async reportProgress(args) {
    await this.init()
    const now = this.now()
    let existing = null
    const requestedId = optionalString(args, 'taskId', 80)
    if (requestedId) {
      if (!/^[A-Za-z0-9_-]{4,80}$/.test(requestedId)) {
        throw new MeshError('invalid_arguments', 'taskId may contain letters, numbers, underscore, and hyphen only.')
      }
      existing = this.store.get().tasks[requestedId] ?? null
    }
    const titleInput = optionalString(args, 'title', 160)
    if (!existing && !titleInput?.trim()) throw new MeshError('invalid_arguments', 'title is required when reporting a new task.')
    const status = optionalString(args, 'status', 30) ?? existing?.status ?? 'in_progress'
    if (!TASK_STATUSES.includes(status)) throw new MeshError('invalid_arguments', `status must be one of: ${TASK_STATUSES.join(', ')}.`)
    let percent
    if (args.percent !== undefined && args.percent !== null) {
      const value = Number(args.percent)
      if (!Number.isInteger(value) || value < 0 || value > 100) throw new MeshError('invalid_arguments', 'percent must be an integer from 0 to 100.')
      percent = value
    } else {
      percent = existing?.percent ?? (status === 'done' ? 100 : status === 'in_progress' ? 10 : status === 'review' ? 90 : 0)
    }
    if (status === 'done') percent = 100
    const note = args.note === undefined ? (existing?.note ?? '') : String(args.note).slice(0, 2000)
    const id = existing?.id ?? requestedId ?? `task-${randomUUID()}`
    const task = {
      id,
      title: (titleInput ?? existing.title).trim().slice(0, 160),
      status,
      percent,
      note,
      projectId: optionalString(args, 'projectId', 80) ?? existing?.projectId ?? null,
      updatedAt: Math.max(now, existing?.updatedAt ?? 0),
      updatedByNode: this.nodeId,
      updatedByName: this.nodeName,
      revision: (existing?.revision ?? 0) + 1,
    }
    this.store.update((state) => { state.tasks[id] = task })
    const delivery = await this.#broadcastTask(task)
    return { task: summarizeTask(task), ...delivery }
  }

  async #broadcastTask(task) {
    const peers = Object.values(this.store.get().peers)
    const deliveredTo = []
    const errors = []
    await Promise.all(peers.map(async (peer) => {
      try {
        await this.#rpcToPeer(peer, 'tasks.merge', { task }, { timeoutMs: Math.min(this.config.rpcTimeoutMs, 5000) })
        deliveredTo.push({ nodeId: peer.nodeId, name: peer.name })
      } catch (error) {
        errors.push({ nodeId: peer.nodeId, name: peer.name, error: errorSummary(error) })
      }
    }))
    return { deliveredTo, deliveryErrors: errors }
  }

  #normalizeIncomingTask(task) {
    if (!task || typeof task !== 'object') return null
    const id = task.id ?? task.taskId
    if (typeof id !== 'string' || !/^[A-Za-z0-9_-]{4,80}$/.test(id)) return null
    if (typeof task.title !== 'string' || !task.title.trim()) return null
    if (!TASK_STATUSES.includes(task.status)) return null
    if (!Number.isInteger(task.percent) || task.percent < 0 || task.percent > 100) return null
    if (!Number.isSafeInteger(task.updatedAt) || task.updatedAt <= 0) return null
    const revision = Number.isInteger(task.revision) && task.revision >= 0 ? task.revision : 0
    return {
      id,
      title: task.title.trim().slice(0, 160),
      status: task.status,
      percent: task.percent,
      note: typeof task.note === 'string' ? task.note.slice(0, 2000) : '',
      projectId: typeof task.projectId === 'string' ? task.projectId.slice(0, 80) : null,
      updatedAt: task.updatedAt,
      updatedByNode: typeof task.updatedByNode === 'string' ? task.updatedByNode.slice(0, 80) : 'unknown',
      updatedByName: typeof task.updatedByName === 'string' ? task.updatedByName.slice(0, 64) : 'Unknown node',
      revision,
    }
  }

  #mergeTasks(tasks, options = {}) {
    const incoming = (Array.isArray(tasks) ? tasks : []).map((task) => this.#normalizeIncomingTask(task)).filter(Boolean)
    const changed = []
    this.store.update((state) => {
      for (const task of incoming) {
        const current = state.tasks[task.id]
        const wins = !current
          || task.updatedAt > current.updatedAt
          || (task.updatedAt === current.updatedAt && task.revision > (current.revision ?? 0))
          || (task.updatedAt === current.updatedAt && task.revision === (current.revision ?? 0) && task.updatedByNode > (current.updatedByNode ?? ''))
        if (wins) {
          state.tasks[task.id] = task
          changed.push(task.id)
        }
      }
    })
    return { applied: changed.length, changed }
  }

  async listProgress() {
    await this.init()
    const localTasks = Object.values(this.store.get().tasks).map(summarizeTask)
    const localJobs = Object.values(this.store.get().jobs).map(summarizeJob)
    const peers = Object.values(this.store.get().peers)
    const errors = []
    const remoteTasks = []
    const jobsById = new Map(localJobs.map((job) => [job.jobId, job]))
    const freshRemoteJobIds = new Set()
    const jobMirrors = []
    await Promise.all(peers.map(async (peer) => {
      const options = { timeoutMs: Math.min(this.config.rpcTimeoutMs, 6000) }
      const [taskResult, jobResult] = await Promise.allSettled([
        this.#rpcToPeer(peer, 'tasks.list', {}, options),
        this.#rpcToPeer(peer, 'jobs.list', {}, options),
      ])
      if (taskResult.status === 'fulfilled') remoteTasks.push(...(taskResult.value?.tasks ?? []))
      else errors.push({ nodeId: peer.nodeId, name: peer.name, part: 'tasks', error: errorSummary(taskResult.reason) })
      if (jobResult.status === 'fulfilled') {
        for (const job of jobResult.value?.jobs ?? []) {
          if (job && typeof job.jobId === 'string') {
            jobsById.set(job.jobId, job)
            freshRemoteJobIds.add(job.jobId)
            jobMirrors.push({ peerNodeId: peer.nodeId, job })
          }
        }
      } else {
        errors.push({ nodeId: peer.nodeId, name: peer.name, part: 'jobs', error: errorSummary(jobResult.reason) })
      }
    }))
    if (remoteTasks.length > 0) this.#mergeTasks(remoteTasks)
    if (jobMirrors.length > 0) {
      this.store.update((state) => {
        for (const { peerNodeId, job } of jobMirrors) {
          const existing = state.jobs[job.jobId]
          // Persist only mirrors of jobs this node delegated; a peer may also
          // report jobs for other origin nodes, which do not belong here.
          if (existing && existing.runnerNodeId === peerNodeId && existing.originNodeId === this.nodeId) {
            state.jobs[job.jobId] = { ...job }
          }
        }
      })
    }
    // A cached non-final mirror is not live evidence while its runner is
    // unreachable. Do not keep reporting it as "running" indefinitely.
    for (const [jobId, job] of jobsById) {
      if (job.runnerNodeId === this.nodeId) continue
      if (freshRemoteJobIds.has(jobId)) continue
      if (JOB_FINAL_STATES.has(job.state)) continue
      jobsById.set(jobId, {
        ...job,
        stale: true,
        lastKnownState: job.state,
        state: 'unknown',
        note: `Peer state unavailable; last known state was ${job.state}`,
      })
    }
    const tasks = Object.values(this.store.get().tasks).map(summarizeTask).sort(taskSort)
    const jobs = [...jobsById.values()].sort(taskSort)
    return { tasks, jobs, errors }
  }

  /** Rebuild the effective state after a mutation from one owner. */
  #deriveProjectId(originNodeId, sourceRoot, peerNodeId) {
    return sha256Hex(`${originNodeId}\0${sourceRoot}\0${peerNodeId}`).slice(0, 16)
  }

  #checkActive() {
    if (this.disposed) throw new MeshError('node_stopping', 'The LAN Mesh service is shutting down.')
  }

  async #realDirectory(cwd, requested) {
    const candidate = requested ? path.resolve(cwd, requested) : path.resolve(cwd)
    let stat
    try {
      stat = fs.statSync(candidate)
    } catch {
      throw new MeshError('source_not_found', `Source directory does not exist: ${candidate}`)
    }
    if (!stat.isDirectory()) throw new MeshError('source_not_directory', `Source path is not a directory: ${candidate}`)
    return fs.realpathSync(candidate)
  }

  async #pushProject(args, cwd) {
    const peer = this.#resolvePeer(args.node)
    const root = await this.#realDirectory(cwd, optionalString(args, 'sourceDir', 4096))
    const built = buildBundle(root, {
      maxFileBytes: this.config.maxFileBytes,
      maxArchiveBytes: this.config.maxArchiveBytes,
      maxUncompressedBytes: this.config.maxUncompressedBytes,
      maxFiles: this.config.maxFiles,
      exclude: normalizeExcludes(args.exclude),
    })
    const projectId = this.#deriveProjectId(this.nodeId, root, peer.nodeId)
    const existing = this.store.get().projects[projectId]
    if (existing?.baseline) {
      const skipped = new Set([
        ...built.skippedLarge.map((item) => item.path),
        ...built.skippedUnreadable,
      ])
      const previouslyTracked = Object.keys(existing.baseline).filter((rel) => skipped.has(rel))
      if (previouslyTracked.length > 0) {
        throw new MeshError(
          'snapshot_incomplete',
          `Refusing to sync because ${previouslyTracked.length} previously synchronized file(s) could not be read or exceed the file size limit. This would look like a deletion on the peer. Increase maxFileBytes, restore readability, or handle the file explicitly.`,
          { paths: previouslyTracked.slice(0, 20), count: previouslyTracked.length },
        )
      }
    }
    const name = safeProjectName(optionalString(args, 'projectName', 120) || existing?.name || path.basename(root))
    const payload = {
      projectId,
      name,
      title: optionalString(args, 'title', 120) || `${this.nodeName} / ${name}`,
      archiveBase64: built.archive.toString('base64'),
      onConflict: normalizeConflictPolicy(args.onConflict),
    }
    const targetDir = optionalString(args, 'targetDir', 4096)
    if (targetDir) payload.targetDir = targetDir
    const remote = await this.#rpcToPeer(peer, 'projects.push', payload, { timeoutMs: this.config.pushTimeoutMs })
    return { peer, root, built, projectId, name, remote, targetDir }
  }

  #saveOriginProject(pushed) {
    const now = this.now()
    const { peer, root, built, projectId, name, remote } = pushed
    this.store.update((state) => {
      state.projects[projectId] = {
        id: projectId,
        originNodeId: this.nodeId,
        name,
        sourcePath: root,
        targetNodeId: peer.nodeId,
        targetName: peer.name,
        targetPath: remote.targetPath,
        workspaceId: remote.workspaceId,
        baseline: manifestToBaseline(built.manifest),
        updatedAt: now,
        lastSyncAt: now,
        lastPullAt: state.projects[projectId]?.lastPullAt ?? null,
      }
    })
  }

  #pushSummary(pushed) {
    const { remote, built, projectId, name, peer, root, targetDir } = pushed
    return {
      projectId,
      name,
      nodeId: peer.nodeId,
      nodeName: peer.name,
      sourcePath: root,
      targetPath: remote.targetPath,
      workspaceId: remote.workspaceId,
      ...(targetDir ? { requestedTargetDir: targetDir } : {}),
      ...(remote.conflicts?.length ? { conflicts: remote.conflicts.slice(0, 100), conflictCount: remote.conflicts.length } : {}),
      ...(remote.overwritten?.length ? { overwritten: remote.overwritten.slice(0, 100) } : {}),
      ...(remote.backupDir ? { remoteBackupDir: remote.backupDir } : {}),
      ...(remote.stats ? { remote: remote.stats } : {}),
    }
  }

  async syncProject(args, cwd) {
    await this.init()
    this.#checkActive()
    const pushed = await this.#pushProject(args, cwd)
    if (pushed.remote.status === 'conflict') {
      const recovery = pushed.remote.workspaceId
        ? 'Stop and show the conflict paths to the user. You may inspect the peer with pull_project, or ask for confirmation before retrying with onConflict "prefer_source" (the incoming snapshot replaces the peer\'s conflicting files after backup) or "prefer_target" (the peer\'s conflicting files stay).'
        : 'Stop and show the conflict paths to the user. The target directory already contains files and no project was registered. Ask the user to choose a different targetDir, or confirm prefer_source (replace conflicting target files after backup) or prefer_target (keep conflicting target files).'
      return {
        status: 'conflict',
        message: `The remote workspace has files that conflict with this snapshot. Nothing was overwritten. ${recovery}`,
        projectId: pushed.projectId,
        nodeId: pushed.peer.nodeId,
        nodeName: pushed.peer.name,
        conflicts: (pushed.remote.conflicts ?? []).slice(0, 100),
        conflictCount: (pushed.remote.conflicts ?? []).length,
        canPullExistingProject: Boolean(pushed.remote.workspaceId),
        local: pushed.built.stats,
      }
    }
    this.#saveOriginProject(pushed)
    return {
      status: pushed.remote.status,
      projectId: pushed.projectId,
      nodeId: pushed.peer.nodeId,
      nodeName: pushed.peer.name,
      targetPath: pushed.remote.targetPath,
      workspaceId: pushed.remote.workspaceId,
      local: pushed.built.stats,
      ...(pushed.remote.appliedCount !== undefined ? { appliedCount: pushed.remote.appliedCount, removedCount: pushed.remote.removedCount } : {}),
      ...(pushed.remote.skipped?.length ? { skipped: pushed.remote.skipped.slice(0, 100) } : {}),
      ...(pushed.remote.conflicts?.length ? { conflicts: pushed.remote.conflicts.slice(0, 100) } : {}),
      ...(pushed.remote.overwritten?.length ? { overwritten: pushed.remote.overwritten.slice(0, 100) } : {}),
      ...(pushed.remote.backupDir ? { remoteBackupDir: pushed.remote.backupDir } : {}),
    }
  }

  async delegate(args, cwd) {
    await this.init()
    this.#checkActive()
    const prompt = requireString(args, 'prompt', 24000).trim()
    const pushed = await this.#pushProject(args, cwd)
    if (pushed.remote.status === 'conflict') {
      const recovery = pushed.remote.workspaceId
        ? 'Stop and show the conflict paths to the user. You may inspect the peer with pull_project, or ask for confirmation before retrying with onConflict "prefer_source" (the incoming snapshot replaces the peer\'s conflicting files after backup) or "prefer_target" (the peer\'s conflicting files stay).'
        : 'Stop and show the conflict paths to the user. The target directory already contains files and no project was registered, so pull_project cannot be used. Ask the user to choose a different targetDir, or confirm prefer_source (replace conflicting target files after backup) or prefer_target (keep conflicting target files).'
      return {
        status: 'conflict',
        message: `The project was not synchronized and no remote agent was started. ${recovery}`,
        projectId: pushed.projectId,
        nodeId: pushed.peer.nodeId,
        conflicts: (pushed.remote.conflicts ?? []).slice(0, 100),
        conflictCount: (pushed.remote.conflicts ?? []).length,
        canPullExistingProject: Boolean(pushed.remote.workspaceId),
      }
    }
    this.#saveOriginProject(pushed)
    const sessionId = optionalString(args, 'sessionId', 160)
    const jobId = randomUUID()
    const remoteResult = await this.#rpcToPeer(pushed.peer, 'jobs.run', {
      jobId,
      prompt,
      title: optionalString(args, 'taskTitle', 160) || optionalString(args, 'title', 160) || prompt.split(/\r?\n/)[0].slice(0, 80),
      projectId: pushed.projectId,
      ...(sessionId ? { sessionId } : {}),
      originName: this.nodeName,
    }, { timeoutMs: Math.max(this.config.rpcTimeoutMs, 45_000) })
    const job = remoteResult.job
    this.store.update((state) => { state.jobs[jobId] = job })
    const result = {
      status: job.state === 'failed' ? 'failed' : 'delegated',
      projectId: pushed.projectId,
      sessionId: job.sessionId,
      jobId,
      job,
      nodeId: pushed.peer.nodeId,
      nodeName: pushed.peer.name,
      targetPath: pushed.remote.targetPath,
      workspaceId: pushed.remote.workspaceId,
      sync: this.#pushSummary(pushed),
      ...(remoteResult.warning ? { warning: remoteResult.warning } : {}),
    }
    return result
  }

  async messageSession(args) {
    await this.init()
    this.#checkActive()
    const peer = this.#resolvePeer(args.node)
    const sessionId = requireString(args, 'sessionId', 160)
    const prompt = requireString(args, 'prompt', 24000).trim()
    const jobId = randomUUID()
    const remoteResult = await this.#rpcToPeer(peer, 'jobs.run', {
      jobId,
      sessionId,
      prompt,
      title: optionalString(args, 'title', 160) || prompt.split(/\r?\n/)[0].slice(0, 80),
      originName: this.nodeName,
    }, { timeoutMs: Math.max(this.config.rpcTimeoutMs, 45_000) })
    const job = remoteResult.job
    this.store.update((state) => { state.jobs[jobId] = job })
    return {
      status: job.state === 'failed' ? 'failed' : 'message_sent',
      jobId,
      sessionId: job.sessionId,
      job,
      nodeId: peer.nodeId,
      nodeName: peer.name,
      ...(remoteResult.warning ? { warning: remoteResult.warning } : {}),
    }
  }

  #findOriginProject(args, peer, cwd) {
    const explicit = optionalString(args, 'projectId', 80)
    if (explicit) {
      const project = this.store.get().projects[explicit]
      if (!project || project.originNodeId !== this.nodeId) {
        throw new MeshError('project_not_found', `No local synchronized project has id ${explicit}. Use a projectId returned by sync_project or delegate.`)
      }
      if (project.targetNodeId !== peer.nodeId) {
        throw new MeshError('project_node_mismatch', 'That projectId belongs to a different target node.')
      }
      return project
    }
    return null
  }

  async pullProject(args, cwd) {
    await this.init()
    this.#checkActive()
    let peer
    let project
    const explicit = optionalString(args, 'projectId', 80)
    if (explicit) {
      const candidate = this.store.get().projects[explicit]
      if (!candidate || candidate.originNodeId !== this.nodeId) {
        throw new MeshError('project_not_found', `No local synchronized project has id ${explicit}. Use a projectId returned by sync_project or delegate.`)
      }
      peer = args.node ? this.#resolvePeer(args.node) : this.#resolvePeer(candidate.targetNodeId)
      project = this.#findOriginProject({ projectId: explicit }, peer, cwd)
    } else {
      peer = this.#resolvePeer(args.node)
      const root = await this.#realDirectory(cwd, optionalString(args, 'sourceDir', 4096))
      const projectId = this.#deriveProjectId(this.nodeId, root, peer.nodeId)
      project = this.#findOriginProject({ projectId }, peer, cwd)
    }
    const root = project.sourcePath
    let stat
    try { stat = fs.statSync(root) } catch {}
    if (!stat?.isDirectory()) throw new MeshError('source_not_found', `The original source directory is no longer available: ${root}`)
    const remote = await this.#rpcToPeer(peer, 'projects.pull', { projectId: project.id }, {
      timeoutMs: this.config.pushTimeoutMs,
      maxResponseBytes: this.config.maxPayloadBytes,
    })
    if (typeof remote?.archiveBase64 !== 'string') throw new MeshError('invalid_peer_response', 'Peer did not return a project bundle.')
    if (remote.archiveBase64.length > Math.ceil(this.config.maxArchiveBytes * 1.4) + 1024) {
      throw new MeshError('archive_too_large', 'Peer returned an archive above this node\'s configured limit.')
    }
    const incoming = decodeBundle(Buffer.from(remote.archiveBase64, 'base64'), {
      maxUncompressedBytes: this.config.maxUncompressedBytes,
      maxFiles: this.config.maxFiles,
    })
    const policy = normalizeConflictPolicy(args.onConflict)
    const retainAbsent = new Set((Array.isArray(remote.omittedTracked) ? remote.omittedTracked : []).filter((item) => typeof item === 'string'))
    const applied = applySnapshot(root, incoming, project.baseline ?? {}, {
      onConflict: policy,
      maxUncompressedBytes: this.config.maxUncompressedBytes,
      backupParent: path.join(this.config.dataDir, 'backups', project.id),
      retainAbsent,
    })
    if (applied.status !== 'conflict') {
      this.store.update((state) => {
        const current = state.projects[project.id]
        if (current) {
          current.baseline = applied.newBaseline
          current.updatedAt = this.now()
          current.lastPullAt = this.now()
        }
      })
    }
    const conflictList = (applied.conflicts ?? []).slice(0, 100)
    const result = {
      status: applied.status,
      projectId: project.id,
      nodeId: peer.nodeId,
      nodeName: peer.name,
      localPath: root,
      remoteFileCount: incoming.manifest.length,
      appliedCount: applied.applied.length,
      removedCount: applied.removed.length,
      appliedSample: applied.applied.slice(0, 100),
      removedSample: applied.removed.slice(0, 100),
      skippedCount: applied.skipped.length,
      conflicts: conflictList,
      conflictCount: applied.conflicts.length,
      overwrittenCount: applied.overwritten.length,
      backupDir: applied.backupDir,
      ...(retainAbsent.size > 0 ? { retainedOmittedCount: retainAbsent.size } : {}),
    }
    if (applied.status === 'conflict') {
      result.message = 'Local files conflict with remote changes. Nothing was modified. Stop and show the conflict paths to the user. Only after explicit confirmation, prefer_source lets the remote snapshot replace conflicting local files (after backup), while prefer_target keeps the local files and skips those paths.'
    } else if (applied.skipped.length > 0) {
      result.message = 'Some conflicting local files were kept unchanged; other remote changes were applied.'
    }
    return result
  }

  async #rpcProjectsPush(params, originNodeId) {
    const projectId = requireString(params, 'projectId', 64)
    if (!/^[A-Za-z0-9_-]{8,64}$/.test(projectId)) throw new MeshError('invalid_arguments', 'projectId has an invalid format.')
    if (typeof params.archiveBase64 !== 'string' || params.archiveBase64.length === 0) {
      throw new MeshError('invalid_arguments', 'archiveBase64 is required.')
    }
    if (params.archiveBase64.length > Math.ceil(this.config.maxArchiveBytes * 1.4) + 1024) {
      throw new MeshError('archive_too_large', 'Incoming archive exceeds this node\'s configured limit.')
    }
    const archive = Buffer.from(params.archiveBase64, 'base64')
    if (archive.length === 0 || archive.length > this.config.maxArchiveBytes) {
      throw new MeshError('archive_too_large', 'Incoming archive is empty or exceeds this node\'s configured maxArchiveBytes.')
    }
    const incoming = decodeBundle(archive, {
      maxUncompressedBytes: this.config.maxUncompressedBytes,
      maxFiles: this.config.maxFiles,
    })
    let project = this.store.get().projects[projectId]
    if (project && project.originNodeId !== originNodeId) {
      throw new MeshError('project_forbidden', 'That project belongs to another origin node.')
    }
    const name = safeProjectName(params.name ?? project?.name ?? 'project')
    let targetPath
    if (project) {
      targetPath = project.targetPath
      if (typeof params.targetDir === 'string' && params.targetDir.trim() && comparablePath(params.targetDir) !== comparablePath(targetPath)) {
        throw new MeshError('project_target_mismatch', `Project ${projectId} is already bound to ${targetPath}. Omit targetDir to update it, or use a different projectName/source.`)
      }
    } else {
      const explicit = typeof params.targetDir === 'string' ? params.targetDir.trim() : ''
      targetPath = explicit ? path.resolve(explicit) : path.join(this.config.workspaceRoot, `${name}-${projectId.slice(0, 8)}`)
      if (explicit && !path.isAbsolute(explicit)) throw new MeshError('invalid_target_dir', 'targetDir must be an absolute path on the target computer.')
      this.#assertSafeTargetDir(targetPath)
      const collision = Object.values(this.store.get().projects).find((candidate) => candidate.id !== projectId && comparablePath(candidate.targetPath) === comparablePath(targetPath))
      if (collision) {
        throw new MeshError('target_directory_in_use', `targetDir is already bound to project ${collision.id}. Choose another targetDir.`)
      }
      let existingStat = null
      try { existingStat = fs.statSync(targetPath) } catch {}
      if (existingStat && !existingStat.isDirectory()) throw new MeshError('invalid_target_dir', `Target path exists and is not a directory: ${targetPath}`)
    }
    const baseline = project?.baseline ?? {}
    const applied = applySnapshot(targetPath, incoming, baseline, {
      onConflict: normalizeConflictPolicy(params.onConflict),
      maxUncompressedBytes: this.config.maxUncompressedBytes,
      backupParent: path.join(this.config.dataDir, 'backups', projectId),
    })
    if (applied.status === 'conflict') {
      return {
        status: 'conflict',
        projectId,
        conflicts: applied.conflicts,
        targetPath: project?.targetPath ?? targetPath,
        workspaceId: project?.workspaceId ?? null,
      }
    }
    const registry = this.ctx?.get?.('workspaceRegistry')
    if (!registry?.create) {
      throw new MeshError('workspace_unavailable', 'This DSH host does not provide workspaceRegistry; files were written but no DSH workspace could be registered.')
    }
    const title = cleanName(params.title, `${cleanName(params.originName, 'Peer', 60)} / ${name}`, 120)
    const workspace = await registry.create(targetPath, title)
    const now = this.now()
    const nextProject = {
      id: projectId,
      originNodeId,
      originName: cleanName(params.originName, 'Peer'),
      name,
      targetPath: workspaceDirectory(workspace, registry, targetPath),
      workspaceId: workspace.id,
      baseline: applied.newBaseline,
      createdAt: project?.createdAt ?? now,
      updatedAt: now,
    }
    this.store.update((state) => { state.projects[projectId] = nextProject })
    return {
      status: applied.status,
      projectId,
      name,
      targetPath: nextProject.targetPath,
      workspaceId: nextProject.workspaceId,
      fileCount: incoming.manifest.length,
      appliedCount: applied.applied.length,
      removedCount: applied.removed.length,
      skipped: applied.skipped,
      conflicts: applied.conflicts,
      overwritten: applied.overwritten,
      backupDir: applied.backupDir,
      stats: {
        fileCount: incoming.manifest.length,
        archiveBytes: archive.length,
        uncompressedBytes: incoming.manifest.reduce((sum, entry) => sum + entry.size, 0),
      },
    }
  }

  #assertSafeTargetDir(targetPath) {
    const resolved = path.resolve(targetPath)
    if (path.dirname(resolved) === resolved) throw new MeshError('invalid_target_dir', 'targetDir cannot be a filesystem root.')
    if (comparablePath(resolved) === comparablePath(os.homedir())) throw new MeshError('invalid_target_dir', 'targetDir cannot be the home directory itself.')
    for (const protectedRoot of [this.config.dataDir, this.config.dshHome]) {
      const rel = path.relative(path.resolve(protectedRoot), resolved)
      if (rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel))) {
        throw new MeshError('protected_target_dir', 'targetDir cannot be inside the DSH home or the LAN Mesh data directory. Choose a dedicated workspace directory.')
      }
    }
  }

  async #rpcProjectsPull(params, originNodeId) {
    const projectId = requireString(params, 'projectId', 64)
    const project = this.store.get().projects[projectId]
    if (!project || project.originNodeId !== originNodeId) {
      throw new MeshError('project_not_found', 'No synchronized project with that id belongs to this origin node.')
    }
    let stat
    try { stat = fs.statSync(project.targetPath) } catch {}
    if (!stat?.isDirectory()) throw new MeshError('workspace_missing', `The remote workspace directory is missing: ${project.targetPath}`)
    const built = buildBundle(project.targetPath, {
      useGit: false,
      maxFileBytes: this.config.maxFileBytes,
      maxArchiveBytes: this.config.maxArchiveBytes,
      maxUncompressedBytes: this.config.maxUncompressedBytes,
      maxFiles: this.config.maxFiles,
    })
    const present = new Set(built.manifest.map((entry) => entry.path))
    const omittedTracked = Object.keys(project.baseline ?? {}).filter((rel) => {
      if (present.has(rel)) return false
      if (hasSymlinkComponent(project.targetPath, rel)) return true
      try {
        return fs.lstatSync(safeResolve(project.targetPath, rel)).isFile()
      } catch {
        return false
      }
    })
    return {
      projectId,
      name: project.name,
      targetPath: project.targetPath,
      archiveBase64: built.archive.toString('base64'),
      omittedTracked,
      stats: built.stats,
      updatedAt: project.updatedAt,
    }
  }

  async #rpcJobsRun(params, originNodeId) {
    const jobId = requireString(params, 'jobId', 80)
    if (!/^[A-Za-z0-9_-]{8,80}$/.test(jobId)) throw new MeshError('invalid_arguments', 'jobId has an invalid format.')
    const state = this.store.get()
    const existing = state.jobs[jobId]
    if (existing && existing.runnerNodeId === this.nodeId && existing.originNodeId === originNodeId) {
      return { job: summarizeJob(existing) }
    }
    if (existing) throw new MeshError('job_id_conflict', 'That jobId is already in use.')
    const prompt = requireString(params, 'prompt', 24000).trim()
    const sessionId = optionalString(params, 'sessionId', 160)
    const projectId = optionalString(params, 'projectId', 80)
    let project = null
    if (projectId) {
      project = state.projects[projectId]
      if (!project || project.originNodeId !== originNodeId) {
        throw new MeshError('project_not_found', 'No synchronized project with that id belongs to this origin node.')
      }
    }
    const controller = this.ctx?.get?.('sessionController')
    if (!controller?.create || !controller?.prompt) {
      throw new MeshError('session_controller_unavailable', 'This DSH host does not provide sessionController, so remote agents cannot be started.')
    }
    let chosenSessionId = sessionId
    if (chosenSessionId) {
      const summary = await this.#findLocalSessionSummary(chosenSessionId)
      if (!summary) throw new MeshError('session_not_found', `Session ${chosenSessionId} was not found on ${this.nodeName}.`)
      if (project && summary.cwd && comparablePath(summary.cwd) !== comparablePath(project.targetPath)) {
        throw new MeshError('session_workspace_mismatch', `Session ${chosenSessionId} works in ${summary.cwd}, not in project workspace ${project.targetPath}. Omit sessionId to create a new session there.`)
      }
    } else {
      if (!project) throw new MeshError('invalid_arguments', 'jobs.run needs a projectId or an existing sessionId.')
      const created = await controller.create({ workspaceId: project.workspaceId })
      chosenSessionId = String(created.sessionId)
    }
    const now = this.now()
    const job = {
      id: jobId,
      title: cleanName(optionalString(params, 'title', 160) || prompt.split(/\r?\n/)[0], 'Remote task', 160),
      promptSummary: prompt.slice(0, 500),
      projectId: project?.id ?? null,
      sessionId: chosenSessionId,
      originNodeId,
      originName: cleanName(params.originName, 'Peer'),
      runnerNodeId: this.nodeId,
      runnerName: this.nodeName,
      state: 'queued',
      note: project ? 'Snapshot synchronized; preparing remote agent' : 'Preparing remote agent',
      output: '',
      createdAt: now,
      updatedAt: now,
    }
    this.store.update((data) => { data.jobs[jobId] = job })
    const composed = this.#composeRemotePrompt(job, project, prompt)
    try {
      await controller.prompt({
        requestId: randomUUID(),
        sessionId: chosenSessionId,
        mode: 'queue',
        content: [{ type: 'text', text: composed }],
        clientTimeZone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
      }, new AbortController().signal)
    } catch (error) {
      const summary = errorSummary(error)
      let failedJob = null
      this.store.update((data) => {
        const current = data.jobs[jobId]
        if (current && !JOB_FINAL_STATES.has(current.state)) {
          current.state = 'failed'
          current.note = `Prompt was not accepted: ${summary.message}`
          current.updatedAt = this.now()
          current.completedAt = this.now()
        }
        failedJob = summarizeJob(data.jobs[jobId])
      })
      return { job: failedJob, warning: summary }
    }
    let acceptedJob = null
    this.store.update((data) => {
      const current = data.jobs[jobId]
      if (current && current.state === 'queued') {
        current.state = 'running'
        current.note = 'Remote agent accepted the prompt'
        current.updatedAt = this.now()
      }
      acceptedJob = summarizeJob(current)
    })
    return { job: acceptedJob }
  }

  #composeRemotePrompt(job, project, instructions) {
    const lines = [
      '[局域网协作任务]',
      `来自节点：${job.originName} (${job.originNodeId})`,
      `任务编号：${job.id}`,
      `本机：${this.nodeName} (${this.runtimePlatform})`,
    ]
    if (project) {
      lines.push(`项目：${project.name}`)
      lines.push(`工作区：${project.targetPath}（已作为本机 DSH 工作区登记）`)
      lines.push('项目源文件已同步到该工作区。请直接在该工作区继续开发；后续源文件改动可以由发起节点拉回。')
    } else {
      lines.push('这是对既有会话的后续指示，文件没有随本条消息重新同步，请沿用该会话的工作区当前文件继续。如果发起节点随后更新了源码，它需要再次调用 delegate 并带上同一个 sessionId。')
    }
    lines.push('', '来自发起节点的指示：', instructions, '')
    lines.push('请实际推进工作并完成必要的验证，不要只给出计划。如果受到权限、工具、依赖或缺少信息阻塞，请在最终答复中明确说明阻塞点和下一步。完成时总结改动、测试结果、产物路径和未解决问题。')
    return lines.join('\n')
  }

  async #findLocalSessionSummary(sessionId) {
    const controller = this.ctx?.get?.('sessionController')
    if (controller?.list) {
      try {
        const value = await controller.list({}, AbortSignal.timeout(5000))
        const summary = (value?.items ?? []).find((item) => String(item.sessionId) === sessionId)
        if (summary) return summary
      } catch {}
    }
    const live = this.ctx?.get?.('agents')?.get?.(sessionId)
    if (live) {
      const session = live.session ?? this.ctx?.get?.('sessions')?.get?.(sessionId)
      return { sessionId, cwd: session?.header?.cwd ?? null, running: false }
    }
    return null
  }

  #onSessionEvent(session, event) {
    const sessionId = String(session?.id ?? session?.header?.id ?? '')
    if (!sessionId || !event || typeof event.type !== 'string') return
    if (!['assistant/message', 'turn/start', 'turn/end'].includes(event.type)) return
    const state = this.store.get()
    const active = Object.values(state.jobs)
      .filter((job) => job.runnerNodeId === this.nodeId && job.sessionId === sessionId && !JOB_FINAL_STATES.has(job.state))
      .sort((a, b) => b.createdAt - a.createdAt)
    const job = active[0]
    if (!job) return
    const now = this.now()
    let changed = false
    if (event.type === 'turn/start') {
      if (job.state !== 'running' || job.note === 'Remote agent accepted the prompt') {
        job.state = 'running'
        job.note = 'Remote agent is working'
        job.updatedAt = now
        changed = true
      }
    } else if (event.type === 'assistant/message') {
      const text = assistantTextFromEvent(event).trim()
      if (text) {
        job.output = text.slice(-4000)
        job.note = 'Assistant produced a response'
        job.updatedAt = now
        changed = true
      }
    } else if (event.type === 'turn/end') {
      const kind = event.data?.reason?.kind ?? 'completed'
      job.note = kind === 'completed' ? 'Turn completed' : kind === 'error' ? 'Turn failed' : `Turn ended: ${kind}`
      job.state = kind === 'completed' ? 'completed' : kind === 'error' || kind === 'blocked' ? 'failed' : 'interrupted'
      job.completedAt = now
      job.updatedAt = now
      changed = true
    }
    if (changed) this.store.save()
  }
}

function normalizeSafe(url) {
  try { return normalizePeerUrl(url) } catch { return url }
}

export { normalizeConfig, summarizePeer, normalizeSafe, wireError }
