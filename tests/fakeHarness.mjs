import fs from 'node:fs'
import path from 'node:path'
import { randomUUID } from 'node:crypto'

/** Minimal in-memory stand-ins for the DSH Host services the plugin uses. */
export class FakeHarness {
  constructor(initialCwd) {
    this.credentials = new FakeCredentials()
    this.workspaceRegistry = new FakeWorkspaceRegistry()
    this.sessionController = new FakeSessionController(this)
    this.agents = new FakeAgents(this)
    this.sessions = new FakeSessions(this)
    this.sessionTitle = new FakeSessionTitle(this)
    this.workingDirectory = new FakeWorkingDirectory(initialCwd)
    this.listeners = new Map()
  }

  get(name) {
    return this[name]
  }

  /** Pretend this node is signed into a DeepSeek account, as the account service reports it. */
  signInAs(userId, deviceId) {
    this.deepseekAccount = {
      async getDeviceIdentity() {
        return { deviceId: deviceId ?? `device-${userId}`, userId, osVersion: 'test' }
      },
      async getProfile() {
        return { status: 'ready', value: { id: userId, name: 'Test User', contact: null } }
      },
    }
    return this
  }

  signOut() {
    this.deepseekAccount = null
  }

  on(event, listener) {
    if (!this.listeners.has(event)) this.listeners.set(event, new Set())
    this.listeners.get(event).add(listener)
    return () => this.listeners.get(event)?.delete(listener)
  }

  emit(event, ...args) {
    for (const listener of [...(this.listeners.get(event) ?? [])]) listener(...args)
  }

  finishTurn(sessionId, output) {
    const summary = this.sessionController.byId(sessionId)
    summary.running = false
    summary.updatedAt = Date.now()
    const session = { id: sessionId, header: { cwd: summary.cwd } }
    this.emit('session/event', session, {
      type: 'assistant/message',
      seq: 2,
      time: Date.now(),
      data: { message: { role: 'assistant', content: [{ type: 'text', text: output }] } },
    })
    this.emit('session/event', session, {
      type: 'turn/end',
      seq: 3,
      time: Date.now(),
      data: { reason: { kind: 'completed' } },
    })
  }

  failTurn(sessionId, message) {
    const summary = this.sessionController.byId(sessionId)
    summary.running = false
    const session = { id: sessionId, header: { cwd: summary.cwd } }
    this.emit('session/event', session, {
      type: 'turn/end',
      seq: 4,
      time: Date.now(),
      data: { reason: { kind: 'error', error: { message, code: 'fake', provider: 'fake', model: 'fake' } } },
    })
  }
}

class FakeCredentials {
  constructor() {
    this.records = new Map()
  }

  async readRecord(key) {
    return this.records.get(key)
  }

  async modifyRecord(key, mutate) {
    const next = await mutate(this.records.get(key))
    if (next === undefined) return undefined
    this.records.set(key, next)
    return next
  }

  async deleteRecord(key) {
    this.records.delete(key)
  }
}

class FakeWorkspaceRegistry {
  constructor() {
    this.workspaces = new Map()
    this.byPath = new Map()
    this.counter = 0
    /** DSH 0.4 shape: a workspace points at a default environment instead of holding `path`. */
    this.useEnvironments = false
    this.environments = {
      store: new Map(),
      mainDirectory: (id) => {
        if (!this.environments.store.has(id)) throw new Error(`Unknown environment ${id}`)
        return this.environments.store.get(id)
      },
    }
  }

  async create(targetPath, title) {
    fs.mkdirSync(targetPath, { recursive: true })
    const canonical = fs.realpathSync(targetPath)
    const key = process.platform === 'win32' ? canonical.toLowerCase() : canonical
    if (this.byPath.has(key)) return this.byPath.get(key)
    const number = ++this.counter
    let workspace
    if (this.useEnvironments) {
      const environmentId = `env-${number}`
      this.environments.store.set(environmentId, canonical)
      workspace = {
        id: `ws-${number}`,
        defaultEnvironmentId: environmentId,
        title: title ?? path.basename(canonical),
        sessionIds: [],
      }
    } else {
      workspace = {
        id: `ws-${number}`,
        path: canonical,
        title: title ?? path.basename(canonical),
        sessionIds: [],
      }
    }
    this.workspaces.set(workspace.id, workspace)
    this.byPath.set(key, workspace)
    return workspace
  }
}

class FakeSessionController {
  constructor(harness) {
    this.harness = harness
    this.sessions = []
    this.prompts = []
  }

  byId(sessionId) {
    return this.sessions.find((item) => item.sessionId === sessionId)
  }

  async list() {
    return { items: this.sessions.map((item) => ({ ...item })) }
  }

  async create(request) {
    let workspace = request.workspaceId ? this.harness.workspaceRegistry.workspaces.get(request.workspaceId) : null
    if (!workspace && request.cwd) {
      workspace = await this.harness.workspaceRegistry.create(request.cwd, path.basename(request.cwd))
    }
    if (!workspace) throw new Error('FakeSessionController.create needs workspaceId or cwd')
    const number = this.sessions.length + 1
    const summary = {
      sessionId: request.sessionId ?? `session-fake-${number}-${randomUUID().slice(0, 8)}`,
      title: `Remote Session ${number}`,
      cwd: workspace.path,
      running: false,
      blank: true,
      origin: undefined,
      updatedAt: Date.now(),
      agentAvailable: true,
    }
    this.sessions.push(summary)
    workspace.sessionIds.push(summary.sessionId)
    return { sessionId: summary.sessionId }
  }

  async prompt(request, signal) {
    if (signal?.aborted) throw new Error('aborted')
    const summary = this.byId(request.sessionId)
    if (!summary) throw new Error(`Unknown fake session ${request.sessionId}`)
    const text = request.content.filter((part) => part.type === 'text').map((part) => part.text).join('\n')
    if (!text.trim()) throw new Error('Empty prompt')
    summary.running = true
    summary.blank = false
    summary.updatedAt = Date.now()
    this.prompts.push({ ...request, text, at: Date.now() })
    return { accepted: true }
  }

  async state(request) {
    const summary = this.byId(request.sessionId)
    return { running: Boolean(summary?.running), active: Boolean(summary?.running), cursor: 0 }
  }
}

class FakeAgents {
  constructor(harness) {
    this.harness = harness
  }

  list() {
    return []
  }

  get() {
    return undefined
  }
}

class FakeSessions {
  constructor(harness) {
    this.harness = harness
  }

  get(sessionId) {
    const summary = this.harness.sessionController.byId(sessionId)
    if (!summary) return undefined
    return { id: sessionId, header: { cwd: summary.cwd } }
  }
}

class FakeSessionTitle {
  constructor(harness) {
    this.harness = harness
  }

  get(session) {
    const summary = this.harness.sessionController.byId(session.id)
    return summary ? { title: summary.title } : undefined
  }
}

class FakeWorkingDirectory {
  constructor(defaultDirectory) {
    this.defaultDirectory = defaultDirectory ?? process.cwd()
  }

  async ensure(agent) {
    return agent.cwd ?? this.defaultDirectory
  }

  get(session) {
    return session?.header?.cwd ?? this.defaultDirectory
  }
}
