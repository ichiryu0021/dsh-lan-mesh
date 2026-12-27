import { MeshService } from './src/meshService.js'

export const name = 'lan-mesh'
export const inject = ['tools']

const ACTIONS = [
  'status',
  'check_network',
  'set_secret',
  'forget_secret',
  'add_peer',
  'remove_peer',
  'refresh_peers',
  'list_nodes',
  'list_sessions',
  'report_progress',
  'list_progress',
  'sync_project',
  'delegate',
  'message_session',
  'pull_project',
  'git_host',
  'git_clone',
  'git_push',
  'git_pull',
  'pair_request',
  'pair_status',
]

const parameters = {
  type: 'object',
  additionalProperties: false,
  required: ['action'],
  properties: {
    action: {
      type: 'string',
      enum: ACTIONS,
      description: 'Operation to perform. status: local node, network, cached peers, pairing summary. check_network: read-only LAN diagnostics (interfaces, listener, discovery, OS firewall/local-network permissions, peer reachability); never changes firewall settings. pair_request: send a Bluetooth-style pairing request to a discovered device name/id or URL; the user on the other computer must approve it in the LAN Mesh sidebar panel (never approve pairing by tool). pair_status: read-only pairing snapshot (incoming/outgoing pending requests, paired devices, discovered devices). set_secret/forget_secret: optional legacy shared passphrase; approval pairing works without it. add_peer/remove_peer/refresh_peers/list_nodes: legacy/manual peer directory (paired devices are added automatically). list_sessions, report_progress/list_progress: sessions, tasks and job summaries. sync_project/delegate/message_session/pull_project: snapshot handoff workflow (message_session is prompt-only). git_host/git_clone/git_push/git_pull: initiator-hosted local Git branches over encrypted bundles, fast-forward only. All nodes are equal peers; use Git mode for simultaneous development.',
    },
    secret: {
      type: 'string',
      minLength: 12,
      maxLength: 256,
      description: 'Shared group passphrase for set_secret. Use the same value on every computer. Prefer configuring DSH_LAN_MESH_SECRET before launch so the passphrase does not enter chat; if set_secret is used, never repeat the passphrase in replies. It is stored as a DSH credential and never returned by tools.',
    },
    url: {
      type: 'string',
      description: 'Peer origin such as http://192.168.1.20:47821 for add_peer or remove_peer. UDP discovery normally makes this unnecessary on a flat LAN.',
    },
    node: {
      type: 'string',
      description: 'Peer selector: node name, nodeId, or URL. For list_sessions use "local" to request only this computer; omit it to aggregate all known nodes. Required for sync_project, delegate, message_session, git_clone, and for pull_project unless projectId identifies the target.',
    },
    taskId: {
      type: 'string',
      description: 'Existing shared task id to update in report_progress. Omit to create a new task.',
    },
    title: {
      type: 'string',
      description: 'Task title for report_progress, job title for delegate/message_session, or remote workspace title for sync_project.',
    },
    status: {
      type: 'string',
      enum: ['todo', 'in_progress', 'blocked', 'review', 'done'],
      description: 'Task status for report_progress. done sets percent to 100.',
    },
    percent: {
      type: 'integer',
      minimum: 0,
      maximum: 100,
      description: 'Task completion percentage for report_progress.',
    },
    note: {
      type: 'string',
      maxLength: 2000,
      description: 'Progress detail or blocker for report_progress.',
    },
    projectId: {
      type: 'string',
      description: 'Synced project id returned by sync_project or delegate. Recommended for pull_project; optional for report_progress.',
    },
    repoId: {
      type: 'string',
      description: 'Git repository id returned by git_host. Optional for git_clone when the peer hosts one repo, and for git_push/git_pull when this node has one Git workspace.',
    },
    branch: {
      type: 'string',
      description: 'Git branch for git_clone (defaults to hosted default branch), git_push (defaults to current branch), or git_pull (defaults to current branch). Use platform-specific or feature branches for parallel development.',
    },
    projectName: {
      type: 'string',
      description: 'Logical project name used for the remote folder/workspace; defaults to the source directory basename.',
    },
    sourceDir: {
      type: 'string',
      description: 'Local project directory for sync_project, delegate, pull_project, or git_host. Relative paths resolve against the calling session working directory; omitted means that working directory.',
    },
    targetDir: {
      type: 'string',
      description: 'Absolute directory: on the peer for sync_project/delegate, or locally for git_clone. Omitted uses the default workspace root. Cannot be inside DSH_HOME. A snapshot project keeps its first targetDir on later syncs.',
    },
    exclude: {
      type: 'array',
      items: { type: 'string' },
      maxItems: 100,
      description: 'Additional project-relative exclude globs for sync_project/delegate snapshots (for example "dist" or "fixtures/**"). Dependency/cache dirs and credential-like files are always excluded.',
    },
    onConflict: {
      type: 'string',
      enum: ['abort', 'prefer_source', 'prefer_target'],
      description: 'Conflict policy, named by the winner relative to the incoming snapshot. abort (default) changes nothing and returns conflicts. prefer_source applies the incoming snapshot over conflicting files on the machine receiving it, backing up overwritten files first. prefer_target keeps conflicting files on the machine receiving it and skips those paths. On sync_project/delegate the receiving machine is the peer; on pull_project it is this computer. Never choose prefer_source automatically after a conflict: show paths and obtain user confirmation first.',
    },
    sessionId: {
      type: 'string',
      description: 'Existing remote DSH session id for message_session, or an existing session in the target project workspace to resume in delegate. Omit in delegate to create a new session. message_session is prompt-only: if local source files changed, call delegate again with this same sessionId so it syncs first.',
    },
    prompt: {
      type: 'string',
      maxLength: 24000,
      description: 'Instructions for the remote agent in delegate or message_session. State the goal, constraints, expected validation, and deliverables. delegate syncs a snapshot first; message_session does not.',
    },
  },
}

const output = {
  schema: {
    type: 'object',
    additionalProperties: false,
    required: ['summary', 'data'],
    properties: {
      summary: { type: 'string' },
      data: { type: 'object', additionalProperties: true },
    },
  },
  render: (_args, value) => [{
    type: 'text',
    text: `${value.summary}\n\n${JSON.stringify(value.data, null, 2)}`,
  }],
}

async function resolveCwd(ctx, exec) {
  const workingDirectory = ctx.get?.('workingDirectory')
  if (exec?.agent && workingDirectory?.ensure) {
    try {
      return await workingDirectory.ensure(exec.agent, exec.signal)
    } catch {
      // Fall through to the recorded Session directory for read-only paths.
    }
  }
  const session = exec?.agent?.session
  if (session && workingDirectory?.get) {
    try { return workingDirectory.get(session) } catch {}
  }
  if (session?.header?.cwd) return session.header.cwd
  return process.cwd()
}

function describeStatus(status) {
  const online = status.peers.filter((peer) => peer.online).length
  const network = status.network.running
    ? `listening on ${status.configHost ?? status.network.host}:${status.network.actualPort}`
    : status.secretConfigured
      ? `not listening${status.network.error ? ` (${status.network.error.message})` : ''}`
      : 'not started until a passphrase is configured'
  const lines = [
    `LAN Mesh node "${status.node.name}" (${status.node.nodeId}) on ${status.node.platform}/${status.node.arch}.`,
    `Network: ${network}; discovery: ${status.discovery.running ? `UDP ${status.discovery.announcePort}` : 'off'}${status.discovery.error ? ` (${status.discovery.error.message})` : ''}.`,
    `Passphrase: ${status.secretConfigured ? `configured via ${status.secretSource}` : 'not configured'}.`,
    `Peers: ${online}/${status.peers.length} online. Shared tasks: ${status.counts.tasks}; synced projects: ${status.counts.projects}; jobs: ${status.counts.jobs}.`,
  ]
  if (!status.secretConfigured) {
    lines.push(status.pairing?.identityReady
      ? 'Next: open the LAN Mesh (设备配对) panel in the sidebar to request or approve pairing; a shared passphrase is optional legacy mode.'
      : 'Next: enable the LAN Mesh pairing panel or set a shared 12+ character passphrase on every computer.')
  }
  return lines.join('\n')
}

function describeNetworkCheck(result) {
  const { pass = 0, warn = 0, fail = 0, info = 0 } = result.counts ?? {}
  const lines = [`LAN readiness: ${result.overall} — ${pass} passed, ${warn} warning(s), ${fail} failed, ${info} info.`]
  for (const check of result.checks ?? []) {
    if (check.status !== 'pass') lines.push(`[${String(check.status).toUpperCase()}] ${check.title}: ${check.detail}`)
  }
  if (result.remediation?.length) lines.push(`Next steps are listed in remediation (${result.remediation.length}); this check is read-only and changes no firewall or system permission.`)
  if (result.overall === 'ready') {
    const onlinePeers = (result.facts?.peers ?? []).filter((peer) => peer.online).length
    lines.push(onlinePeers > 0
      ? 'Readiness is backed by authenticated peer reachability; heuristic firewall details remain advisory.'
      : 'All required local checks passed, but no peer has confirmed cross-computer reachability yet.')
  } else if (!result.facts?.firewall?.confirmedByPeerReachability && result.facts?.firewall?.status !== 'pass' && result.overall !== 'not_configured') {
    lines.push('Firewall/local-network access is not fully confirmed locally; confirm reachability from a peer before relying on LAN collaboration.')
  }
  return lines.join('\n')
}

function describeDelegate(result) {
  if (result.status === 'conflict') {
    return `Sync conflicted on ${result.nodeName ?? result.nodeId}; no remote agent was started and no files were changed. ${result.conflictCount} conflict(s). Stop and show the conflict paths to the user. ${result.canPullExistingProject ? 'You may inspect the peer with pull_project, or after explicit user confirmation retry with prefer_source or prefer_target.' : 'The target directory already has conflicting files and no project was registered. Ask for another targetDir, or after explicit user confirmation retry with prefer_source or prefer_target.'}`
  }
  if (result.status === 'failed') {
    return `Snapshot synced to ${result.nodeName}, but the remote prompt failed. ${result.warning?.message ?? result.job?.note ?? ''}`
  }
  const fileCount = result.sync?.remote?.fileCount ?? result.sync?.local?.fileCount ?? '?'
  return `Delegated to ${result.nodeName}: synced ${fileCount} files into ${result.targetPath}; session ${result.sessionId}; job ${result.jobId} is ${result.job?.state}. Use list_progress to follow it, message_session to continue, and pull_project ${result.projectId} to bring changes back.`
}

function describeMessage(result) {
  if (result.status === 'failed') {
    return `Message was not accepted by ${result.nodeName}: ${result.warning?.message ?? result.job?.note ?? 'unknown error'}`
  }
  return `Prompt sent to ${result.nodeName} session ${result.sessionId} (job ${result.jobId}, state ${result.job?.state}); no files were resynchronized. If local source changed, call delegate with this sessionId to sync and continue. Use list_progress to follow it.`
}

function describeSync(result) {
  if (result.status === 'conflict') {
    return `Sync conflicted on ${result.nodeName}: nothing was overwritten (${result.conflictCount} conflicts). Stop and show the conflict paths to the user. ${result.canPullExistingProject ? 'You may inspect the peer with pull_project, or after explicit user confirmation retry with prefer_source or prefer_target.' : 'The target directory already has conflicting files and no project was registered. Ask for another targetDir, or after explicit user confirmation retry with prefer_source or prefer_target.'}`
  }
  const counts = result.appliedCount !== undefined
    ? ` Applied ${result.appliedCount} change(s), removed ${result.removedCount}.`
    : ''
  return `Synced ${result.local?.fileCount ?? '?'} files to ${result.nodeName} at ${result.targetPath} (${result.status}).${counts} Workspace ${result.workspaceId}; projectId ${result.projectId}.`
}

function describePull(result) {
  const prefix = `Pull from ${result.nodeName} into ${result.localPath}: status ${result.status}. Applied ${result.appliedCount} write(s), removed ${result.removedCount}, conflicts ${result.conflictCount}, overwritten ${result.overwrittenCount}.`
  return result.message ? `${prefix} ${result.message}` : prefix
}

function describeGitHost(result) {
  return `Git repo hosted: ${result.repoId} on branch ${result.branch} at ${result.head.slice(0, 12)}. Initiator workspace: ${result.workspacePath}. ${result.worktreeDirty ? 'Warning: uncommitted changes were not hosted.' : 'Working tree is clean.'} Joining peers can run git_clone with this node and repoId.`
}

function describeGitClone(result) {
  return `Cloned ${result.repoId} from ${result.hostName} into ${result.workspacePath} on branch ${result.branch} at ${String(result.head ?? '').slice(0, 12)}. This is a local Git workspace; commit and use git_push/git_pull to exchange commits with the initiator.`
}

function describeGitPush(result) {
  const head = `Git push ${result.status}: ${result.branch} at ${String(result.tip ?? '').slice(0, 12)} to ${result.hostName} (repo ${result.repoId}).`
  const warning = result.worktreeDirty ? ' Uncommitted changes were not pushed; commit them first.' : ''
  return `${head}${warning}`
}

function describeGitPull(result) {
  const head = `Git pull ${result.status} for ${result.branch} in ${result.repoId}: local ${String(result.head ?? '').slice(0, 12)}, remote ${String(result.remoteSha ?? '').slice(0, 12)}.`
  return result.message ? `${head} ${result.message}` : head
}

function describePairing(result) {
  if (result.status === 'paired') {
    return result.message ?? `Paired with ${result.name ?? result.nodeId}.`
  }
  if (result.status === 'pending') return `Pairing request sent. Confirm code ${result.sasCode} matches on ${result.target?.name ?? 'the other computer'}; the user there must open the LAN Mesh sidebar panel and click Allow. This tool cannot approve the request.`
  const prefix = result.status ? `Pairing: ${result.status}` : (result.identityReady ? 'Pairing ready' : 'Pairing unavailable')
  const account = result.account?.status === 'ready' ? `account anchor ${result.account.label ?? 'ready'}` : `account anchor: ${result.account?.status ?? 'unknown'}`
  const auto = result.autoPair?.enabled ? (result.autoPair?.active ? 'auto pairing on (same-account nodes pair without a click)' : 'auto pairing on but idle (no account anchor yet)') : 'auto pairing off (manual approval only)'
  return `${prefix}. ${result.incoming?.length ?? 0} incoming request(s), ${result.outgoing?.length ?? 0} outgoing, ${result.paired?.length ?? 0} paired device(s). ${auto}; ${account}.`
}

async function dispatch(service, args, exec, ctx) {
  await service.init()
  switch (args.action) {
    case 'status': {
      const status = service.status()
      return { summary: describeStatus(status), data: status }
    }
    case 'check_network': {
      const result = await service.checkNetwork()
      return { summary: describeNetworkCheck(result), data: result }
    }
    case 'set_secret': {
      const status = await service.setSecret(args.secret)
      return {
        summary: `Group passphrase saved. LAN Mesh is listening on port ${status.network.actualPort}; discovery is ${status.discovery.running ? 'active' : 'inactive'}. Other computers must use the same passphrase.`,
        data: { node: status.node, network: status.network, discovery: status.discovery, secretConfigured: true, secretSource: status.secretSource, peers: status.peers, counts: status.counts },
      }
    }
    case 'forget_secret': {
      const result = await service.forgetSecret()
      return {
        summary: result.secretConfigured
          ? `Saved passphrase removed, but a passphrase is still supplied by ${result.secretSource}.`
          : 'Saved passphrase removed and LAN Mesh network stopped.',
        data: result,
      }
    }
    case 'add_peer': {
      const result = await service.addPeer(args.url)
      const mutualText = result.status === 'online'
        ? result.mutual
          ? ' This node was registered on the peer automatically, so both sides can now initiate.'
          : ` Reciprocal registration was not confirmed${result.mutualError ? `: ${result.mutualError}` : '.'} Add this node on the peer or update both nodes.`
        : ''
      return {
        summary: result.status === 'online'
          ? `Peer "${result.peer.name}" is online at ${result.peer.url} (${result.peer.nodeId}).${mutualText}`
          : `Saved ${result.url} for later attempts, but it is not reachable yet: ${result.error.message}`,
        data: result,
      }
    }
    case 'remove_peer': {
      const result = await service.removePeer(args.node || args.url)
      return { summary: result.removed > 0 ? `Removed ${result.removed} peer record(s) matching ${result.ref}.` : `No peer or saved URL matched ${result.ref}.`, data: result }
    }
    case 'refresh_peers':
    case 'list_nodes': {
      const result = args.action === 'list_nodes' ? await service.listNodes() : await service.refreshPeers()
      const nodes = result.nodes ?? (result.peers ? [result.local, ...result.peers] : [])
      const online = nodes.filter((node) => node.online !== false).length
      return { summary: `Known nodes: ${nodes.length} (${online} online).`, data: result }
    }
    case 'list_sessions': {
      const result = await service.listSessions(args.node)
      const total = result.nodes.reduce((sum, node) => sum + node.sessions.length, 0)
      const running = result.nodes.reduce((sum, node) => sum + node.sessions.filter((session) => session.running).length, 0)
      return {
        summary: `Found ${total} session(s) across ${result.nodes.length} node(s); ${running} running.${result.errors.length ? ` ${result.errors.length} node request(s) failed.` : ''}`,
        data: result,
      }
    }
    case 'report_progress': {
      const result = await service.reportProgress(args)
      return {
        summary: `Task ${result.task.taskId} "${result.task.title}" is ${result.task.status} at ${result.task.percent}%; delivered to ${result.deliveredTo.length} peer(s)${result.deliveryErrors.length ? `, ${result.deliveryErrors.length} delivery error(s)` : ''}.`,
        data: result,
      }
    }
    case 'list_progress': {
      const result = await service.listProgress()
      const activeJobs = result.jobs.filter((job) => !['completed', 'failed', 'interrupted', 'unknown'].includes(job.state)).length
      return {
        summary: `Shared progress: ${result.tasks.length} task(s), ${result.jobs.length} job(s), ${activeJobs} active.${result.errors.length ? ` ${result.errors.length} peer query error(s).` : ''}`,
        data: result,
      }
    }
    case 'sync_project': {
      const cwd = await resolveCwd(ctx, exec)
      const result = await service.syncProject(args, cwd)
      return { summary: describeSync(result), data: result }
    }
    case 'delegate': {
      const cwd = await resolveCwd(ctx, exec)
      const result = await service.delegate(args, cwd)
      return { summary: describeDelegate(result), data: result }
    }
    case 'message_session': {
      const result = await service.messageSession(args)
      return { summary: describeMessage(result), data: result }
    }
    case 'pull_project': {
      const cwd = await resolveCwd(ctx, exec)
      const result = await service.pullProject(args, cwd)
      return { summary: describePull(result), data: result }
    }
    case 'git_host': {
      const cwd = await resolveCwd(ctx, exec)
      const result = await service.gitHost(args, cwd)
      return { summary: describeGitHost(result), data: result }
    }
    case 'git_clone': {
      const cwd = await resolveCwd(ctx, exec)
      const result = await service.gitClone(args, cwd)
      return { summary: describeGitClone(result), data: result }
    }
    case 'git_push': {
      const cwd = await resolveCwd(ctx, exec)
      const result = await service.gitPush(args, cwd)
      return { summary: describeGitPush(result), data: result }
    }
    case 'git_pull': {
      const cwd = await resolveCwd(ctx, exec)
      const result = await service.gitPull(args, cwd)
      return { summary: describeGitPull(result), data: result }
    }
    case 'pair_request': {
      const result = await service.requestPairing(args.node)
      return { summary: describePairing(result), data: result }
    }
    case 'pair_status': {
      const result = await service.pairingState()
      return { summary: describePairing(result), data: result }
    }
    default:
      throw new Error(`Unsupported LAN Mesh action: ${String(args.action)}`)
  }
}

/** Create the host-only tool and its service. Exported for tests. */
export function createLanMesh(ctx, config = {}, options = {}) {
  const service = new MeshService({ ctx, config, version: options.version ?? '0.4.1' })
  const tool = {
    name: 'lan_mesh',
    description: [
      'Encrypted peer-to-peer LAN collaboration for DeepSeek Harness. All nodes are equal: the same bundle and actions let any node initiate or receive; install once on each participating DSH computer, with no master/slave or separate sender/receiver plugin.',
      'Preferred authentication is Bluetooth-style approval pairing: run pair_request (or click Request in the LAN Mesh sidebar panel) toward a discovered device; the user on that device clicks Allow in the panel. Pairing derives per-device keys and needs no shared passphrase. Never try to approve pairing via a tool or ask the user to reveal a passphrase.',
      'Same-account auto pairing (v0.3.3+): when both computers are signed into the same DeepSeek account, each node proves the shared account with an HMAC anchor tag that never transmits the account id, so pairing completes without a click over private-network addresses only. pair_status reports account.status plus autoPair state; a node that is signed out, on a different account, or reached over a non-private address still needs manual approval. Turning auto pairing on or off is a LAN Mesh panel action, not a tool action.',
      '当用户说“局域网协作”“内网互通”“把项目交给另一台电脑/Mac 构建”“查看进度”“继续指导远端会话”或“拉回改动”时使用；先用 status 或 check_network 确认。所有节点须通过 set_secret 或 DSH_LAN_MESH_SECRET 设置相同的自定义口令（至少 12 字符）。同网 UDP 自动互相发现；add_peer 手动配对会自动反向登记（0.1.2+）。',
      'Handoff flow: delegate(node, prompt, sourceDir?) syncs the working tree, registers a remote DSH workspace, creates/resumes a session and prompts its agent. Track with list_progress; message_session only sends a prompt (resync via delegate with the same sessionId); pull_project(projectId) brings remote changes back. check_network is read-only diagnostics for interfaces, listener, firewall/local-network permission and peer reachability.',
      'Simultaneous development flow uses ordinary Git with the initiator hosting a local bare repo: initiator runs git_host(sourceDir, branch?) once (repo must already have commits); peers run git_clone(node, repoId?, branch?) to create their own local workspaces. Commit locally, use git_push to send the committed branch to the initiator host and git_pull to fetch (fast-forward only; fetch-only when the branch is not current, worktree is dirty, or histories diverge). No GitHub/internet or SSH server is needed; Git bundles travel over the encrypted LAN Mesh channel and are limited by maxArchiveBytes. For diverged or non-fast-forward branches, merge/rebase locally with Git and push again.',
      'Snapshots exclude .git, dependencies/caches, symlinks, and credential-like files (.env, *.pem, ...), and use three-way conflict checks. If a result has status "conflict", stop, show paths to the user, explain prefer_source (incoming snapshot overwrites receiver after backup) vs prefer_target (receiver keeps its files), and get explicit confirmation before prefer_source. Prefer setting DSH_LAN_MESH_SECRET before launch; never repeat a passphrase in replies. Remote agents use the peer\'s model quota and permissions.',
    ].join(' '),
    parameters,
    output,
    isConcurrencySafe: () => false,
    async execute(args, exec) {
      return dispatch(service, args ?? {}, exec, ctx)
    },
  }
  return { service, tool }
}

function sendUiJson(res, status, payload) {
  if (res.writableEnded) return
  const body = Buffer.from(JSON.stringify(payload), 'utf8')
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': body.length, 'cache-control': 'no-store' })
  res.end(body)
}

async function readUiJson(req) {
  const chunks = []
  let total = 0
  for await (const chunk of req) {
    total += chunk.length
    if (total > 32 * 1024) throw new Error('Request body is too large.')
    chunks.push(chunk)
  }
  const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Expected a JSON object.')
  return parsed
}

function registerPairingUiRoutes(ctx, service) {
  const register = (webCtx) => {
    const webServer = webCtx.get?.('webServer') ?? webCtx.webServer
    if (!webServer?.register) return
    const handle = (method, path, operation) => {
      webCtx.effect(() => webServer.register({
        kind: 'exact',
        path,
        handler: async (req, res) => {
          try {
            // Resolve per request: `connection` may mount after webServer on a
            // cold start, and `requestRejection` no longer exists in DSH 0.4.
            const rejection = webCtx.get?.('connection')?.requestRejection?.(req)
            if (rejection !== undefined) {
              res.statusCode = rejection
              res.end()
              return
            }
            if (req.method !== method) {
              res.setHeader('allow', method)
              sendUiJson(res, 405, { ok: false, error: { code: 'method_not_allowed', message: `Use ${method}.` } })
              return
            }
            const body = method === 'POST' ? await readUiJson(req) : {}
            const value = await operation(body)
            sendUiJson(res, 200, { ok: true, value })
          } catch (error) {
            const code = error?.code ?? 'ui_route_error'
            const status = code === 'pair_request_not_found' || code === 'pair_not_found' ? 404 : code === 'already_paired' || code === 'pair_identity_changed' ? 409 : 400
            sendUiJson(res, status, { ok: false, error: { code: String(code), message: error instanceof Error ? error.message : String(error) } })
          }
        },
      }), `lan-mesh: ${method} ${path}`)
    }
    handle('GET', '/dsh-lan-mesh/state', async () => service.pairingState())
    handle('POST', '/dsh-lan-mesh/request', async (body) => service.requestPairing(body.node ?? body.url))
    handle('POST', '/dsh-lan-mesh/approve', async (body) => {
      if (typeof body.requestId !== 'string') throw new Error('requestId is required.')
      return service.approvePairing(body.requestId)
    })
    handle('POST', '/dsh-lan-mesh/reject', async (body) => {
      if (typeof body.requestId !== 'string') throw new Error('requestId is required.')
      return service.rejectPairing(body.requestId)
    })
    handle('POST', '/dsh-lan-mesh/revoke', async (body) => {
      if (typeof body.nodeId !== 'string') throw new Error('nodeId is required.')
      return service.revokePairing(body.nodeId)
    })
    handle('POST', '/dsh-lan-mesh/auto', async (body) => service.setAutoPair(body?.enabled !== false, body?.minutes))
  }
  // The WebServer row can mount after this plugin activates during a cold start.
  if (typeof ctx.inject === 'function') ctx.inject(['webServer'], register)
  else register(ctx)
}

/** Cordis Host plugin entry. */
export function apply(ctx, config = {}) {
  const { service, tool } = createLanMesh(ctx, config)
  const ready = service.init()
  void ready.catch(() => {})
  ctx.effect(() => {
    const disposeTool = ctx.tools.register(tool)
    return async () => {
      try { disposeTool?.() } catch {}
      await service.dispose()
    }
  })
  registerPairingUiRoutes(ctx, service)
}
