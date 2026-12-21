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
]

const parameters = {
  type: 'object',
  additionalProperties: false,
  required: ['action'],
  properties: {
    action: {
      type: 'string',
      enum: ACTIONS,
      description: 'Operation to perform. status: local node, network, and cached peers. check_network: read-only LAN permission diagnostics — passphrase, LAN interfaces, TCP listener with authenticated loopback self-check, UDP discovery, OS firewall/app rules (Windows firewall snapshot, macOS Local Network guidance, basic Linux ufw/firewalld), peer reachability, and remediation commands; never changes firewall settings or requests elevation. set_secret: save a user-chosen shared group passphrase and start listening. forget_secret: remove the saved passphrase. add_peer: verify and remember a peer URL, then automatically register this node on the peer so one-sided manual pairing enables both directions (the peer must run 0.1.2+; UDP-discovered peers are already reciprocal). remove_peer: forget a peer (discovery will not re-add it until an explicit add_peer). refresh_peers/list_nodes: ping known nodes. list_sessions: inspect local/remote DSH sessions. report_progress: create or update a shared task. list_progress: aggregate tasks and remote agent jobs. sync_project: copy the current project snapshot to a peer workspace without starting an agent. delegate: sync, create/resume a session on the peer, and prompt its agent. message_session: send a follow-up prompt only to an existing peer session; it does NOT resync files. pull_project: bring peer workspace changes back with conflict protection.',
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
      description: 'Peer selector: node name, nodeId, or URL. For list_sessions use "local" to request only this computer; omit it to aggregate all known nodes. Required for sync_project, delegate, message_session, and for pull_project unless projectId identifies the target.',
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
    projectName: {
      type: 'string',
      description: 'Logical project name used for the remote folder/workspace; defaults to the source directory basename.',
    },
    sourceDir: {
      type: 'string',
      description: 'Local project directory for sync_project, delegate, or pull_project. Relative paths resolve against the calling session working directory; omitted means that working directory.',
    },
    targetDir: {
      type: 'string',
      description: 'Absolute workspace directory on the peer for sync_project/delegate; omitted uses <remote home>/DSH-Mesh/<project>-<id>. Cannot be inside DSH_HOME. A project keeps its first targetDir on later syncs.',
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
  if (!status.secretConfigured) lines.push('Next: call lan_mesh action "set_secret" with a shared 12+ character passphrase on every computer.')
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
    default:
      throw new Error(`Unsupported LAN Mesh action: ${String(args.action)}`)
  }
}

/** Create the host-only tool and its service. Exported for tests. */
export function createLanMesh(ctx, config = {}, options = {}) {
  const service = new MeshService({ ctx, config, version: options.version ?? '0.1.2' })
  const tool = {
    name: 'lan_mesh',
    description: [
      'Encrypted peer-to-peer LAN collaboration for DeepSeek Harness. All nodes are equal: the same bundle and actions let any node initiate or receive; install once on each participating DSH computer, with no master/slave or separate sender/receiver plugin.',
      '当用户说“局域网协作”“内网互通”“把项目交给另一台电脑/Mac 构建”“查看进度”“继续指导远端会话”或“拉回改动”时使用；先用 status 或 check_network 确认。所有节点须通过 set_secret 或 DSH_LAN_MESH_SECRET 设置相同的自定义口令（至少 12 字符）。同网 UDP 自动互相发现；add_peer 手动配对会自动反向登记（0.1.2+）。',
      'Handoff flow: delegate(node, prompt, sourceDir?) syncs the working tree, registers a remote DSH workspace, creates/resumes a session and prompts its agent. Track with list_progress; message_session only sends a prompt (resync via delegate with the same sessionId); pull_project(projectId) brings remote changes back. check_network is read-only diagnostics for interfaces, listener, firewall/local-network permission and peer reachability.',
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
}
