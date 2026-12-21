import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { MeshService } from '../src/meshService.js'
import { FakeHarness } from './fakeHarness.mjs'

const PASSPHRASE = 'correct-horse-battery-staple-2026'

function tempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix))
}

async function startNode(root, name, platform, extraConfig = {}) {
  const dataDir = path.join(root, `${name}-data`)
  const harness = new FakeHarness(root)
  const service = new MeshService({
    ctx: harness,
    platform,
    config: {
      name,
      dataDir,
      workspaceRoot: path.join(root, `workspaces-${name.replaceAll(' ', '-')}`),
      discovery: false,
      pairing: false,
      host: '127.0.0.1',
      port: 0,
      rpcTimeoutMs: 5000,
      pushTimeoutMs: 15000,
      announceMs: 500,
      ...extraConfig,
    },
  })
  await service.init()
  return { harness, service, dataDir }
}

test('two LAN Mesh nodes collaborate end to end: sync, delegate, progress, follow-up, pull, conflicts', async () => {
  const root = tempDir('dsh-mesh-integration-')
  const originProject = path.join(root, 'origin-project')
  fs.mkdirSync(path.join(originProject, 'src'), { recursive: true })
  fs.mkdirSync(path.join(originProject, 'docs'), { recursive: true })
  fs.mkdirSync(path.join(originProject, 'node_modules', 'pkg'), { recursive: true })
  fs.writeFileSync(path.join(originProject, 'src', 'app.js'), 'export const build = "v1"\n')
  fs.writeFileSync(path.join(originProject, 'README.md'), 'Project readme v1\n')
  fs.writeFileSync(path.join(originProject, 'docs', 'internal.md'), 'Explicitly excluded\n')
  fs.writeFileSync(path.join(originProject, '.env'), 'TOKEN=never-transfer\n')
  fs.writeFileSync(path.join(originProject, 'private.pem'), 'never-transfer\n')
  fs.writeFileSync(path.join(originProject, 'node_modules', 'pkg', 'index.js'), 'never-transfer\n')
  const a = await startNode(root, 'Origin PC', 'win32')
  const b = await startNode(root, 'Build Mac', 'darwin')
  try {
    assert.equal(a.service.status().secretConfigured, false)
    assert.equal(a.service.status().network.running, false)
    await assert.rejects(() => a.service.addPeer(`http://127.0.0.1:${b.service.port}`), /passphrase/i)

    const statusA = await a.service.setSecret(PASSPHRASE)
    const statusB = await b.service.setSecret(PASSPHRASE)
    assert.equal(statusA.secretConfigured, true)
    assert.equal(statusA.secretSource, 'credentials')
    assert.equal(statusA.network.running, true)
    assert.equal(statusB.network.running, true)
    assert.notEqual(a.service.nodeId, b.service.nodeId)
    assert.equal(JSON.stringify(statusA).includes(PASSPHRASE), false)

    const added = await a.service.addPeer(`http://127.0.0.1:${b.service.port}`)
    assert.equal(added.status, 'online')
    assert.equal(added.peer.name, 'Build Mac')
    assert.equal(added.peer.platform, 'darwin')
    assert.equal(added.mutual, true)
    const mirroredPeers = await b.service.listNodes()
    assert.equal(mirroredPeers.peers.some((peer) => peer.nodeId === a.service.nodeId && peer.online && peer.manual), true)
    const nodes = await a.service.listNodes()
    assert.equal(nodes.peers.length, 1)
    assert.equal(nodes.peers[0].online, true)

    // Shared progress board: create on origin, update from the peer, read back.
    const createdTask = await a.service.reportProgress({
      title: 'Build macOS artifact', status: 'in_progress', percent: 20, note: 'Preparing source handoff',
    })
    assert.equal(createdTask.deliveredTo.length, 1)
    const taskId = createdTask.task.taskId
    const fromB = await b.service.listProgress()
    assert.equal(fromB.tasks.find((task) => task.taskId === taskId).note, 'Preparing source handoff')
    const blocked = await b.service.reportProgress({
      taskId, status: 'blocked', percent: 45, note: 'Waiting for signing certificate',
    })
    assert.equal(blocked.task.revision, 2)
    const backAtA = await a.service.listProgress()
    assert.equal(backAtA.tasks.find((task) => task.taskId === taskId).status, 'blocked')
    assert.equal(backAtA.tasks.find((task) => task.taskId === taskId).note, 'Waiting for signing certificate')

    // Delegate the current working tree to the "Mac" and start its agent.
    const delegated = await a.service.delegate({
      node: 'Build Mac',
      sourceDir: originProject,
      prompt: 'Build the Darwin arm64 app bundle, run the tests, and report the artifact path.',
      exclude: ['docs/**'],
      title: 'macOS build and smoke test',
    }, root)
    assert.equal(delegated.status, 'delegated')
    assert.match(delegated.projectId, /^[a-f0-9]{16}$/)
    assert.ok(delegated.targetPath.startsWith(path.join(root, 'workspaces-Build-Mac')))
    const sessionId = delegated.sessionId
    assert.ok(sessionId)
    const remotePrompts = b.harness.sessionController.prompts
    assert.equal(remotePrompts.length, 1)
    assert.equal(remotePrompts[0].sessionId, sessionId)
    assert.match(remotePrompts[0].text, /Origin PC/)
    assert.match(remotePrompts[0].text, /Build the Darwin arm64 app bundle/)
    assert.match(remotePrompts[0].text, new RegExp(delegated.jobId))
    assert.equal(b.harness.workspaceRegistry.workspaces.size, 1)
    const workspace = [...b.harness.workspaceRegistry.workspaces.values()][0]
    assert.equal(workspace.path, delegated.targetPath)
    assert.equal(remotePrompts[0].text.includes(delegated.targetPath), true)

    // Only ordinary project files crossed the network.
    assert.equal(fs.readFileSync(path.join(delegated.targetPath, 'src', 'app.js'), 'utf8'), 'export const build = "v1"\n')
    assert.equal(fs.readFileSync(path.join(delegated.targetPath, 'README.md'), 'utf8'), 'Project readme v1\n')
    assert.equal(fs.existsSync(path.join(delegated.targetPath, 'docs', 'internal.md')), false)
    assert.equal(fs.existsSync(path.join(delegated.targetPath, '.env')), false)
    assert.equal(fs.existsSync(path.join(delegated.targetPath, 'private.pem')), false)
    assert.equal(fs.existsSync(path.join(delegated.targetPath, 'node_modules')), false)

    let progress = await a.service.listProgress()
    assert.equal(progress.jobs.length, 1)
    assert.equal(progress.jobs.every((item) => typeof item.jobId === 'string' && item.jobId.length > 0), true)
    let job = progress.jobs.find((item) => item.jobId === delegated.jobId)
    assert.equal(job.state, 'running')
    assert.equal(job.runnerName, 'Build Mac')

    // The remote harness completes a turn; its job status and final output become visible to the origin.
    b.harness.finishTurn(sessionId, 'Built dist/App.app. Smoke tests: 3 passed. Output: dist/App.app')
    progress = await a.service.listProgress()
    assert.equal(progress.jobs.every((item) => typeof item.jobId === 'string' && item.jobId.length > 0), true)
    job = progress.jobs.find((item) => item.jobId === delegated.jobId)
    assert.equal(job.state, 'completed')
    assert.match(job.output, /Smoke tests: 3 passed/)
    assert.equal(job.completedAt > 0, true)
    await b.service.reportProgress({ taskId, status: 'done', note: 'Build and tests completed on Build Mac' })
    progress = await a.service.listProgress()
    assert.equal(progress.tasks.find((task) => task.taskId === taskId).status, 'done')
    assert.equal(progress.tasks.find((task) => task.taskId === taskId).percent, 100)

    // Session catalog aggregate includes both nodes and can target just one.
    const sessions = await a.service.listSessions()
    assert.equal(sessions.nodes.length, 2)
    const remoteRow = sessions.nodes.find((node) => node.nodeId === b.service.nodeId)
    assert.equal(remoteRow.sessions[0].sessionId, sessionId)
    assert.equal(remoteRow.sessions[0].title, 'Remote Session 1')
    const localOnly = await a.service.listSessions('local')
    assert.equal(localOnly.nodes.length, 1)

    // Continue the same remote agent through message_session.
    const followup = await a.service.messageSession({
      node: 'Build Mac', sessionId, prompt: 'Now run the smoke test once more and report.', title: 'Repeat smoke test',
    })
    assert.equal(followup.status, 'message_sent')
    assert.equal(b.harness.sessionController.prompts.length, 2)
    assert.match(b.harness.sessionController.prompts[1].text, /Now run the smoke test once more/)
    progress = await a.service.listProgress()
    assert.equal(progress.jobs.find((item) => item.jobId === followup.jobId).state, 'running')
    b.harness.finishTurn(sessionId, 'Repeated smoke test: passed')
    progress = await a.service.listProgress()
    assert.equal(progress.jobs.find((item) => item.jobId === followup.jobId).state, 'completed')

    // Remote agent edits, adds a build artifact, and creates another file.
    fs.writeFileSync(path.join(delegated.targetPath, 'src', 'app.js'), 'export const build = "v2-remote"\n')
    fs.mkdirSync(path.join(delegated.targetPath, 'dist'), { recursive: true })
    fs.writeFileSync(path.join(delegated.targetPath, 'dist', 'app.txt'), 'darwin-arm64-artifact\n')
    // Origin independently adds an unrelated new local file; pull must preserve it.
    fs.writeFileSync(path.join(originProject, 'src', 'local-only.js'), 'export const localOnly = true\n')
    const pulled = await a.service.pullProject({ projectId: delegated.projectId }, root)
    assert.equal(pulled.status, 'applied')
    assert.equal(fs.readFileSync(path.join(originProject, 'src', 'app.js'), 'utf8'), 'export const build = "v2-remote"\n')
    assert.equal(fs.readFileSync(path.join(originProject, 'dist', 'app.txt'), 'utf8'), 'darwin-arm64-artifact\n')
    assert.equal(fs.readFileSync(path.join(originProject, 'src', 'local-only.js'), 'utf8'), 'export const localOnly = true\n')

    // Both sides modify the same file: abort must not write or delete anything.
    fs.writeFileSync(path.join(delegated.targetPath, 'src', 'app.js'), 'remote conflicting edit\n')
    fs.writeFileSync(path.join(originProject, 'src', 'app.js'), 'local conflicting edit\n')
    const conflicted = await a.service.pullProject({ projectId: delegated.projectId, onConflict: 'abort' }, root)
    assert.equal(conflicted.status, 'conflict')
    assert.equal(conflicted.conflictCount, 1)
    assert.equal(conflicted.conflicts[0].path, 'src/app.js')
    assert.equal(fs.readFileSync(path.join(originProject, 'src', 'app.js'), 'utf8'), 'local conflicting edit\n')

    const preferredTarget = await a.service.pullProject({ projectId: delegated.projectId, onConflict: 'prefer_target' }, root)
    assert.equal(preferredTarget.status, 'conflict')
    assert.equal(fs.readFileSync(path.join(originProject, 'src', 'app.js'), 'utf8'), 'local conflicting edit\n')

    // Explicit source preference applies the incoming remote snapshot and keeps a backup of the overwritten local file.
    const overwritten = await a.service.pullProject({ projectId: delegated.projectId, onConflict: 'prefer_source' }, root)
    assert.equal(overwritten.status, 'applied')
    assert.equal(fs.readFileSync(path.join(originProject, 'src', 'app.js'), 'utf8'), 'remote conflicting edit\n')
    assert.ok(overwritten.backupDir)
    assert.equal(fs.readFileSync(path.join(overwritten.backupDir, 'src', 'app.js'), 'utf8'), 'local conflicting edit\n')

    // Push-side conflict: remote changed README, origin independently changed README.
    fs.writeFileSync(path.join(delegated.targetPath, 'README.md'), 'Remote readme edit\n')
    fs.writeFileSync(path.join(originProject, 'README.md'), 'Origin readme edit\n')
    const pushConflict = await a.service.syncProject({
      node: 'Build Mac', sourceDir: originProject, exclude: ['docs/**'], onConflict: 'abort',
    }, root)
    assert.equal(pushConflict.status, 'conflict')
    assert.equal(pushConflict.conflicts[0].path, 'README.md')
    assert.equal(fs.readFileSync(path.join(delegated.targetPath, 'README.md'), 'utf8'), 'Remote readme edit\n')

    const pushOverwrite = await a.service.syncProject({
      node: 'Build Mac', sourceDir: originProject, exclude: ['docs/**'], onConflict: 'prefer_source',
    }, root)
    assert.equal(pushOverwrite.status, 'applied')
    assert.equal(fs.readFileSync(path.join(delegated.targetPath, 'README.md'), 'utf8'), 'Origin readme edit\n')
    assert.ok(pushOverwrite.remoteBackupDir)
    assert.equal(fs.readFileSync(path.join(pushOverwrite.remoteBackupDir, 'README.md'), 'utf8'), 'Remote readme edit\n')

    // A remote deletion of a tracked build artifact is pulled back as a deletion because
    // the origin still matches the synchronized baseline for that path.
    assert.equal(fs.existsSync(path.join(originProject, 'dist', 'app.txt')), true)
    fs.unlinkSync(path.join(delegated.targetPath, 'dist', 'app.txt'))
    const deletionPull = await a.service.pullProject({ projectId: delegated.projectId }, root)
    assert.equal(deletionPull.status, 'applied')
    assert.equal(deletionPull.removedCount, 1)
    assert.equal(fs.existsSync(path.join(originProject, 'dist', 'app.txt')), false)

    // Offline mirrors must not keep claiming "running". Final states observed
    // while connected remain historical facts; an in-flight mirror becomes unknown.
    const pendingOffline = await a.service.messageSession({
      node: 'Build Mac', sessionId, prompt: 'This turn will not finish before the peer goes offline.',
    })
    await b.service.dispose()
    const offlineProgress = await a.service.listProgress()
    const delegatedOffline = offlineProgress.jobs.find((item) => item.jobId === delegated.jobId)
    const followupOffline = offlineProgress.jobs.find((item) => item.jobId === followup.jobId)
    const pending = offlineProgress.jobs.find((item) => item.jobId === pendingOffline.jobId)
    assert.equal(delegatedOffline.state, 'completed')
    assert.equal(followupOffline.state, 'completed')
    assert.equal(pending.state, 'unknown')
    assert.equal(pending.stale, true)
    assert.equal(pending.lastKnownState, 'running')
    assert.equal(offlineProgress.errors.some((item) => item.part === 'jobs'), true)

    await a.service.forgetSecret()
    const afterForget = a.service.status()
    assert.equal(afterForget.network.running, false)
    assert.equal(afterForget.peers[0].online, false)
    const checkAfterForget = await a.service.checkNetwork()
    assert.equal(checkAfterForget.checks.find((check) => check.id === 'peer_reachability').status, 'warn')
  } finally {
    await a.service.dispose()
    await b.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('both nodes are equal peers: the second node can initiate delegation back to the first and pull changes', async () => {
  const root = tempDir('dsh-mesh-reverse-')
  const peerBProject = path.join(root, 'peer-b-project')
  fs.mkdirSync(peerBProject, { recursive: true })
  fs.writeFileSync(path.join(peerBProject, 'from-peer-b.txt'), 'originated on Peer B\n')
  const a = await startNode(root, 'Peer A', 'win32')
  const b = await startNode(root, 'Peer B', 'darwin')
  try {
    await a.service.setSecret(PASSPHRASE)
    await b.service.setSecret(PASSPHRASE)
    // Only Peer B adds the URL. Reciprocal registration should let Peer A call back without a second add_peer.
    const paired = await b.service.addPeer(`http://127.0.0.1:${a.service.port}`)
    assert.equal(paired.status, 'online')
    assert.equal(paired.mutual, true)
    const nodesAtA = await a.service.listNodes()
    assert.equal(nodesAtA.peers.some((peer) => peer.nodeId === b.service.nodeId && peer.online && peer.manual), true)

    const delegated = await b.service.delegate({
      node: 'Peer A',
      sourceDir: peerBProject,
      prompt: 'Read from-peer-b.txt and create reverse-ack.txt with REVERSE_OK.',
      title: 'Reverse delegation test',
    }, root)
    assert.equal(delegated.status, 'delegated')
    assert.ok(delegated.targetPath.startsWith(path.join(root, 'workspaces-Peer-A')))
    assert.equal(a.harness.sessionController.prompts.length, 1)
    assert.match(a.harness.sessionController.prompts[0].text, /originated on Peer B|Read from-peer-b\.txt/)
    assert.equal(fs.readFileSync(path.join(delegated.targetPath, 'from-peer-b.txt'), 'utf8'), 'originated on Peer B\n')

    let progress = await b.service.listProgress()
    assert.equal(progress.jobs.find((job) => job.jobId === delegated.jobId).state, 'running')
    a.harness.finishTurn(delegated.sessionId, 'Created reverse-ack.txt with REVERSE_OK.')
    progress = await b.service.listProgress()
    assert.equal(progress.jobs.find((job) => job.jobId === delegated.jobId).state, 'completed')
    assert.match(progress.jobs.find((job) => job.jobId === delegated.jobId).output, /REVERSE_OK/)

    fs.writeFileSync(path.join(delegated.targetPath, 'reverse-ack.txt'), 'REVERSE_OK\n')
    const pulled = await b.service.pullProject({ projectId: delegated.projectId }, root)
    assert.equal(pulled.status, 'applied')
    assert.equal(fs.readFileSync(path.join(peerBProject, 'reverse-ack.txt'), 'utf8'), 'REVERSE_OK\n')
  } finally {
    await a.service.dispose()
    await b.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('a mismatched passphrase is rejected and creates no peer', async () => {
  const root = tempDir('dsh-mesh-auth-')
  const a = await startNode(root, 'Node A', 'linux')
  const b = await startNode(root, 'Node B', 'linux')
  try {
    await a.service.setSecret('passphrase-alpha-long')
    await b.service.setSecret('passphrase-beta-long-different')
    const result = await a.service.addPeer(`http://127.0.0.1:${b.service.port}`)
    assert.equal(result.status, 'saved_offline')
    assert.equal(result.error.code, 'unauthorized')
    assert.equal(a.service.status().peers.length, 0)
    assert.equal(a.service.status().counts.peers, 0)
  } finally {
    await a.service.dispose()
    await b.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('secret rotation, forgetting, and persistence keep the network state consistent', async () => {
  const root = tempDir('dsh-mesh-secret-')
  const node = await startNode(root, 'Persistent Node', 'win32')
  const firstId = node.service.nodeId
  try {
    await node.service.setSecret('first-passphrase-long')
    assert.equal(node.service.status().network.running, true)
    const oldPort = node.service.port
    await node.service.forgetSecret()
    assert.equal(node.service.status().secretConfigured, false)
    assert.equal(node.service.status().network.running, false)
    assert.equal(node.harness.credentials.records.has('dsh-lan-mesh/group'), false)
    await node.service.dispose()

    // New service over the same data directory recovers the stable node identity.
    const secondHarness = new FakeHarness(root)
    const second = new MeshService({
      ctx: secondHarness,
      platform: 'win32',
      config: {
        name: 'Persistent Node', dataDir: node.dataDir, workspaceRoot: path.join(root, 'workspaces-second'),
        discovery: false, host: '127.0.0.1', port: 0,
      },
    })
    await second.init()
    assert.equal(second.nodeId, firstId)
    assert.equal(second.status().secretConfigured, false)
    await second.setSecret('second-passphrase-long')
    assert.equal(second.status().network.running, true)
    assert.notEqual(second.port, 0)
    assert.equal(typeof oldPort, 'number')
    await second.dispose()
  } finally {
    await node.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('a tracked file that grows beyond maxFileBytes is refused instead of looking like a remote deletion', async () => {
  const root = tempDir('dsh-mesh-incomplete-')
  const project = path.join(root, 'asset-project')
  fs.mkdirSync(project, { recursive: true })
  fs.writeFileSync(path.join(project, 'asset.bin'), 'small-v1\n')
  const a = await startNode(root, 'Small Limit A', 'win32', { maxFileBytes: 1024 })
  const b = await startNode(root, 'Small Limit B', 'darwin', { maxFileBytes: 1024 })
  try {
    await a.service.setSecret(PASSPHRASE)
    await b.service.setSecret(PASSPHRASE)
    await a.service.addPeer(`http://127.0.0.1:${b.service.port}`)
    const first = await a.service.syncProject({ node: 'Small Limit B', sourceDir: project }, root)
    assert.equal(first.status, 'applied')
    const remoteFile = path.join(first.targetPath, 'asset.bin')
    assert.equal(fs.readFileSync(remoteFile, 'utf8'), 'small-v1\n')
    fs.writeFileSync(path.join(project, 'asset.bin'), 'x'.repeat(3000))
    await assert.rejects(
      () => a.service.syncProject({ node: 'Small Limit B', sourceDir: project }, root),
      (error) => error.code === 'snapshot_incomplete' && error.details.paths.includes('asset.bin'),
    )
    assert.equal(fs.readFileSync(remoteFile, 'utf8'), 'small-v1\n')
  } finally {
    await a.service.dispose()
    await b.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('a first-sync conflict in an occupied targetDir is not advertised as pullable and can be explicitly reconciled', async () => {
  const root = tempDir('dsh-mesh-occupied-')
  const project = path.join(root, 'origin-project')
  const targetDir = path.join(root, 'occupied-target')
  fs.mkdirSync(project, { recursive: true })
  fs.mkdirSync(targetDir, { recursive: true })
  fs.writeFileSync(path.join(project, 'app.js'), 'from origin\n')
  fs.writeFileSync(path.join(targetDir, 'app.js'), 'already on peer\n')
  const a = await startNode(root, 'Occupied Origin', 'win32')
  const b = await startNode(root, 'Occupied Peer', 'darwin')
  try {
    await a.service.setSecret(PASSPHRASE)
    await b.service.setSecret(PASSPHRASE)
    await a.service.addPeer(`http://127.0.0.1:${b.service.port}`)
    const conflict = await a.service.syncProject({ node: 'Occupied Peer', sourceDir: project, targetDir }, root)
    assert.equal(conflict.status, 'conflict')
    assert.equal(conflict.canPullExistingProject, false)
    assert.equal(conflict.workspaceId, undefined)
    assert.equal(b.service.store.get().projects[conflict.projectId], undefined)
    assert.equal(fs.readFileSync(path.join(targetDir, 'app.js'), 'utf8'), 'already on peer\n')
    await assert.rejects(
      () => a.service.pullProject({ projectId: conflict.projectId }, root),
      (error) => error.code === 'project_not_found',
    )

    const reconciled = await a.service.syncProject({ node: 'Occupied Peer', sourceDir: project, targetDir, onConflict: 'prefer_source' }, root)
    assert.equal(reconciled.status, 'applied')
    assert.equal(fs.readFileSync(path.join(targetDir, 'app.js'), 'utf8'), 'from origin\n')
    assert.equal(fs.readFileSync(path.join(reconciled.remoteBackupDir, 'app.js'), 'utf8'), 'already on peer\n')
    assert.ok(reconciled.workspaceId)
  } finally {
    await a.service.dispose()
    await b.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})
