import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { MeshService, workspaceDirectory } from '../src/meshService.js'
import { FakeHarness } from './fakeHarness.mjs'

const PASSPHRASE = 'correct-horse-battery-staple-2026'

function tempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix))
}

async function startNode(root, name, platform, configureHarness) {
  const harness = new FakeHarness(root)
  configureHarness?.(harness)
  const service = new MeshService({
    ctx: harness,
    platform,
    config: {
      name,
      dataDir: path.join(root, `${name}-data`),
      workspaceRoot: path.join(root, `workspaces-${name}`),
      discovery: false,
      pairing: false,
      host: '127.0.0.1',
      port: 0,
      rpcTimeoutMs: 5000,
      pushTimeoutMs: 15000,
    },
  })
  await service.init()
  return { harness, service }
}

test('workspaceDirectory reads the DSH 0.4 environment store and keeps the legacy path fallback', () => {
  const registry = { environments: { mainDirectory: (id) => { assert.equal(id, 'env-7'); return '/mesh/project' } } }
  // DSH 0.4: Workspace.path is gone; the main directory comes from its default environment.
  const modern = { id: 'ws-1', defaultEnvironmentId: 'env-7', title: 'project' }
  assert.equal('path' in modern, false)
  assert.equal(workspaceDirectory(modern, registry, 'fallback'), '/mesh/project')
  // DSH 0.3: the legacy Workspace.path is still honoured.
  assert.equal(workspaceDirectory({ id: 'ws-1', path: '/legacy/path', title: 'project' }, {}, 'fallback'), '/legacy/path')
  // Missing or broken environment metadata never breaks registration: fall back to the target directory.
  assert.equal(workspaceDirectory({ id: 'ws-1', defaultEnvironmentId: 'env-missing' }, {
    environments: { mainDirectory: () => { throw new Error('unknown environment') } },
  }, 'fallback'), 'fallback')
  assert.equal(workspaceDirectory({ id: 'ws-1' }, {}, 'fallback'), 'fallback')
})

test('sync_project records the environment main directory when the workspace has no path (DSH 0.4)', async () => {
  const root = tempDir('dsh-mesh-env-')
  const originProject = path.join(root, 'origin-project')
  fs.mkdirSync(originProject, { recursive: true })
  fs.writeFileSync(path.join(originProject, 'hello.txt'), 'environment-directory\n')
  const a = await startNode(root, 'Origin PC', 'win32')
  const b = await startNode(root, 'Env Mac', 'darwin', (harness) => {
    harness.workspaceRegistry.useEnvironments = true
  })
  try {
    await a.service.setSecret(PASSPHRASE)
    await b.service.setSecret(PASSPHRASE)
    const added = await a.service.addPeer(`http://127.0.0.1:${b.service.port}`)
    assert.equal(added.status, 'online')

    const synced = await a.service.syncProject({ node: 'Env Mac', sourceDir: originProject }, root)
    assert.notEqual(synced.status, 'conflict')

    const workspace = [...b.harness.workspaceRegistry.workspaces.values()][0]
    assert.ok(workspace, 'a remote DSH workspace was registered')
    assert.equal('path' in workspace, false, 'the DSH 0.4 workspace carries no path')
    const mainDirectory = b.harness.workspaceRegistry.environments.mainDirectory(workspace.defaultEnvironmentId)
    assert.equal(mainDirectory.toLowerCase(), synced.targetPath.toLowerCase())
    assert.equal(fs.realpathSync(synced.targetPath).toLowerCase(), fs.realpathSync(mainDirectory).toLowerCase())
    assert.equal(fs.readFileSync(path.join(synced.targetPath, 'hello.txt'), 'utf8'), 'environment-directory\n')

    const saved = Object.values(a.service.store.get().projects).find((project) => project.id === synced.projectId)
    assert.ok(saved, 'the origin stores the synchronized project')
    assert.equal(saved.workspaceId, workspace.id)
    assert.equal(saved.targetPath.toLowerCase(), fs.realpathSync(mainDirectory).toLowerCase())
  } finally {
    await a.service.dispose()
    await b.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})
