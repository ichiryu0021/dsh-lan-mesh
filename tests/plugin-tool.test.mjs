import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { apply } from '../index.js'
import { FakeHarness } from './fakeHarness.mjs'

test('Cordis entry registers lan_mesh and its tool actions drive the service', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-mesh-tool-'))
  const harness = new FakeHarness(root)
  let registered = null
  let dispose = null
  harness.tools = {
    register(tool) {
      registered = tool
      return () => {}
    },
  }
  harness.effect = (factory) => {
    dispose = factory()
  }
  try {
    apply(harness, {
      name: 'Tool Test Node',
      dataDir: path.join(root, 'data'),
      workspaceRoot: path.join(root, 'workspaces'),
      discovery: false,
      pairing: false,
      host: '127.0.0.1',
      port: 0,
    })
    assert.ok(registered)
    assert.equal(registered.name, 'lan_mesh')
    assert.deepEqual(registered.parameters.required, ['action'])
    assert.equal(registered.parameters.properties.action.enum.includes('delegate'), true)
    assert.equal(registered.parameters.properties.action.enum.includes('pull_project'), true)
    assert.equal(registered.parameters.properties.action.enum.includes('check_network'), true)
    assert.equal(registered.parameters.properties.action.enum.includes('git_host'), true)
    assert.equal(registered.parameters.properties.action.enum.includes('git_clone'), true)
    assert.equal(registered.parameters.properties.action.enum.includes('git_push'), true)
    assert.equal(registered.parameters.properties.action.enum.includes('git_pull'), true)
    assert.match(registered.parameters.properties.action.description, /check_network: read-only LAN diagnostics/)
    assert.deepEqual(registered.parameters.properties.onConflict.enum, ['abort', 'prefer_source', 'prefer_target'])
    assert.match(registered.parameters.properties.onConflict.description, /Never choose prefer_source automatically/)
    assert.equal(typeof registered.output.render, 'function')

    const status = await registered.execute({ action: 'status' }, {})
    assert.equal(status.data.secretConfigured, false)
    assert.equal(status.data.network.running, false)
    assert.match(status.summary, /not configured/)

    const passphrase = 'tool-test-shared-passphrase'
    const configured = await registered.execute({ action: 'set_secret', secret: passphrase }, {})
    assert.equal(configured.data.secretConfigured, true)
    assert.equal(configured.data.network.running, true)
    assert.equal(JSON.stringify(configured).includes(passphrase), false)

    const reported = await registered.execute({
      action: 'report_progress', title: 'Wire UI status panel', status: 'in_progress', percent: 35, note: 'Testing tool output',
    }, {})
    assert.equal(reported.data.task.percent, 35)
    const taskId = reported.data.task.taskId
    const updated = await registered.execute({ action: 'report_progress', taskId, status: 'done', note: 'Finished' }, {})
    assert.equal(updated.data.task.percent, 100)
    const progress = await registered.execute({ action: 'list_progress' }, {})
    assert.equal(progress.data.tasks.length, 1)
    assert.equal(progress.data.tasks[0].status, 'done')

    const rendered = registered.output.render({ action: 'status' }, status)
    assert.equal(Array.isArray(rendered), true)
    assert.equal(rendered[0].type, 'text')
    assert.match(rendered[0].text, /Tool Test Node/)
    assert.equal(rendered[0].text.includes(passphrase), false)
  } finally {
    if (typeof dispose === 'function') await dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('pairing UI routes wait for a late-mounted webServer on a cold start', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-mesh-cold-start-'))
  const harness = new FakeHarness(root)
  const disposers = []
  harness.tools = { register() { return () => {} } }
  harness.effect = (factory) => { disposers.push(factory()) }
  let webServer = null
  let deferred = null
  const routes = []
  harness.inject = (deps, callback) => {
    assert.deepEqual(deps, ['webServer'])
    deferred = () => callback({
      get: (name) => (name === 'webServer' ? webServer : harness.get(name)),
      effect: harness.effect,
    })
  }
  try {
    apply(harness, {
      name: 'Cold Start Node',
      dataDir: path.join(root, 'data'),
      workspaceRoot: path.join(root, 'workspaces'),
      discovery: false,
      pairing: false,
      host: '127.0.0.1',
      port: 0,
    })
    assert.equal(typeof deferred, 'function', 'the UI routes wait for webServer')
    assert.equal(routes.length, 0, 'no route is registered before webServer exists')

    webServer = { register(route) { routes.push(route); return () => {} } }
    deferred()
    assert.deepEqual(routes.map((route) => route.path).sort(), [
      '/dsh-lan-mesh/approve',
      '/dsh-lan-mesh/auto',
      '/dsh-lan-mesh/reject',
      '/dsh-lan-mesh/request',
      '/dsh-lan-mesh/revoke',
      '/dsh-lan-mesh/state',
    ])

    await new Promise((resolve) => setTimeout(resolve, 100))
    const stateRoute = routes.find((route) => route.path === '/dsh-lan-mesh/state')
    let status = 0
    let body = ''
    await stateRoute.handler(
      { method: 'GET', headers: {} },
      {
        writableEnded: false,
        writeHead(code) { status = code },
        end(text) { body = text; this.writableEnded = true },
      },
    )
    assert.equal(status, 200)
    assert.equal(JSON.parse(body).ok, true)
  } finally {
    for (const dispose of disposers.reverse()) {
      if (typeof dispose === 'function') await dispose()
    }
    fs.rmSync(root, { recursive: true, force: true })
  }
})
