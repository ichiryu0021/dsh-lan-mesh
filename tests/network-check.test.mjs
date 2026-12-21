import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import dgram from 'node:dgram'
import {
  evaluateWindowsFirewall,
  inspectMacFirewall,
  inspectOsFirewall,
  listLanInterfaces,
} from '../src/networkCheck.js'
import { MeshService } from '../src/meshService.js'
import { FakeHarness } from './fakeHarness.mjs'

const baseSnapshot = () => ({
  profiles: [
    { name: 'Domain', enabled: 'True', defaultInboundAction: 'Block' },
    { name: 'Private', enabled: 'True', defaultInboundAction: 'Block' },
    { name: 'Public', enabled: 'True', defaultInboundAction: 'Block' },
  ],
  connections: [{ name: 'Office Wi-Fi', interfaceAlias: 'Wi-Fi', category: 'Private' }],
  portRules: [],
  programRules: [],
  queryErrors: [],
})

const windowsOptions = { tcpPort: 47821, udpPort: 47822, discovery: true }

test('Windows firewall check recognizes an inbound program allow rule for DSH', () => {
  const snapshot = baseSnapshot()
  snapshot.programRules = [{ name: 'deepseek harness.exe', profile: 'Private', Program: 'C:/Apps/DeepSeek Harness.exe' }]
  const result = evaluateWindowsFirewall(snapshot, windowsOptions)
  assert.equal(result.status, 'info')
  assert.equal(result.tcp, 'rule_found')
  assert.equal(result.udp, 'rule_found')
  assert.match(result.detail, /matching program allow rule "deepseek harness\.exe" found/)
  assert.match(result.detail, /effective access unconfirmed/)
  assert.match(result.detail, /not proof of effective access/)
  assert.deepEqual(result.remediation, [])
  assert.deepEqual(result.activeProfiles, ['private'])
})

test('Windows firewall check reports blocked ports and suggests only non-Public admin commands', () => {
  const result = evaluateWindowsFirewall(baseSnapshot(), windowsOptions)
  assert.equal(result.status, 'fail')
  assert.equal(result.tcp, 'blocked')
  assert.equal(result.udp, 'blocked')
  const steps = result.remediation.flatMap((item) => item.steps).join('\n')
  assert.match(steps, /New-NetFirewallRule.*-Protocol TCP -LocalPort 47821 -Profile Private,Domain/)
  assert.match(steps, /New-NetFirewallRule.*-Protocol UDP -LocalPort 47822 -Profile Private,Domain/)
  assert.equal(steps.includes('-Profile Public'), false)
  assert.match(steps, /read-only and never changes firewall settings/)
})

test('Windows firewall check treats TCP-only access as a warning and only suggests the missing UDP rule', () => {
  const snapshot = baseSnapshot()
  snapshot.portRules = [{ name: 'DSH LAN Mesh TCP', profile: 'Private', protocol: 'TCP', localPort: '47821' }]
  const result = evaluateWindowsFirewall(snapshot, windowsOptions)
  assert.equal(result.tcp, 'rule_found')
  assert.equal(result.udp, 'blocked')
  assert.equal(result.status, 'warn')
  const steps = result.remediation.flatMap((item) => item.steps).join('\n')
  assert.equal(steps.includes('TCP 47821'), false)
  assert.match(steps, /New-NetFirewallRule.*-Protocol UDP -LocalPort 47822/)
})

test('Windows firewall check does not open the Public profile and recommends switching to Private', () => {
  const snapshot = baseSnapshot()
  snapshot.connections = [{ name: 'Coffee shop', interfaceAlias: 'Wi-Fi', category: 'Public' }]
  snapshot.programRules = [{ name: 'DSH private only', profile: 'Private' }]
  const result = evaluateWindowsFirewall(snapshot, windowsOptions)
  assert.equal(result.status, 'fail')
  const steps = result.remediation.flatMap((item) => item.steps).join('\n')
  assert.match(steps, /Switch the active network connection from Public to Private/)
  assert.equal(steps.includes('-Profile Public'), false)
})

test('Windows firewall check recognizes disabled firewalls, default allow, and discovery being off', () => {
  const disabled = baseSnapshot()
  disabled.profiles = disabled.profiles.map((item) => ({ ...item, enabled: 'False' }))
  const disabledResult = evaluateWindowsFirewall(disabled, windowsOptions)
  assert.equal(disabledResult.status, 'pass')
  assert.equal(disabledResult.tcp, 'allowed')
  assert.equal(disabledResult.udp, 'allowed')

  const defaultAllow = baseSnapshot()
  defaultAllow.profiles[1].defaultInboundAction = 'Allow'
  assert.equal(evaluateWindowsFirewall(defaultAllow, windowsOptions).status, 'pass')

  const tcpOnly = baseSnapshot()
  tcpOnly.portRules = [{ name: 'DSH TCP', profile: 'Private', protocol: 'TCP', localPort: '47821' }]
  const discoveryOff = evaluateWindowsFirewall(tcpOnly, { ...windowsOptions, discovery: false })
  assert.equal(discoveryOff.status, 'info')
  assert.equal(discoveryOff.tcp, 'rule_found')
  assert.equal(discoveryOff.udp, 'ignored')
  assert.equal(discoveryOff.remediation.length, 0)
})

test('Windows probe parses PowerShell JSON and falls back to a safe manual check when it cannot run', async () => {
  // PowerShell's ConvertTo-Json preserves the capitalized property names emitted by the probe.
  const snapshot = {
    Profiles: [
      { Name: 'Domain', Enabled: 'True', DefaultInboundAction: 'Block' },
      { Name: 'Private', Enabled: 'True', DefaultInboundAction: 'Block' },
      { Name: 'Public', Enabled: 'True', DefaultInboundAction: 'Block' },
    ],
    Connections: [{ Name: 'Office Wi-Fi', InterfaceAlias: 'Wi-Fi', NetworkCategory: 'Private' }],
    PortRules: [],
    ProgramRules: [{ Name: 'DSH', Profile: 'Private' }],
    QueryErrors: [],
  }
  let invocation = null
  const fakeExec = async (file, args, options) => {
    invocation = { file, args, options }
    return { stdout: `\uFEFF${JSON.stringify(snapshot)}\r\n`, stderr: '' }
  }
  const result = await inspectOsFirewall({ ...windowsOptions, platform: 'win32', execFileImpl: fakeExec, execPath: 'C:\\Apps\\DeepSeek Harness.exe' })
  assert.equal(invocation.file, 'powershell.exe')
  assert.equal(invocation.options.env.DSH_MESH_TCP_PORT, '47821')
  assert.equal(invocation.options.env.DSH_MESH_PROGRAM, 'C:\\Apps\\DeepSeek Harness.exe')
  assert.equal(result.status, 'info')
  assert.equal(result.localNetworkPrivacy, 'not_applicable')

  const failed = await inspectOsFirewall({
    ...windowsOptions,
    platform: 'win32',
    execFileImpl: async () => { throw Object.assign(new Error('denied'), { code: 'EACCES' }) },
  })
  assert.equal(failed.status, 'info')
  assert.equal(failed.tcp, 'unknown')
  assert.match(failed.detail, /Could not inspect Windows Firewall automatically/)
  assert.ok(failed.remediation.length > 0)
})

test('macOS check never claims Local Network privacy is confirmed from the CLI probe', async () => {
  const enabled = await inspectMacFirewall({
    ...windowsOptions,
    execFileImpl: async () => ({ stdout: 'Firewall is enabled. (State = 1)\n', stderr: '' }),
  })
  assert.equal(enabled.status, 'warn')
  assert.equal(enabled.localNetworkPrivacy, 'unverifiable')
  assert.match(enabled.detail, /Local Network permission/)
  assert.match(enabled.remediation[0].steps.join('\n'), /Privacy & Security > Local Network/)

  const disabled = await inspectMacFirewall({
    ...windowsOptions,
    execFileImpl: async () => ({ stdout: 'Firewall is disabled. (State = 0)\n', stderr: '' }),
  })
  assert.equal(disabled.status, 'info')
  assert.equal(disabled.localNetworkPrivacy, 'unverifiable')
})

test('LAN interface enumeration returns IPv4 broadcast facts only for active non-loopback adapters', () => {
  const interfaces = listLanInterfaces()
  assert.ok(Array.isArray(interfaces))
  for (const item of interfaces) {
    assert.equal(item.address === '127.0.0.1', false)
    assert.match(item.address, /^\d+\.\d+\.\d+\.\d+$/)
    assert.equal(typeof item.name, 'string')
  }
})

async function startForCheck(root, name, host, options = {}) {
  const dataDir = path.join(root, `${name}-data`)
  const harness = new FakeHarness(root)
  const probeCalls = []
  const service = new MeshService({
    ctx: harness,
    platform: options.platform ?? 'win32',
    osFirewallProbe: options.osFirewallProbe ?? (async (args) => {
      probeCalls.push(args)
      const firewallStatus = options.firewallStatus ?? 'pass'
      return {
        supported: true,
        platform: args.platform,
        status: firewallStatus,
        tcp: firewallStatus === 'pass' ? 'allowed' : 'rule_found',
        udp: args.discovery ? (firewallStatus === 'pass' ? 'allowed' : 'rule_found') : 'ignored',
        activeProfiles: ['private'],
        detail: firewallStatus === 'pass' ? 'Synthetic firewall check passed.' : 'Synthetic firewall check found a matching allow rule; effective access is unconfirmed.',
        remediation: [],
        localNetworkPrivacy: 'not_applicable',
      }
    }),
    config: {
      name,
      dataDir,
      workspaceRoot: path.join(root, `workspaces-${name}`),
      discovery: options.discovery ?? false,
      pairing: false,
      ...(options.announcePort ? { announcePort: options.announcePort } : {}),
      ...(options.discovery ? { discoveryTargets: ['127.0.0.1'], announceMs: 60000 } : {}),
      host,
      port: 0,
    },
  })
  await service.init()
  return { service, probeCalls }
}

async function freeUdpPort() {
  const socket = dgram.createSocket('udp4')
  await new Promise((resolve, reject) => {
    socket.once('error', reject)
    socket.bind(0, '127.0.0.1', resolve)
  })
  const port = socket.address().port
  await new Promise((resolve) => socket.close(resolve))
  return port
}

test('check_network is read-only, detects loopback-only binding, and drives the OS firewall probe', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-mesh-netcheck-'))
  const loopback = await startForCheck(root, 'Loopback Node', '127.0.0.1')
  try {
    const before = await loopback.service.checkNetwork()
    assert.equal(before.overall, 'not_configured')
    assert.equal(before.readOnly, true)
    assert.equal(before.checks.find((check) => check.id === 'passphrase').status, 'fail')
    assert.equal(before.checks.find((check) => check.id === 'tcp_listener').status, 'fail')
    assert.equal(before.facts.firewall.tcp, 'allowed')
    assert.equal(loopback.probeCalls.length, 1)
    assert.equal(loopback.probeCalls[0].tcpPort, 47821)
    assert.equal(before.remediation.some((item) => item.id === 'passphrase'), true)

    await loopback.service.setSecret('network-check-shared-passphrase')
    const after = await loopback.service.checkNetwork()
    assert.equal(after.overall, 'blocked')
    const listener = after.checks.find((check) => check.id === 'tcp_listener')
    assert.equal(listener.status, 'fail')
    assert.match(listener.detail, /loopback connections/)
    assert.equal(after.remediation.some((item) => item.id === 'lan_binding'), true)
    assert.equal(after.checks.find((check) => check.id === 'passphrase').status, 'pass')
    assert.equal(after.checks.find((check) => check.id === 'udp_discovery').status, 'warn')
    assert.equal(after.checks.find((check) => check.id === 'peer_reachability').status, 'info')
    assert.equal(loopback.probeCalls.at(-1).tcpPort, loopback.service.port)
    assert.equal(JSON.stringify(after).includes('network-check-shared-passphrase'), false)
  } finally {
    await loopback.service.dispose()
  }

  const wildcard = await startForCheck(root, 'Wildcard Node', '0.0.0.0')
  try {
    await wildcard.service.setSecret('network-check-shared-passphrase')
    const result = await wildcard.service.checkNetwork()
    assert.equal(result.overall, 'warnings')
    const listener = result.checks.find((check) => check.id === 'tcp_listener')
    assert.equal(listener.status, 'pass')
    assert.equal(listener.data.loopback.ok, true)
    assert.equal(listener.data.loopback.url, `http://127.0.0.1:${wildcard.service.port}`)
    assert.equal(result.checks.find((check) => check.id === 'os_firewall').status, 'pass')
    assert.equal(result.checks.find((check) => check.id === 'udp_discovery').status, 'warn')
    assert.equal(result.remediation.some((item) => item.id === 'peer_reachability'), true)
  } finally {
    await wildcard.service.dispose()
  }
  const unconfirmed = await startForCheck(root, 'Unconfirmed Node', '0.0.0.0', { firewallStatus: 'info' })
  try {
    await unconfirmed.service.setSecret('network-check-unconfirmed-passphrase')
    const result = await unconfirmed.service.checkNetwork()
    assert.equal(result.overall, 'warnings')
    assert.equal(result.checks.find((check) => check.id === 'os_firewall').status, 'info')
    assert.equal(result.facts.firewall.status, 'info')
    assert.equal(result.facts.firewall.confirmedByPeerReachability, false)
    assert.equal(result.remediation.some((item) => item.id === 'peer_reachability'), true)
  } finally {
    await unconfirmed.service.dispose()
  }

  // An unconfirmed firewall heuristic must not produce "ready" by itself, but
  // authenticated peer reachability is direct evidence and can confirm readiness.
  const readyA = await startForCheck(root, 'Ready A', '0.0.0.0', { discovery: true, announcePort: await freeUdpPort(), firewallStatus: 'info' })
  const readyB = await startForCheck(root, 'Ready B', '0.0.0.0')
  try {
    await readyA.service.setSecret('network-check-ready-passphrase')
    await readyB.service.setSecret('network-check-ready-passphrase')
    const added = await readyA.service.addPeer(`http://127.0.0.1:${readyB.service.port}`)
    assert.equal(added.status, 'online')
    const result = await readyA.service.checkNetwork()
    assert.equal(result.overall, 'ready')
    assert.equal(result.counts.fail, 0)
    assert.equal(result.counts.warn, 0)
    assert.equal(result.checks.find((check) => check.id === 'udp_discovery').status, 'pass')
    assert.equal(result.checks.find((check) => check.id === 'os_firewall').status, 'info')
    assert.equal(result.facts.firewall.confirmedByPeerReachability, true)
    const peers = result.checks.find((check) => check.id === 'peer_reachability')
    assert.equal(peers.status, 'pass')
    assert.match(peers.detail, /Ready B/)
    assert.deepEqual(result.remediation, [])
  } finally {
    await readyA.service.dispose()
    await readyB.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})
