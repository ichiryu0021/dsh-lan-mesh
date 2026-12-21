import os from 'node:os'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'

const execFileAsync = promisify(execFile)
const ACTIVE_PROFILES = new Set(['domain', 'private', 'public'])

/** Enumerate non-loopback IPv4 interfaces that could carry LAN traffic. */
export function listLanInterfaces() {
  const result = []
  let interfaces
  try {
    interfaces = os.networkInterfaces()
  } catch {
    return result
  }
  for (const [name, entries] of Object.entries(interfaces)) {
    for (const entry of entries ?? []) {
      if (entry.family !== 'IPv4' || entry.internal || !entry.address) continue
      let broadcast = null
      if (entry.netmask) {
        try {
          const ip = entry.address.split('.').reduce((acc, part) => (acc << 8) + Number(part), 0) >>> 0
          const mask = entry.netmask.split('.').reduce((acc, part) => (acc << 8) + Number(part), 0) >>> 0
          const value = (ip | (~mask >>> 0)) >>> 0
          broadcast = [24, 16, 8, 0].map((shift) => (value >>> shift) & 255).join('.')
        } catch {}
      }
      result.push({ name, address: entry.address, netmask: entry.netmask ?? null, cidr: entry.cidr ?? null, broadcast })
    }
  }
  return result
}

function asBool(value) {
  return value === true || value === 1 || ['true', '1', 'yes', 'on'].includes(String(value).toLowerCase())
}

function normalizeList(value) {
  const list = Array.isArray(value) ? value : value === undefined || value === null ? [] : [value]
  return list.map((item) => String(item ?? '').replaceAll('\\', '/').replace(/^"|"$/g, '').trim())
}

function splitProfiles(value) {
  return String(value ?? '').toLowerCase().split(/[,\s]+/).map((item) => item.trim()).filter(Boolean)
}

function ruleProfileApplies(rule, category) {
  const profiles = splitProfiles(rule.profile)
  return profiles.includes('any') || profiles.includes(category)
}

function ruleMatchesPort(rule, protocol, port) {
  const ruleProtocol = String(rule.protocol ?? '').toLowerCase()
  if (ruleProtocol !== 'any' && ruleProtocol !== protocol.toLowerCase()) return false
  const tokens = normalizeList(rule.localPort).flatMap((item) => item.toLowerCase().split(',')).map((item) => item.trim())
  return tokens.includes('any') || tokens.includes(String(port))
}

function aggregateStatus(statuses) {
  const known = statuses.filter((status) => status !== 'ignored')
  if (known.length === 0) return 'ignored'
  if (known.every((status) => status === 'allowed')) return 'allowed'
  if (known.every((status) => status === 'allowed' || status === 'rule_found')) return 'rule_found'
  if (known.every((status) => status === 'blocked')) return 'blocked'
  if (known.every((status) => status === 'unknown')) return 'unknown'
  if (known.some((status) => status === 'allowed' || status === 'rule_found')) return 'partial'
  if (known.some((status) => status === 'blocked')) return 'blocked'
  return 'unknown'
}

/**
 * Interpret the JSON snapshot returned by the Windows firewall probe.
 * Pure and exported so all allow/block combinations can be tested without
 * mutating a real firewall.
 */
export function evaluateWindowsFirewall(snapshot, options) {
  const tcpPort = options.tcpPort
  const udpPort = options.udpPort
  const discovery = options.discovery !== false
  const queryErrors = Array.isArray(snapshot?.queryErrors ?? snapshot?.QueryErrors) ? (snapshot.queryErrors ?? snapshot.QueryErrors).map(String) : []
  const profiles = new Map()
  const rawProfiles = snapshot?.profiles ?? snapshot?.Profiles
  for (const item of Array.isArray(rawProfiles) ? rawProfiles : []) {
    const name = String(item?.name ?? item?.Name ?? '').toLowerCase()
    if (!name) continue
    profiles.set(name, {
      name,
      enabled: asBool(item.enabled ?? item.Enabled),
      defaultInboundAction: String(item.defaultInboundAction ?? item.DefaultInboundAction ?? '').toLowerCase(),
    })
  }
  const rawConnections = snapshot?.connections ?? snapshot?.Connections
  const connections = (Array.isArray(rawConnections) ? rawConnections : []).map((item) => ({
    name: String(item?.name ?? item?.Name ?? ''),
    interfaceAlias: String(item?.interfaceAlias ?? item?.InterfaceAlias ?? ''),
    category: String(item?.category ?? item?.NetworkCategory ?? '').toLowerCase(),
  }))
  const activeProfiles = [...new Set(connections.map((item) => item.category).filter((item) => ACTIVE_PROFILES.has(item)))]
  const rawPortRules = snapshot?.portRules ?? snapshot?.PortRules
  const mappedPortRules = (Array.isArray(rawPortRules) ? rawPortRules : []).map((item) => ({
    name: String(item?.name ?? item?.Name ?? ''),
    profile: String(item?.profile ?? item?.Profile ?? ''),
    protocol: String(item?.protocol ?? item?.Protocol ?? ''),
    localPort: normalizeList(item?.localPort ?? item?.LocalPort).join(','),
  }))
  const portRules = [...new Map(mappedPortRules.map((rule) => [`${rule.name}|${rule.profile}|${rule.protocol}|${rule.localPort}`, rule])).values()]
  const rawProgramRules = snapshot?.programRules ?? snapshot?.ProgramRules
  const mappedProgramRules = (Array.isArray(rawProgramRules) ? rawProgramRules : []).map((item) => ({
    name: String(item?.name ?? item?.Name ?? ''),
    profile: String(item?.profile ?? item?.Profile ?? ''),
    protocol: 'any',
    localPort: 'any',
  }))
  const programRules = [...new Map(mappedProgramRules.map((rule) => [`${rule.name}|${rule.profile}`, rule])).values()]
  const note = 'The non-privileged Windows probe detects enabled inbound Allow rules scoped to these ports or the current DSH executable. Other network hardware or custom rules can still permit or block traffic; use peer reachability as the final confirmation.'
  const base = {
    supported: true,
    platform: 'win32',
    activeProfiles,
    profiles: [...profiles.values()],
    connections,
    portRules,
    programRules,
    note,
    queryErrors,
  }
  if (activeProfiles.length === 0) {
    return {
      ...base,
      status: 'info',
      tcp: 'unknown',
      udp: discovery ? 'unknown' : 'ignored',
      localNetworkPrivacy: 'not_applicable',
      detail: 'No active Windows network connection profile was found, so the applicable firewall profile could not be determined.',
      remediation: [{ title: 'Verify the active network', steps: ['Connect this computer to the LAN, then run check_network again.'] }],
      evidence: [],
    }
  }

  const allowingRule = (category, protocol, port) => {
    const portRule = portRules.find((rule) => ruleProfileApplies(rule, category) && ruleMatchesPort(rule, protocol, port))
    if (portRule) return { type: 'port', name: portRule.name, profile: portRule.profile }
    const programRule = programRules.find((rule) => ruleProfileApplies(rule, category))
    if (programRule) return { type: 'program', name: programRule.name, profile: programRule.profile }
    return null
  }

  const evidence = []
  const tcpStatuses = []
  const udpStatuses = []
  for (const category of activeProfiles) {
    const profile = profiles.get(category)
    if (!profile) {
      tcpStatuses.push('unknown')
      udpStatuses.push(discovery ? 'unknown' : 'ignored')
      evidence.push({ profile: category, enabled: null, defaultInboundAction: null, tcp: 'unknown', udp: discovery ? 'unknown' : 'ignored' })
      continue
    }
    let tcpRule = null
    let udpRule = null
    let tcp = 'unknown'
    let udp = discovery ? 'unknown' : 'ignored'
    if (!profile.enabled) {
      tcp = 'allowed'
      udp = discovery ? 'allowed' : 'ignored'
    } else if (profile.defaultInboundAction === 'allow') {
      tcp = 'allowed'
      udp = discovery ? 'allowed' : 'ignored'
    } else {
      tcpRule = allowingRule(category, 'TCP', tcpPort)
      tcp = tcpRule ? 'rule_found' : 'blocked'
      if (discovery) {
        udpRule = allowingRule(category, 'UDP', udpPort)
        udp = udpRule ? 'rule_found' : 'blocked'
      }
    }
    tcpStatuses.push(tcp)
    udpStatuses.push(udp)
    evidence.push({
      profile: category,
      enabled: profile.enabled,
      defaultInboundAction: profile.defaultInboundAction,
      tcp,
      udp,
      ...(tcpRule ? { tcpRule } : {}),
      ...(udpRule ? { udpRule } : {}),
    })
  }
  const tcp = aggregateStatus(tcpStatuses)
  const udp = discovery ? aggregateStatus(udpStatuses) : 'ignored'

  let status = 'pass'
  if (tcp === 'blocked') status = 'fail'
  else if (tcp === 'partial' || tcp === 'unknown') status = 'warn'
  else if (tcp === 'rule_found') status = 'info'
  if (discovery && ['blocked', 'partial', 'unknown'].includes(udp) && ['pass', 'info'].includes(status)) status = 'warn'
  if (discovery && udp === 'rule_found' && status === 'pass') status = 'info'
  if (queryErrors.length > 0 && status === 'pass') status = 'warn'

  const activeText = activeProfiles.join(', ')
  const describePort = (protocol, port, value, rule) => {
    if (value === 'ignored') return `${protocol} ${port}: not checked because UDP discovery is disabled`
    if (value === 'rule_found' && rule) return `${protocol} ${port}: matching ${rule.type} allow rule "${rule.name}" found (${rule.profile}); effective access unconfirmed (address/block scope and other firewall layers were not evaluated)`
    if (value === 'rule_found') return `${protocol} ${port}: matching allow rule found; effective access unconfirmed`
    if (value === 'allowed') return `${protocol} ${port}: inbound traffic is allowed by a disabled firewall or default inbound Allow policy`
    if (value === 'blocked') return `${protocol} ${port}: no matching inbound allow rule was detected`
    return `${protocol} ${port}: status unknown`
  }
  const pieces = [`Active Windows network profile(s): ${activeText}.`]
  for (const item of evidence) {
    pieces.push(`${item.profile}: ${describePort('TCP', tcpPort, item.tcp, item.tcpRule)}; ${describePort('UDP', udpPort, item.udp, item.udpRule)}.`)
  }
  if (tcp === 'rule_found' || (discovery && udp === 'rule_found')) {
    pieces.push('A matching allow rule is a positive signal, not proof of effective access. Confirm actual cross-computer reachability from a peer.')
  }
  if (queryErrors.length > 0) pieces.push(`Some firewall queries reported errors: ${queryErrors.slice(0, 2).join('; ')}`)
  const detail = pieces.join(' ')

  const remediation = []
  const needsTcpRule = ['blocked', 'partial'].includes(tcp)
  const needsUdpRule = discovery && ['blocked', 'partial'].includes(udp)
  const hasUnknown = tcp === 'unknown' || (discovery && udp === 'unknown') || queryErrors.length > 0
  if (status === 'fail' || status === 'warn') {
    const steps = []
    if (activeProfiles.includes('public') && (needsTcpRule || needsUdpRule || hasUnknown)) {
      steps.push('Switch the active network connection from Public to Private in Windows Settings before allowing inbound LAN access. The suggested rules deliberately do not open the Public profile.')
    }
    if (needsTcpRule || needsUdpRule) {
      steps.push('In an Administrator PowerShell, run each command below as a separate step:')
    }
    if (needsTcpRule) {
      steps.push(`New-NetFirewallRule -DisplayName "DSH LAN Mesh (TCP ${tcpPort})" -Direction Inbound -Action Allow -Protocol TCP -LocalPort ${tcpPort} -Profile Private,Domain`)
    }
    if (needsUdpRule) {
      steps.push(`New-NetFirewallRule -DisplayName "DSH LAN Mesh (UDP ${udpPort})" -Direction Inbound -Action Allow -Protocol UDP -LocalPort ${udpPort} -Profile Private,Domain`)
    }
    if (hasUnknown) {
      steps.push('Firewall visibility is incomplete. Do not assume a rule is missing: re-run check_network, or inspect Windows Security > Firewall & network protection manually (and run the probe from an account that can read firewall settings).')
    }
    if (steps.length === 0) {
      steps.push('Open Windows Security > Firewall & network protection and verify inbound access for DSH on the active profile.')
    }
    steps.push('Re-run check_network, then confirm reachability from the other computer. This check is read-only and never changes firewall settings itself.')
    remediation.push({ title: 'Windows Firewall inbound access', steps })
  }
  return {
    ...base,
    status,
    tcp,
    udp,
    localNetworkPrivacy: 'not_applicable',
    detail,
    remediation,
    evidence,
  }
}

function readJsonOutput(result) {
  const text = String(result.stdout ?? '').replace(/^\uFEFF/, '').trim()
  const start = text.indexOf('{')
  const end = text.lastIndexOf('}')
  if (start < 0 || end <= start) throw new Error('PowerShell returned no JSON firewall snapshot.')
  return JSON.parse(text.slice(start, end + 1))
}

export const WINDOWS_FIREWALL_SCRIPT = [
  '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
  "$ProgressPreference = 'SilentlyContinue'",
  "$ErrorActionPreference = 'SilentlyContinue'",
  '$queryErrors = @()',
  '$profiles = @()',
  'try {',
  '  $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Enabled = [string]$_.Enabled; DefaultInboundAction = [string]$_.DefaultInboundAction } })',
  '} catch { $queryErrors += ("profiles: " + [string]$_.Exception.Message) }',
  '$connections = @()',
  'try {',
  '  $connections = @(Get-NetConnectionProfile -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; InterfaceAlias = [string]$_.InterfaceAlias; NetworkCategory = [string]$_.NetworkCategory } })',
  '} catch { $queryErrors += ("connections: " + [string]$_.Exception.Message) }',
  '$portRules = @()',
  'try {',
  '  $tcpPort = [int]$env:DSH_MESH_TCP_PORT',
  '  $udpPort = [int]$env:DSH_MESH_UDP_PORT',
  "  $portPattern = '(^|,)(' + $tcpPort + '|' + $udpPort + ')(,|$)'",
  '  $filters = @(Get-NetFirewallPortFilter -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -match $portPattern })',
  '  foreach ($filter in $filters) {',
  '    foreach ($rule in @(Get-NetFirewallRule -AssociatedNetFirewallPortFilter $filter -ErrorAction SilentlyContinue)) {',
  "      if ($null -ne $rule -and [string]$rule.Direction -eq 'Inbound' -and [string]$rule.Action -eq 'Allow' -and [string]$rule.Enabled -eq 'True') {",
  '        $portRules += [pscustomobject]@{ Name = [string]$rule.DisplayName; Profile = [string]$rule.Profile; Protocol = [string]$filter.Protocol; LocalPort = [string]$filter.LocalPort }',
  '      }',
  '    }',
  '  }',
  '} catch { $queryErrors += ("portRules: " + [string]$_.Exception.Message) }',
  '$programRules = @()',
  'try {',
  '  $programPath = $env:DSH_MESH_PROGRAM',
  '  if ($programPath) {',
  '    $programFilters = @(Get-NetFirewallApplicationFilter -ErrorAction Stop | Where-Object { $_.Program -and ($_.Program -ieq $programPath) })',
  '    foreach ($filter in $programFilters) {',
  '      foreach ($rule in @(Get-NetFirewallRule -AssociatedNetFirewallApplicationFilter $filter -ErrorAction SilentlyContinue)) {',
  "        if ($null -ne $rule -and [string]$rule.Direction -eq 'Inbound' -and [string]$rule.Action -eq 'Allow' -and [string]$rule.Enabled -eq 'True') {",
  '          $programRules += [pscustomobject]@{ Name = [string]$rule.DisplayName; Profile = [string]$rule.Profile; Program = [string]$filter.Program }',
  '        }',
  '      }',
  '    }',
  '  }',
  '} catch { $queryErrors += ("programRules: " + [string]$_.Exception.Message) }',
  '[pscustomobject]@{ profiles = $profiles; connections = $connections; portRules = $portRules; programRules = $programRules; queryErrors = $queryErrors } | ConvertTo-Json -Depth 6 -Compress',
].join('\n')

async function runFile(execFileImpl, file, args, options = {}) {
  try {
    const result = await execFileImpl(file, args, {
      windowsHide: true,
      timeout: options.timeoutMs ?? 8000,
      maxBuffer: 2 * 1024 * 1024,
      encoding: 'utf8',
      ...(options.env ? { env: { ...process.env, ...options.env } } : {}),
    })
    return {
      ok: true,
      stdout: typeof result === 'string' ? result : String(result?.stdout ?? ''),
      stderr: typeof result === 'string' ? '' : String(result?.stderr ?? ''),
    }
  } catch (error) {
    return {
      ok: false,
      stdout: String(error?.stdout ?? ''),
      stderr: String(error?.stderr ?? ''),
      error,
    }
  }
}

export async function inspectWindowsFirewall(options) {
  const discovery = options.discovery !== false
  const result = await runFile(
    options.execFileImpl ?? execFileAsync,
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command', WINDOWS_FIREWALL_SCRIPT],
    {
      timeoutMs: options.timeoutMs ?? 9000,
      env: {
        DSH_MESH_PROGRAM: options.execPath ?? process.execPath,
        DSH_MESH_TCP_PORT: String(options.tcpPort),
        DSH_MESH_UDP_PORT: String(options.udpPort),
      },
    },
  )
  if (!result.ok) {
    const message = result.error?.code === 'ENOENT'
      ? 'Windows PowerShell was not found.'
      : result.error?.name === 'TimeoutError' || /timed out/i.test(String(result.error?.message))
        ? 'The Windows firewall probe timed out.'
        : (result.stderr.trim() || result.error?.message || 'The Windows firewall probe failed.')
    return {
      supported: true,
      platform: 'win32',
      status: 'info',
      tcp: 'unknown',
      udp: discovery ? 'unknown' : 'ignored',
      activeProfiles: [],
      profiles: [],
      connections: [],
      portRules: [],
      programRules: [],
      queryErrors: [message],
      localNetworkPrivacy: 'not_applicable',
      detail: `Could not inspect Windows Firewall automatically: ${message} Open Windows Security > Firewall & network protection to verify inbound TCP ${options.tcpPort} and UDP ${options.udpPort}.`,
      remediation: [{
        title: 'Verify Windows Firewall manually',
        steps: [
          `Open Windows Security > Firewall & network protection and confirm DSH is allowed on the Private network for TCP ${options.tcpPort}${discovery ? ` and UDP ${options.udpPort}` : ''}.`,
          'Confirm end-to-end reachability from the other computer. This check is read-only.',
        ],
      }],
      note: 'The Windows firewall probe could not run; no firewall settings were changed.',
    }
  }
  try {
    const snapshot = readJsonOutput(result)
    return evaluateWindowsFirewall(snapshot, { tcpPort: options.tcpPort, udpPort: options.udpPort, discovery })
  } catch (error) {
    return {
      supported: true,
      platform: 'win32',
      status: 'info',
      tcp: 'unknown',
      udp: discovery ? 'unknown' : 'ignored',
      activeProfiles: [],
      profiles: [],
      connections: [],
      portRules: [],
      programRules: [],
      queryErrors: [String(error?.message ?? error)],
      localNetworkPrivacy: 'not_applicable',
      detail: `Could not parse the Windows firewall check output: ${error?.message ?? error}`,
      remediation: [{ title: 'Verify Windows Firewall manually', steps: ['Open Windows Security > Firewall & network protection and verify inbound access for DSH, then test from the other computer.'] }],
      note: 'The firewall snapshot was unreadable; no firewall settings were changed.',
    }
  }
}

export async function inspectMacFirewall(options) {
  const discovery = options.discovery !== false
  const command = '/usr/libexec/ApplicationFirewall/socketfilterfw'
  const result = await runFile(options.execFileImpl ?? execFileAsync, command, ['--getglobalstate'], { timeoutMs: options.timeoutMs ?? 5000 })
  let state = 'unknown'
  if (result.ok) {
    const stateMatch = result.stdout.match(/State\s*=\s*(\d+)/i)
    if (stateMatch) state = stateMatch[1] === '0' ? 'disabled' : 'enabled'
    else if (/disabled/i.test(result.stdout)) state = 'disabled'
    else if (/enabled/i.test(result.stdout)) state = 'enabled'
  }
  const status = state === 'disabled' ? 'info' : 'warn'
  const detail = state === 'disabled'
    ? 'The macOS application firewall reports disabled. macOS Local Network privacy permission is still controlled by the user and cannot be queried from this plugin.'
    : state === 'enabled'
      ? 'The macOS application firewall reports enabled. Incoming DSH connections must be allowed in Firewall Options, and Local Network permission must be granted in System Settings; this unprivileged probe cannot confirm either per-app decision.'
      : 'The macOS application firewall state could not be read. Local Network permission and Firewall Options must be confirmed in System Settings.'
  return {
    supported: true,
    platform: 'darwin',
    status,
    tcp: 'unknown',
    udp: discovery ? 'unknown' : 'ignored',
    appFirewallState: state,
    localNetworkPrivacy: 'unverifiable',
    activeProfiles: [],
    profiles: [],
    connections: [],
    portRules: [],
    programRules: [],
    queryErrors: result.ok ? [] : [result.error?.message ?? 'socketfilterfw did not run'],
    detail,
    note: 'macOS Local Network privacy has no supported non-interactive query API. The peer reachability check is the reliable functional confirmation.',
    remediation: [{
      title: 'macOS local network and firewall permissions',
      steps: [
        'Open System Settings > Privacy & Security > Local Network and enable DeepSeek Harness (the app may prompt on first LAN use).',
        'Open System Settings > Network > Firewall > Options and allow incoming connections for DeepSeek Harness if the firewall is enabled.',
        `Then run check_network again and confirm a peer can reach TCP ${options.tcpPort}${discovery ? ` and UDP ${options.udpPort}` : ''}.`,
      ],
    }],
  }
}

export async function inspectLinuxFirewall(options) {
  const discovery = options.discovery !== false
  const execFileImpl = options.execFileImpl ?? execFileAsync
  const base = {
    supported: true,
    platform: 'linux',
    activeProfiles: [],
    profiles: [],
    connections: [],
    portRules: [],
    programRules: [],
    tcp: 'unknown',
    udp: discovery ? 'unknown' : 'ignored',
    localNetworkPrivacy: 'not_applicable',
    note: 'Linux firewall inspection covers ufw and firewalld when readable without elevation. Raw iptables/nftables rules are not inspected.',
  }
  const ufw = await runFile(execFileImpl, 'ufw', ['status'], { timeoutMs: options.timeoutMs ?? 5000 })
  if (ufw.ok && /Status:\s*active/i.test(ufw.stdout)) {
    const lines = ufw.stdout.split(/\r?\n/)
    const allowLine = (port, proto) => lines.some((line) => line.includes(`${port}/${proto}`) && /\bALLOW\b/i.test(line))
    const tcpOk = allowLine(options.tcpPort, 'tcp')
    const udpOk = !discovery || allowLine(options.udpPort, 'udp')
    const inactiveTcp = lines.some((line) => line.includes(`${options.tcpPort}/tcp`) && /\bDENY\b|\bREJECT\b/i.test(line))
    const status = tcpOk && udpOk ? 'pass' : 'warn'
    return {
      ...base,
      status,
      tcp: tcpOk ? 'allowed' : inactiveTcp ? 'blocked' : 'unknown',
      udp: !discovery ? 'ignored' : udpOk ? 'allowed' : 'unknown',
      detail: `ufw is active. TCP ${options.tcpPort}: ${tcpOk ? 'allowed' : 'no ALLOW rule detected'}; UDP ${options.udpPort}: ${!discovery ? 'discovery disabled' : udpOk ? 'allowed' : 'no ALLOW rule detected'}.`,
      queryErrors: [],
      ...(status !== 'pass' ? {
        remediation: [{
          title: 'ufw inbound access',
          steps: [
            `Run with administrator privileges: sudo ufw allow ${options.tcpPort}/tcp`,
            ...(discovery && !udpOk ? [`Run with administrator privileges: sudo ufw allow ${options.udpPort}/udp`] : []),
            'Then run check_network again and test from the other computer. This check is read-only.',
          ],
        }],
      } : {}),
    }
  }
  const firewalld = await runFile(execFileImpl, 'firewall-cmd', ['--state'], { timeoutMs: options.timeoutMs ?? 5000 })
  if (firewalld.ok && /running/i.test(firewalld.stdout)) {
    const tcpQuery = await runFile(execFileImpl, 'firewall-cmd', [`--query-port=${options.tcpPort}/tcp`], { timeoutMs: options.timeoutMs ?? 5000 })
    const udpQuery = discovery
      ? await runFile(execFileImpl, 'firewall-cmd', [`--query-port=${options.udpPort}/udp`], { timeoutMs: options.timeoutMs ?? 5000 })
      : { ok: true, stdout: 'ignored' }
    const tcpOk = tcpQuery.ok && /^yes/i.test(tcpQuery.stdout.trim())
    const udpOk = !discovery || (udpQuery.ok && /^yes/i.test(udpQuery.stdout.trim()))
    const ok = tcpOk && udpOk
    return {
      ...base,
      status: ok ? 'pass' : 'warn',
      tcp: tcpOk ? 'allowed' : 'unknown',
      udp: !discovery ? 'ignored' : udpOk ? 'allowed' : 'unknown',
      detail: `firewalld is running. TCP ${options.tcpPort}: ${tcpOk ? 'allowed' : 'not confirmed'}; UDP ${options.udpPort}: ${!discovery ? 'discovery disabled' : udpOk ? 'allowed' : 'not confirmed'}.`,
      queryErrors: [],
      ...(!ok ? {
        remediation: [{
          title: 'firewalld inbound access',
          steps: [
            `Run with administrator privileges: sudo firewall-cmd --permanent --add-port=${options.tcpPort}/tcp`,
            ...(discovery && !udpOk ? [`Run with administrator privileges: sudo firewall-cmd --permanent --add-port=${options.udpPort}/udp`] : []),
            'Then run: sudo firewall-cmd --reload',
            'Re-run check_network and confirm reachability from the other computer. This check is read-only.',
          ],
        }],
      } : {}),
    }
  }
  return {
    ...base,
    status: 'info',
    detail: 'No active ufw or firewalld policy could be confirmed without elevation. Other Linux firewall backends are not inspected automatically.',
    queryErrors: [],
    remediation: [{
      title: 'Verify Linux firewall rules',
      steps: [
        `Confirm your firewall allows inbound TCP ${options.tcpPort}${discovery ? ` and UDP ${options.udpPort}` : ''} from the LAN.`,
        'If you use ufw: sudo ufw allow <port>/tcp and/or sudo ufw allow <port>/udp.',
        'If you use firewalld: sudo firewall-cmd --permanent --add-port=<port>/tcp and/or --add-port=<port>/udp, then sudo firewall-cmd --reload.',
      ],
    }],
  }
}

/** Read-only OS firewall probe. Never requests elevation or changes rules. */
export async function inspectOsFirewall(options) {
  switch (options.platform) {
    case 'win32':
      return inspectWindowsFirewall(options)
    case 'darwin':
      return inspectMacFirewall(options)
    case 'linux':
      return inspectLinuxFirewall(options)
    default:
      return {
        supported: false,
        platform: options.platform,
        status: 'info',
        tcp: 'unknown',
        udp: options.discovery !== false ? 'unknown' : 'ignored',
        activeProfiles: [],
        profiles: [],
        connections: [],
        portRules: [],
        programRules: [],
        queryErrors: [],
        localNetworkPrivacy: 'unverifiable',
        detail: `No automatic firewall inspection is implemented for platform ${options.platform}. Verify inbound access for TCP ${options.tcpPort} and UDP ${options.udpPort} manually.`,
        remediation: [{
          title: 'Verify OS firewall manually',
          steps: [`Allow DSH inbound TCP ${options.tcpPort}${options.discovery !== false ? ` and UDP ${options.udpPort}` : ''} on trusted LAN profiles, then confirm reachability from a peer.`],
        }],
        note: 'This platform has no automated firewall probe.',
      }
  }
}
