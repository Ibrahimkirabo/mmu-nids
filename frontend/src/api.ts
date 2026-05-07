export type Role = 'admin' | 'analyst' | 'viewer'

export type Alert = {
  id: number
  timestamp: string
  source_ip: string
  destination_ip: string
  classification: 'benign' | 'suspicious' | 'attack'
  severity: 'low' | 'medium' | 'high' | 'critical'
  confidence: number
  reason: string
  status: 'new' | 'investigating' | 'confirmed' | 'false_positive' | 'resolved'
  feedback: 'unreviewed' | 'true_positive' | 'false_positive'
}

export type Metrics = {
  total_alerts: number
  attack_alerts: number
  suspicious_alerts: number
  false_positive_feedback: number
  precision_proxy: number
  unique_patterns?: number
  dedup_cache_size?: number
  total_incidents?: number
  active_incidents?: number
  resolved_incidents?: number
  prevention_enabled?: number
  prevention_blocked_ips?: number
  prevention_suppressed_packets_session?: number
}

export type PreventionStatus = {
  enabled: boolean
  suppress_analysis_for_blocked: boolean
  auto_block_enabled: boolean
  auto_block_min_severity: 'low' | 'medium' | 'high' | 'critical'
  auto_block_attack_only: boolean
  blocked_count: number
  blocked: Record<string, { reason: string; added_at: string; trigger: string }>
  suppressed_packets_session: number
}

/** Backend host, e.g. http://127.0.0.1:8080 */
const runtimeHost = typeof window !== 'undefined' ? window.location.hostname : '127.0.0.1'
const API_BASE = import.meta.env.VITE_API_BASE || `http://${runtimeHost}:8080`

/**
 * SDD: Base URL http://<host>:8080/api/v1/
 * Set VITE_API_PREFIX=/api to use legacy paths only.
 */
const API_PREFIX = import.meta.env.VITE_API_PREFIX ?? '/api/v1'

function apiUrl(path: string): string {
  const p = path.startsWith('/') ? path : `/${path}`
  return `${API_BASE}${API_PREFIX}${p}`
}

async function fetchWithTimeout(url: string, init: RequestInit = {}, timeoutMs = 12000): Promise<Response> {
  const ctrl = new AbortController()
  const t = window.setTimeout(() => ctrl.abort(), timeoutMs)
  try {
    return await fetch(url, { ...init, signal: ctrl.signal })
  } finally {
    window.clearTimeout(t)
  }
}

function withNetworkHint(err: unknown): never {
  if (err instanceof DOMException && err.name === 'AbortError') {
    throw new Error(`Request timed out contacting backend at ${API_BASE}. Check network access and backend status.`)
  }
  if (err instanceof TypeError) {
    throw new Error(`Failed to fetch backend at ${API_BASE}. Ensure backend is running and VITE_API_BASE is correct.`)
  }
  throw err instanceof Error ? err : new Error(String(err))
}

export async function login(username: string, password: string): Promise<{ access_token: string; token_type: string }> {
  const body = new URLSearchParams()
  body.set('username', username)
  body.set('password', password)

  let res: Response
  try {
    res = await fetchWithTimeout(apiUrl('/auth/login'), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body
    }, 12000)
  } catch (err) {
    withNetworkHint(err)
  }

  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`Login failed (${res.status}): ${text}`)
  }
  return res.json()
}

export async function getMe(token: string): Promise<{ username: string; role: Role; is_active: boolean }> {
  let res: Response
  try {
    res = await fetchWithTimeout(apiUrl('/auth/me'), {
      headers: { Authorization: `Bearer ${token}` }
    }, 10000)
  } catch (err) {
    withNetworkHint(err)
  }
  if (!res.ok) throw new Error(`/auth/me failed (${res.status})`)
  return res.json()
}

export async function registerAccount(payload: {
  username: string
  password: string
  email: string
}): Promise<{ message: string }> {
  let res: Response
  try {
    res = await fetch(apiUrl('/auth/register'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    })
  } catch (err) {
    withNetworkHint(err)
  }
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`Create account failed (${res.status}): ${text}`)
  }
  return res.json()
}

export async function requestPasswordReset(
  username_or_email: string
): Promise<{ message: string; expires_in_minutes?: number; email_hint?: string }> {
  let res: Response
  try {
    res = await fetch(apiUrl('/auth/forgot-password/request'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username_or_email })
    })
  } catch (err) {
    withNetworkHint(err)
  }
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`Forgot password request failed (${res.status}): ${text}`)
  }
  return res.json()
}

export async function verifyOtpAndResetPassword(
  email: string,
  otp: string,
  new_password: string
): Promise<{ message: string }> {
  let res: Response
  try {
    res = await fetch(apiUrl('/auth/forgot-password/verify-otp'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, otp, new_password })
    })
  } catch (err) {
    withNetworkHint(err)
  }
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`OTP verification failed (${res.status}): ${text}`)
  }
  return res.json()
}

export async function getMetrics(token: string): Promise<Metrics> {
  const res = await fetch(apiUrl('/metrics'), {
    headers: { Authorization: `Bearer ${token}` }
  })
  if (!res.ok) throw new Error(`metrics failed (${res.status})`)
  return res.json()
}

export async function getPreventionStatus(token: string): Promise<PreventionStatus> {
  const res = await fetch(apiUrl('/prevention/status'), {
    headers: { Authorization: `Bearer ${token}` }
  })
  if (!res.ok) throw new Error(`prevention status failed (${res.status})`)
  return res.json()
}

export async function patchPreventionConfig(
  token: string,
  payload: Partial<
    Pick<
      PreventionStatus,
      | 'enabled'
      | 'suppress_analysis_for_blocked'
      | 'auto_block_enabled'
      | 'auto_block_min_severity'
      | 'auto_block_attack_only'
    >
  >
): Promise<PreventionStatus> {
  const res = await fetch(apiUrl('/prevention/config'), {
    method: 'PATCH',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  })
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`prevention config failed (${res.status}): ${text}`)
  }
  return res.json()
}

export async function preventionBlockIp(
  token: string,
  payload: { ip: string; reason?: string }
): Promise<{ message: string; ip: string }> {
  const res = await fetch(apiUrl('/prevention/block'), {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ ip: payload.ip, reason: payload.reason ?? 'Manual block' })
  })
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`prevention block failed (${res.status}): ${text}`)
  }
  return res.json()
}

export async function preventionUnblockIp(
  token: string,
  ip: string
): Promise<{ message: string; ip: string }> {
  const res = await fetch(apiUrl(`/prevention/block/${encodeURIComponent(ip)}`), {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${token}` }
  })
  if (!res.ok) throw new Error(`prevention unblock failed (${res.status})`)
  return res.json()
}

export async function preventionClearAllBlocks(token: string): Promise<{ removed: number }> {
  const res = await fetch(apiUrl('/prevention/block/clear'), {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` }
  })
  if (!res.ok) throw new Error(`prevention clear failed (${res.status})`)
  return res.json()
}

export async function getAlerts(token: string): Promise<Alert[]> {
  const res = await fetch(apiUrl('/alerts?limit=5000'), {
    headers: { Authorization: `Bearer ${token}` }
  })
  if (!res.ok) throw new Error(`alerts failed (${res.status})`)
  return res.json()
}

export async function getAlert(token: string, alert_id: number): Promise<Alert> {
  const res = await fetch(apiUrl(`/alerts/${alert_id}`), {
    headers: { Authorization: `Bearer ${token}` }
  })
  if (!res.ok) throw new Error(`alert detail failed (${res.status})`)
  return res.json()
}

export async function submitFeedback(
  token: string,
  payload: { alert_id: number; label: 'true_positive' | 'false_positive' }
): Promise<{ message: string }> {
  const res = await fetch(apiUrl('/alerts/feedback'), {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  })
  if (!res.ok) throw new Error(`feedback failed (${res.status})`)
  return res.json()
}

export async function patchAlertStatus(
  token: string,
  payload: { status: Alert['status'] } & { alert_id: number }
): Promise<{ message: string }> {
  const res = await fetch(apiUrl(`/alerts/${payload.alert_id}/status`), {
    method: 'PATCH',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ status: payload.status })
  })
  if (!res.ok) throw new Error(`status update failed (${res.status})`)
  return res.json()
}

// ── LIVE CAPTURE (network_routes prefix is /api/network directly on the app) ──

function captureUrl(path: string): string {
  return `${API_BASE}/api/network${path}`
}

export type NicInfo = {
  name: string
  type: string           // 'ethernet' | 'wireless'
  ip_address: string
  mac_address: string
  speed: string
  is_active: boolean
  gateway: string
  netmask: string
}

export type DPIFinding = {
  ts: string
  kind: string
  severity: string
  summary: string
  src_ip: string
  dst_ip: string
  sport: number
  dport: number
  detail: Record<string, unknown>
}

export type DPIStatus = {
  enabled: boolean
  stats: Record<string, number>
  recent_findings: DPIFinding[]
  notes: string[]
}

/** Promiscuous mode (SPAN / mirrored traffic visibility) — from `ip link` / live capture */
export type PromiscuousCaptureInfo = {
  active: boolean
  managed_by_nids: boolean
  last_error: string | null
  interface: string | null
}

export type StartCaptureResult = {
  message: string
  status: string
  promisc?: {
    requested: boolean
    applied_ok: boolean | null
    error: string | null
  }
}

export type CaptureStatus = {
  is_running: boolean
  monitoring_interface: string | null
  capture_mode: string
  active_flows: number
  total_alerts: number
  unresolved_alerts: number
  connection_rate: number
  last_analysis: string
  total_packets: number
  total_bytes: number
  ip_packets: number
  non_ip_packets: number
  transport_packets: {
    tcp: number
    udp: number
    icmp: number
  }
  control_frames: {
    arp: number
    lldp: number
    stp: number
    cdp: number
    other: number
  }
  last_packet_seen: string | null
  pcap?: {
    available: boolean
    filename: string | null
    path?: string | null
    packets_written: number
  }
  dpi?: DPIStatus
  promiscuous?: PromiscuousCaptureInfo
  dropped_packets?: { drop_in: number; drop_out: number; err_in: number; err_out: number }
  prevention?: PreventionStatus
}

export type SensorHealth = {
  sensor_running: boolean
  monitoring_interface: string | null
  cpu_percent: number
  memory_percent: number
  process_rss_mb: number
  threads: number
  uptime_seconds: number
  dropped_packets: {
    drop_in: number
    drop_out: number
    err_in: number
    err_out: number
  }
}

export type TopologyNode = {
  id: string
  label: string
  ip: string
  type: 'sensor' | 'host'
  affected: boolean
  open_ports?: number[]
}

export type TopologyEdge = {
  source: string
  target: string
  affected: boolean
}

export type TopologySnapshot = {
  sensor_interface: string | null
  sensor_ip: string
  nodes: TopologyNode[]
  edges: (TopologyEdge & { weight?: number })[]
  affected_ips: string[]
  alerts_considered: number
  flows_considered?: number
  map_basis?: string
}

export type TopologyNodeDetails = {
  node_ip: string
  flow_count: number
  bytes_total: number
  top_peers: Array<{ ip: string; connections: number }>
  alert_summary: {
    total: number
    severity: Record<string, number>
    classification: Record<string, number>
  }
  recent_alerts: Array<{
    id: number
    timestamp: string
    source_ip: string
    destination_ip: string
    classification: 'benign' | 'suspicious' | 'attack'
    severity: 'low' | 'medium' | 'high' | 'critical'
    reason: string
    status: Alert['status']
  }>
}

export type BlastRadius = {
  total_alerts: number
  areas: Array<{
    subnet: string
    host_count: number
    alerts: number
    attack: number
    suspicious: number
    critical: number
    hosts: string[]
    vlan: string | null
  }>
}

export async function getNetworkInterfaces(): Promise<NicInfo[]> {
  let res: Response
  try {
    res = await fetch(captureUrl('/interfaces'))
  } catch (err) {
    withNetworkHint(err)
  }
  if (!res.ok) throw new Error(`interfaces failed (${res.status})`)
  return res.json()
}

export async function startCapture(
  interfaceName: string,
  options?: { promisc?: boolean }
): Promise<StartCaptureResult> {
  const promisc = options?.promisc !== false
  const q = `?promisc=${promisc ? 'true' : 'false'}`
  let res: Response
  try {
    res = await fetch(captureUrl(`/interface/${encodeURIComponent(interfaceName)}/start${q}`), {
      method: 'POST'
    })
  } catch (err) {
    withNetworkHint(err)
  }
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`start capture failed (${res.status}): ${text}`)
  }
  return res.json()
}

export async function setPromiscuousMode(
  interfaceName: string,
  enabled: boolean
): Promise<{ interface: string; promiscuous_active: boolean; enabled: boolean }> {
  let res: Response
  try {
    res = await fetch(captureUrl(`/interface/${encodeURIComponent(interfaceName)}/promisc`), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled })
    })
  } catch (err) {
    withNetworkHint(err)
  }
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`promiscuous mode failed (${res.status}): ${text}`)
  }
  return res.json()
}

export async function stopCapture(interfaceName: string): Promise<{ message: string; status: string }> {
  let res: Response
  try {
    res = await fetch(captureUrl(`/interface/${encodeURIComponent(interfaceName)}/stop`), {
      method: 'POST'
    })
  } catch (err) {
    withNetworkHint(err)
  }
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`stop capture failed (${res.status}): ${text}`)
  }
  return res.json()
}

export async function getCaptureStatus(): Promise<CaptureStatus> {
  let res: Response
  try {
    res = await fetch(captureUrl('/monitoring/status'))
  } catch (err) {
    withNetworkHint(err)
  }
  if (!res.ok) throw new Error(`capture status failed (${res.status})`)
  return res.json()
}

export async function getSensorHealth(): Promise<SensorHealth> {
  let res: Response
  try {
    res = await fetch(captureUrl('/sensor/health'))
  } catch (err) {
    withNetworkHint(err)
  }
  if (!res.ok) throw new Error(`sensor health failed (${res.status})`)
  return res.json()
}

export async function getTopology(): Promise<TopologySnapshot> {
  let res: Response
  try {
    res = await fetch(captureUrl('/topology'))
  } catch (err) {
    withNetworkHint(err)
  }
  if (!res.ok) throw new Error(`topology failed (${res.status})`)
  return res.json()
}

export async function getTopologyNodeDetails(nodeIp: string): Promise<TopologyNodeDetails> {
  let res: Response
  try {
    res = await fetch(captureUrl(`/topology/node/${encodeURIComponent(nodeIp)}`))
  } catch (err) {
    withNetworkHint(err)
  }
  if (!res.ok) throw new Error(`topology node details failed (${res.status})`)
  return res.json()
}

export async function getBlastRadius(): Promise<BlastRadius> {
  let res: Response
  try {
    res = await fetch(captureUrl('/topology/blast-radius'))
  } catch (err) {
    withNetworkHint(err)
  }
  if (!res.ok) throw new Error(`blast radius failed (${res.status})`)
  return res.json()
}

export async function downloadLatestPcapCapture(
  filenameHint = 'forensic_capture.pcap'
): Promise<void> {
  const res = await fetch(captureUrl('/capture/pcap/latest'))
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`pcap download failed (${res.status}): ${text}`)
  }
  const blob = await res.blob()
  const cd = res.headers.get('content-disposition') || ''
  const match = cd.match(/filename="?([^"]+)"?/)
  const filename = match?.[1] || filenameHint
  const objectUrl = window.URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = objectUrl
  a.download = filename
  a.style.display = 'none'
  document.body.appendChild(a)
  a.click()
  a.remove()
  window.URL.revokeObjectURL(objectUrl)
}

export async function getInterfaceStats(interfaceName: string): Promise<Record<string, unknown>> {
  let res: Response
  try {
    res = await fetch(captureUrl(`/interface/${encodeURIComponent(interfaceName)}/stats`))
  } catch (err) {
    withNetworkHint(err)
  }
  if (!res.ok) throw new Error(`interface stats failed (${res.status})`)
  return res.json()
}

export type PermissionStatus = {
  has_permission: boolean
  python_exe: string
  setup_once_command: string
  sudoers_line: string
  message: string
}

export type GrantResult = {
  success: boolean
  already_granted: boolean
  needs_sudoers?: boolean
  needs_restart?: boolean
  message: string
  setup_once_command?: string
  sudoers_line?: string
  stderr?: string
}

export async function checkCapturePermission(): Promise<PermissionStatus> {
  let res: Response
  try {
    res = await fetch(captureUrl('/capture/permission'))
  } catch (err) {
    withNetworkHint(err)
  }
  if (!res.ok) throw new Error(`permission check failed (${res.status})`)
  return res.json()
}

export async function grantCapturePermission(): Promise<GrantResult> {
  let res: Response
  try {
    res = await fetch(captureUrl('/capture/grant'), { method: 'POST' })
  } catch (err) {
    withNetworkHint(err)
  }
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`grant permission failed (${res.status}): ${text}`)
  }
  return res.json()
}

export type PromiscPermissionStatus = {
  sudo_ip_available: boolean
  ip_bin: string
  setup_once_command: string
  sudoers_drop_in: string
}

export async function checkPromiscPermission(): Promise<PromiscPermissionStatus> {
  let res: Response
  try {
    res = await fetch(captureUrl('/promisc/permission'))
  } catch (err) {
    withNetworkHint(err)
  }
  if (!res.ok) throw new Error(`promisc permission check failed (${res.status})`)
  return res.json()
}

// ── RECORDS EXPORT & REPORTS ──

export type ExportResult = {
  message: string
  kind: string
  format: string
  count: number
  filename: string
  download_url: string
}

export type ReportResult = {
  message: string
  report_id: string
  filename: string
  download_url: string
}

export async function exportRecords(
  token: string,
  opts: {
    kind: 'alerts' | 'incidents'
    format?: 'csv' | 'json'
    status?: string
    severity?: string
    classification?: string
    source_ip?: string
    start_time?: string
    end_time?: string
    limit?: number
  }
): Promise<ExportResult> {
  const params = new URLSearchParams()
  params.set('kind', opts.kind)
  params.set('format', opts.format ?? 'csv')
  if (opts.status) params.set('status', opts.status)
  if (opts.severity) params.set('severity', opts.severity)
  if (opts.classification) params.set('classification', opts.classification)
  if (opts.source_ip) params.set('source_ip', opts.source_ip)
  if (opts.start_time) params.set('start_time', opts.start_time)
  if (opts.end_time) params.set('end_time', opts.end_time)
  if (opts.limit) params.set('limit', String(opts.limit))

  const res = await fetch(apiUrl(`/records/export?${params.toString()}`), {
    headers: { Authorization: `Bearer ${token}` }
  })
  if (!res.ok) throw new Error(`export failed (${res.status})`)
  return res.json()
}

export async function generateReport(
  token: string,
  opts: {
    report_type?: 'summary' | 'alerts' | 'incidents'
    start_time?: string
    end_time?: string
  }
): Promise<ReportResult> {
  const params = new URLSearchParams()
  params.set('report_type', opts.report_type ?? 'summary')
  if (opts.start_time) params.set('start_time', opts.start_time)
  if (opts.end_time) params.set('end_time', opts.end_time)

  const res = await fetch(apiUrl(`/reports/generate?${params.toString()}`), {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` }
  })
  if (!res.ok) throw new Error(`report generation failed (${res.status})`)
  return res.json()
}

export async function resetRecords(token: string): Promise<{
  message: string
  alerts_cleared: number
  incidents_cleared: number
  samples_cleared: number
}> {
  const primaryUrl = apiUrl('/records/reset')
  const fallbackUrl = `${API_BASE}${API_PREFIX === '/api/v1' ? '/api' : '/api/v1'}/records/reset`
  const headers = { Authorization: `Bearer ${token}` }

  let res = await fetch(primaryUrl, { method: 'POST', headers })
  if (res.status === 404) {
    // Backward-compatible fallback if backend is mounted on the other prefix.
    res = await fetch(fallbackUrl, { method: 'POST', headers })
  }
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`records reset failed (${res.status}) at ${res.url}: ${text}`)
  }
  return res.json()
}

export function downloadUrl(path: string): string {
  return `${API_BASE}${API_PREFIX}${path}`
}

export async function downloadWithAuth(
  token: string,
  download_path: string,
  filename: string
): Promise<void> {
  const url = download_path.startsWith('http')
    ? download_path
    : `${API_BASE}${download_path}`

  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${token}` }
  })
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`download failed (${res.status}): ${text}`)
  }

  const blob = await res.blob()
  const objectUrl = window.URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = objectUrl
  a.download = filename
  a.style.display = 'none'
  document.body.appendChild(a)
  a.click()
  a.remove()
  window.URL.revokeObjectURL(objectUrl)
}

export type SignatureRule = {
  id: string
  name: string
  pattern: string
  severity: 'low' | 'medium' | 'high' | 'critical'
  enabled: boolean
  description?: string
  protocol?: 'any' | 'tcp' | 'udp' | 'icmp' | 'ip'
  source_cidr?: string
  destination_cidr?: string
  source_port?: string
  destination_port?: string
  direction?: 'any' | 'inbound' | 'outbound' | 'lateral'
  action?: 'alert' | 'drop' | 'reject' | 'log'
  updated_at?: string
}

export async function getSignatureRules(token: string): Promise<SignatureRule[]> {
  const res = await fetch(apiUrl('/rules/signatures'), {
    headers: { Authorization: `Bearer ${token}` }
  })
  if (!res.ok) throw new Error(`list signatures failed (${res.status})`)
  return res.json()
}

export async function upsertSignatureRule(
  token: string,
  payload: {
    id?: string
    name: string
    pattern: string
    severity: SignatureRule['severity']
    enabled: boolean
    description?: string
    protocol?: SignatureRule['protocol']
    source_cidr?: string
    destination_cidr?: string
    source_port?: string
    destination_port?: string
    direction?: SignatureRule['direction']
    action?: SignatureRule['action']
  }
): Promise<SignatureRule> {
  const res = await fetch(apiUrl('/rules/signatures'), {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  })
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`save signature failed (${res.status}): ${text}`)
  }
  return res.json()
}

export async function deleteSignatureRule(token: string, ruleId: string): Promise<void> {
  const res = await fetch(apiUrl(`/rules/signatures/${encodeURIComponent(ruleId)}`), {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${token}` }
  })
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`delete signature failed (${res.status}): ${text}`)
  }
}

export async function updateSignatureFeed(token: string): Promise<{ message: string; count: number }> {
  const res = await fetch(apiUrl('/rules/signatures/update'), {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` }
  })
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`signature update failed (${res.status}): ${text}`)
  }
  return res.json()
}

export async function exportSignatureRules(
  token: string,
  format: 'json' | 'suricata'
): Promise<void> {
  const url = apiUrl(`/rules/signatures/export?format=${format}`)
  const filename = `signatures_export.${format === 'json' ? 'json' : 'rules'}`
  await downloadWithAuth(token, url, filename)
}

export async function importSignatureRules(
  token: string,
  file: File,
  mode: 'merge' | 'replace'
): Promise<{ message: string; imported: number; total: number }> {
  const form = new FormData()
  form.append('file', file)
  const res = await fetch(apiUrl(`/rules/signatures/import?mode=${mode}`), {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
    body: form
  })
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`signature import failed (${res.status}): ${text}`)
  }
  return res.json()
}

export type SignatureSimulationInput = {
  source_ip: string
  destination_ip: string
  source_port: number
  destination_port: number
  protocol: 'tcp' | 'udp' | 'icmp' | 'ip'
  monitor_ip?: string
}

export type SignatureSimulationResult = {
  input: SignatureSimulationInput
  matches: Array<{
    id: string
    name: string
    severity: SignatureRule['severity']
    action?: SignatureRule['action']
    pattern: string
    protocol?: SignatureRule['protocol']
    source_cidr?: string
    destination_cidr?: string
    source_port?: string
    destination_port?: string
    direction?: SignatureRule['direction']
  }>
  match_count: number
  predicted_severity: SignatureRule['severity']
  predicted_classification: 'benign' | 'suspicious' | 'attack'
}

export async function simulateSignatureMatch(
  token: string,
  payload: SignatureSimulationInput
): Promise<SignatureSimulationResult> {
  const res = await fetch(apiUrl('/rules/signatures/simulate'), {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  })
  if (!res.ok) {
    const text = await res.text().catch(() => '')
    throw new Error(`signature simulation failed (${res.status}): ${text}`)
  }
  return res.json()
}
