import React, { useEffect, useMemo, useRef, useState } from 'react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis
} from 'recharts'
import {
  Alert, CaptureStatus, checkCapturePermission, checkPromiscPermission,
  downloadLatestPcapCapture, downloadWithAuth, exportRecords, ExportResult, generateReport,
  exportSignatureRules, getAlert, getAlerts, getBlastRadius, getCaptureStatus, getMe, getMetrics, getNetworkInterfaces, getSensorHealth, getSignatureRules, getTopology, getTopologyNodeDetails, importSignatureRules,
  simulateSignatureMatch,
  GrantResult, grantCapturePermission, login, Metrics,
  NicInfo, patchAlertStatus, patchPreventionConfig, PermissionStatus, preventionBlockIp, preventionClearAllBlocks,
  preventionUnblockIp, PromiscPermissionStatus, ReportResult, Role,
  resetRecords, SensorHealth, setPromiscuousMode, SignatureRule, startCapture, stopCapture, submitFeedback,
  TopologyNodeDetails, TopologySnapshot, updateSignatureFeed, upsertSignatureRule, deleteSignatureRule
} from './api'
import Login from './components/Login'

type Page = 'alerts' | 'metrics' | 'notifications' | 'detail' | 'capture' | 'reports' | 'topology'
type FilterSeverity = Alert['severity'] | 'all'
type FilterStatus = Alert['status'] | 'all'
type FilterClass = Alert['classification'] | 'all'
type ToastKind = 'info' | 'warning' | 'danger'
type ToastItem = { id: number; kind: ToastKind; title: string; message: string }
type NotificationSettings = {
  soundsEnabled: boolean
  onlyAttackSound: boolean
  doNotDisturb: boolean
}
const SETTINGS_KEY = 'nids_notification_settings'

function formatTime(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString()
}

function confidencePct(value: number): string {
  return `${Math.round(value * 100)}%`
}

function minutesAgo(iso: string | null): string {
  if (!iso) return 'No alert data yet'
  const ms = Date.now() - new Date(iso).getTime()
  if (Number.isNaN(ms) || ms < 0) return 'Unknown'
  const mins = Math.floor(ms / 60000)
  if (mins < 1) return 'Just now'
  if (mins < 60) return `${mins}m ago`
  const hrs = Math.floor(mins / 60)
  if (hrs < 24) return `${hrs}h ago`
  const days = Math.floor(hrs / 24)
  return `${days}d ago`
}

function humanizeReason(reason: string): string {
  if (!reason) return 'Unusual traffic behavior detected by the model.'
  return reason
    .replace(/NSL-KDD model confidence score/gi, 'Model confidence')
    .replace(/Correlated risk score after context weighting/gi, 'Correlated risk score')
    .replace(/Traffic pattern appears atypical based on model analysis/gi, 'Traffic behavior differs from normal baseline')
    .replace(/Detected SYN traffic targeting high-risk port/gi, 'High-risk SYN targeting port')
    .replace(/Connection involves commonly abused service port/gi, 'Traffic targeted commonly abused service port')
    .replace(/Multiple failed authentication attempts suggest brute-force behavior/gi, 'Repeated login failures suggest brute-force activity')
    .replace(/\s+/g, ' ')
    .trim()
}

function classificationPillClass(classification: Alert['classification']): string {
  if (classification === 'attack') return 'pill pill-attack'
  if (classification === 'suspicious') return 'pill pill-suspicious'
  return 'pill pill-benign'
}

function severityPillClass(severity: Alert['severity']): string {
  if (severity === 'critical') return 'pill pill-critical'
  if (severity === 'high') return 'pill pill-high'
  if (severity === 'medium') return 'pill pill-medium'
  return 'pill pill-low'
}

function UserMenu(props: { username: string; role: Role; onLogout: () => void; compact?: boolean }) {
  const [open, setOpen] = useState(false)
  const menuRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    if (!open) return
    const onOutside = (ev: MouseEvent) => {
      if (!menuRef.current?.contains(ev.target as Node)) {
        setOpen(false)
      }
    }
    window.addEventListener('mousedown', onOutside)
    return () => window.removeEventListener('mousedown', onOutside)
  }, [open])

  return (
    <div className={`dropdown user-menu ${open ? 'show' : ''}`} ref={menuRef}>
      <button className="btn dropdown-toggle user-menu-toggle" type="button" onClick={() => setOpen((v) => !v)}>
        <span className="user-menu-icon" aria-hidden="true">👤</span>
        {!props.compact ? <span>{props.username}</span> : null}
      </button>
      <div className={`dropdown-menu dropdown-menu-end ${open ? 'show' : ''}`}>
        <div className="dropdown-item-text">
          <div style={{ fontWeight: 700 }}>{props.username}</div>
          <div className="muted">Role: {props.role}</div>
        </div>
        <div className="dropdown-divider" />
        <button
          className="dropdown-item user-menu-logout"
          type="button"
          onClick={() => {
            setOpen(false)
            props.onLogout()
          }}
        >
          Logout
        </button>
      </div>
    </div>
  )
}

export default function App() {
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    const saved = localStorage.getItem('nids_theme')
    return saved === 'light' ? 'light' : 'dark'
  })
  const [palette, setPalette] = useState<'blue' | 'emerald' | 'violet'>(() => {
    const saved = localStorage.getItem('nids_palette')
    return saved === 'emerald' || saved === 'violet' ? saved : 'blue'
  })
  const [token, setToken] = useState<string | null>(localStorage.getItem('nids_token'))
  const [role, setRole] = useState<Role | null>(null)
  const [username, setUsername] = useState<string>('user')
  /** True while validating token and loading /auth/me + dashboard data */
  const [sessionLoading, setSessionLoading] = useState(() => !!localStorage.getItem('nids_token'))
  const [page, setPage] = useState<Page>('alerts')

  const [metrics, setMetrics] = useState<Metrics | null>(null)
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [detail, setDetail] = useState<Alert | null>(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [search, setSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState<FilterSeverity>('all')
  const [statusFilter, setStatusFilter] = useState<FilterStatus>('all')
  const [classFilter, setClassFilter] = useState<FilterClass>('all')
  const [criticalOnly, setCriticalOnly] = useState(false)
  const [toastQueue, setToastQueue] = useState<ToastItem[]>([])
  const [activeToast, setActiveToast] = useState<ToastItem | null>(null)
  const [notifSettings, setNotifSettings] = useState<NotificationSettings>(() => {
    try {
      const raw = localStorage.getItem(SETTINGS_KEY)
      if (!raw) return { soundsEnabled: true, onlyAttackSound: false, doNotDisturb: false }
      const parsed = JSON.parse(raw) as Partial<NotificationSettings>
      return {
        soundsEnabled: parsed.soundsEnabled ?? true,
        onlyAttackSound: parsed.onlyAttackSound ?? false,
        doNotDisturb: parsed.doNotDisturb ?? false
      }
    } catch {
      return { soundsEnabled: true, onlyAttackSound: false, doNotDisturb: false }
    }
  })

  // ── Live capture state ──
  const [nics, setNics] = useState<NicInfo[]>([])
  const [nicsLoading, setNicsLoading] = useState(false)
  const [selectedNic, setSelectedNic] = useState('')
  const [captureStatus, setCaptureStatus] = useState<CaptureStatus | null>(null)
  const [captureTimeline, setCaptureTimeline] = useState<Array<{
    label: string
    pps: number
    ip: number
    nonIp: number
    arp: number
    lldp: number
    stp: number
    cdp: number
    other: number
  }>>([])
  const [captureLoading, setCaptureLoading] = useState(false)
  const [pcapDownloadLoading, setPcapDownloadLoading] = useState(false)
  const [captureError, setCaptureError] = useState<string | null>(null)
  const capturePollerRef = useRef<ReturnType<typeof setInterval> | null>(null)
  const lastCaptureSnapshotRef = useRef<{ ts: number; total: number } | null>(null)
  // permission
  const [permStatus, setPermStatus] = useState<PermissionStatus | null>(null)
  const [permChecking, setPermChecking] = useState(false)
  const [grantResult, setGrantResult] = useState<GrantResult | null>(null)
  const [grantLoading, setGrantLoading] = useState(false)
  const [setupExpanded, setSetupExpanded] = useState(false)
  const [setupCopied, setSetupCopied] = useState(false)
  const [promiscForCapture, setPromiscForCapture] = useState(true)
  const [promiscManualLoading, setPromiscManualLoading] = useState(false)
  const [promiscWarning, setPromiscWarning] = useState<string | null>(null)
  const [promiscPerm, setPromiscPerm] = useState<PromiscPermissionStatus | null>(null)
  const [promiscPermChecking, setPromiscPermChecking] = useState(false)
  const [promiscSetupExpanded, setPromiscSetupExpanded] = useState(false)
  const [promiscSetupCopied, setPromiscSetupCopied] = useState(false)

  // ── Reports / export state ──
  const [exportLoading, setExportLoading] = useState(false)
  const [exportResult, setExportResult] = useState<ExportResult | null>(null)
  const [reportLoading, setReportLoading] = useState(false)
  const [reportResult, setReportResult] = useState<ReportResult | null>(null)
  const [reportHistory, setReportHistory] = useState<ReportResult[]>([])
  const [exportHistory, setExportHistory] = useState<ExportResult[]>([])
  const [rptType, setRptType] = useState<'summary' | 'alerts' | 'incidents'>('summary')
  const [expKind, setExpKind] = useState<'alerts' | 'incidents'>('alerts')
  const [expFormat, setExpFormat] = useState<'csv' | 'json'>('csv')
  const [expSeverity, setExpSeverity] = useState('')
  const [expClassification, setExpClassification] = useState('')
  const [expStatus, setExpStatus] = useState('')
  const [expSourceIp, setExpSourceIp] = useState('')
  const [reportsError, setReportsError] = useState<string | null>(null)
  const [topology, setTopology] = useState<TopologySnapshot | null>(null)
  const [sensorHealth, setSensorHealth] = useState<SensorHealth | null>(null)
  const [topologyLoading, setTopologyLoading] = useState(false)
  const [topologyError, setTopologyError] = useState<string | null>(null)
  const [selectedNodeIp, setSelectedNodeIp] = useState<string | null>(null)
  const [selectedNodeDetails, setSelectedNodeDetails] = useState<TopologyNodeDetails | null>(null)
  const [blastAreas, setBlastAreas] = useState<Array<{ subnet: string; host_count: number; alerts: number; attack: number; suspicious: number; critical: number; hosts: string[]; vlan: string | null }>>([])
  const [signatureRules, setSignatureRules] = useState<SignatureRule[]>([])
  const [rulesLoading, setRulesLoading] = useState(false)
  const [rulesError, setRulesError] = useState<string | null>(null)
  const [importMode, setImportMode] = useState<'merge' | 'replace'>('merge')
  const [importFile, setImportFile] = useState<File | null>(null)
  const [simDraft, setSimDraft] = useState({
    source_ip: '10.0.0.10',
    destination_ip: '10.0.0.1',
    source_port: 44444,
    destination_port: 22,
    protocol: 'tcp' as 'tcp' | 'udp' | 'icmp' | 'ip',
    monitor_ip: '',
  })
  const [simulatingRule, setSimulatingRule] = useState(false)
  const [simResult, setSimResult] = useState<{
    match_count: number
    predicted_severity: SignatureRule['severity']
    predicted_classification: 'benign' | 'suspicious' | 'attack'
    matches: Array<{ id: string; name: string; severity: SignatureRule['severity']; action?: SignatureRule['action']; pattern: string }>
  } | null>(null)
  const [mapScale, setMapScale] = useState(1)
  const [mapOffset, setMapOffset] = useState({ x: 0, y: 0 })
  const mapDragRef = useRef<{ active: boolean; startX: number; startY: number; ox: number; oy: number }>({
    active: false, startX: 0, startY: 0, ox: 0, oy: 0
  })
  const [ruleDraft, setRuleDraft] = useState({
    id: '',
    name: '',
    pattern: '',
    severity: 'medium' as SignatureRule['severity'],
    enabled: true,
    description: '',
    protocol: 'any' as NonNullable<SignatureRule['protocol']>,
    source_cidr: '',
    destination_cidr: '',
    source_port: '',
    destination_port: '',
    direction: 'any' as NonNullable<SignatureRule['direction']>,
    action: 'alert' as NonNullable<SignatureRule['action']>,
  })

  async function loadNics() {
    setNicsLoading(true)
    setCaptureError(null)
    try {
      const list = await getNetworkInterfaces()
      setNics(list)
      if (!selectedNic && list.length > 0) setSelectedNic(list[0].name)
    } catch (e) {
      setCaptureError(e instanceof Error ? e.message : String(e))
    } finally {
      setNicsLoading(false)
    }
  }

  async function pollCaptureStatus() {
    try {
      const s = await getCaptureStatus()
      setCaptureStatus(s)
      const now = Date.now()
      let pps = 0
      if (lastCaptureSnapshotRef.current) {
        const dt = Math.max(1, (now - lastCaptureSnapshotRef.current.ts) / 1000)
        const dPackets = Math.max(0, (s.total_packets ?? 0) - lastCaptureSnapshotRef.current.total)
        pps = dPackets / dt
      }
      lastCaptureSnapshotRef.current = { ts: now, total: s.total_packets ?? 0 }
      const point = {
        label: new Date(now).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }),
        pps: Number(pps.toFixed(1)),
        ip: s.ip_packets ?? 0,
        nonIp: s.non_ip_packets ?? 0,
        arp: s.control_frames?.arp ?? 0,
        lldp: s.control_frames?.lldp ?? 0,
        stp: s.control_frames?.stp ?? 0,
        cdp: s.control_frames?.cdp ?? 0,
        other: s.control_frames?.other ?? 0,
      }
      setCaptureTimeline((prev) => [...prev.slice(-29), point])
    } catch { /* ignore polling errors silently */ }
  }

  async function handleStartCapture() {
    if (!selectedNic) return
    setCaptureLoading(true)
    setCaptureError(null)
    setPromiscWarning(null)
    try {
      const res = await startCapture(selectedNic, { promisc: promiscForCapture })
      if (res.promisc?.error) {
        setPromiscWarning(
          `Promiscuous mode was not applied: ${res.promisc.error}. Mirrored/SPAN traffic may be incomplete unless you run as root or grant CAP_NET_ADMIN for ip link.`
        )
      }
      setCaptureTimeline([])
      lastCaptureSnapshotRef.current = null
      await pollCaptureStatus()
      capturePollerRef.current = setInterval(pollCaptureStatus, 2500)
    } catch (e) {
      setCaptureError(e instanceof Error ? e.message : String(e))
    } finally {
      setCaptureLoading(false)
    }
  }

  async function handleManualPromisc(enabled: boolean) {
    if (!selectedNic) return
    setPromiscManualLoading(true)
    setCaptureError(null)
    try {
      await setPromiscuousMode(selectedNic, enabled)
      await pollCaptureStatus()
    } catch (e) {
      setCaptureError(e instanceof Error ? e.message : String(e))
    } finally {
      setPromiscManualLoading(false)
    }
  }

  async function handleStopCapture() {
    setCaptureLoading(true)
    setCaptureError(null)
    try {
      await stopCapture(selectedNic || captureStatus?.monitoring_interface || '')
      if (capturePollerRef.current) { clearInterval(capturePollerRef.current); capturePollerRef.current = null }
      await pollCaptureStatus()
    } catch (e) {
      setCaptureError(e instanceof Error ? e.message : String(e))
    } finally {
      setCaptureLoading(false)
    }
  }

  async function handleDownloadPcap() {
    setPcapDownloadLoading(true)
    setCaptureError(null)
    try {
      const fallbackName = captureStatus?.pcap?.filename || `forensic_capture_${Date.now()}.pcap`
      await downloadLatestPcapCapture(fallbackName)
    } catch (e) {
      setCaptureError(e instanceof Error ? e.message : String(e))
    } finally {
      setPcapDownloadLoading(false)
    }
  }

  async function handleCheckPermission() {
    setPermChecking(true)
    setGrantResult(null)
    try {
      const p = await checkCapturePermission()
      setPermStatus(p)
      if (!p.has_permission) setSetupExpanded(false)
    } catch (e) {
      setCaptureError(e instanceof Error ? e.message : String(e))
    } finally {
      setPermChecking(false)
    }
  }

  async function handleGrantPermission() {
    setGrantLoading(true)
    setGrantResult(null)
    try {
      const r = await grantCapturePermission()
      setGrantResult(r)
      if (r.success) {
        // re-check so the status badge updates
        const p = await checkCapturePermission()
        setPermStatus(p)
      }
      if (r.needs_sudoers) setSetupExpanded(true)
    } catch (e) {
      setCaptureError(e instanceof Error ? e.message : String(e))
    } finally {
      setGrantLoading(false)
    }
  }

  function handleCopySetup(cmd: string) {
    navigator.clipboard.writeText(cmd).catch(() => {})
    setSetupCopied(true)
    setTimeout(() => setSetupCopied(false), 2500)
  }

  async function checkPromiscPerm() {
    setPromiscPermChecking(true)
    try {
      const s = await checkPromiscPermission()
      setPromiscPerm(s)
    } catch { /* non-fatal */ } finally {
      setPromiscPermChecking(false)
    }
  }

  useEffect(() => {
    if (page === 'capture' && nics.length === 0) loadNics()
    if (page === 'capture') {
      pollCaptureStatus()
      handleCheckPermission()
      void checkPromiscPerm()
    }
    if (page !== 'capture' && capturePollerRef.current) {
      // keep polling if a capture is running even when navigated away
    }
    return () => {}
  }, [page])

  useEffect(() => {
    return () => {
      if (capturePollerRef.current) clearInterval(capturePollerRef.current)
    }
  }, [])

  const canFeedback = useMemo(() => role === 'admin' || role === 'analyst', [role])
  const canPreventionBlock = useMemo(() => role === 'admin' || role === 'analyst', [role])
  const canPreventionAdmin = useMemo(() => role === 'admin', [role])

  const [preventionSaving, setPreventionSaving] = useState(false)
  const [preventionManualIp, setPreventionManualIp] = useState('')
  const canUpdateStatus = canFeedback
  const seenAlertIdsRef = useRef<Set<number>>(new Set())
  const initialAlertsLoadedRef = useRef(false)
  const audioCtxRef = useRef<AudioContext | null>(null)
  const filteredAlerts = useMemo(() => {
    const q = search.trim().toLowerCase()
    return alerts.filter((a) => {
      const severityMatch = severityFilter === 'all' || a.severity === severityFilter
      const statusMatch = statusFilter === 'all' || a.status === statusFilter
      const classMatch = classFilter === 'all' || a.classification === classFilter
      const criticalMatch = !criticalOnly || a.severity === 'critical'
      const textMatch =
        !q ||
        `${a.id} ${a.source_ip} ${a.destination_ip} ${a.classification} ${a.reason}`.toLowerCase().includes(q)
      return severityMatch && statusMatch && classMatch && criticalMatch && textMatch
    })
  }, [alerts, search, severityFilter, statusFilter, classFilter, criticalOnly])
  const criticalAlerts = useMemo(() => alerts.filter((a) => a.severity === 'critical').length, [alerts])
  const unresolvedAlerts = useMemo(() => alerts.filter((a) => a.status !== 'resolved').length, [alerts])
  const attackAlertsLive = useMemo(() => alerts.filter((a) => a.classification === 'attack').length, [alerts])
  const suspiciousAlertsLive = useMemo(() => alerts.filter((a) => a.classification === 'suspicious').length, [alerts])
  const precisionLive = useMemo(() => {
    if (alerts.length === 0) return 0
    const tp = alerts.filter((a) => a.feedback === 'true_positive').length
    const fp = alerts.filter((a) => a.feedback === 'false_positive').length
    const totalReviewed = tp + fp
    if (totalReviewed === 0) return 0
    return tp / totalReviewed
  }, [alerts])
  const falsePositiveRate = useMemo(() => {
    if (alerts.length === 0) return '0%'
    const fp = alerts.filter((a) => a.feedback === 'false_positive').length
    return `${Math.round((fp / alerts.length) * 100)}%`
  }, [alerts])
  const falsePositiveFeedbackLive = useMemo(() => {
    return alerts.filter((a) => a.feedback === 'false_positive').length
  }, [alerts])
  const latestAlertTimestamp = useMemo(() => {
    if (alerts.length === 0) return null
    return alerts.reduce((latest, current) => {
      return new Date(current.timestamp).getTime() > new Date(latest.timestamp).getTime() ? current : latest
    }).timestamp
  }, [alerts])
  const healthState = useMemo(() => {
    if (error) return { label: 'Attention Needed', tone: 'danger' as const }
    if (!metrics) return { label: 'Loading', tone: 'warning' as const }
    if (criticalAlerts > 0 || unresolvedAlerts > 20) return { label: 'Degraded', tone: 'warning' as const }
    return { label: 'Healthy', tone: 'success' as const }
  }, [error, metrics, criticalAlerts, unresolvedAlerts])
  const timelineData = useMemo(() => {
    const now = Date.now()
    const minuteBuckets = new Map<string, { label: string; total: number; attacks: number; suspicious: number }>()
    for (let i = 14; i >= 0; i -= 1) {
      const t = new Date(now - i * 60000)
      const key = `${t.getHours()}:${t.getMinutes()}`
      minuteBuckets.set(key, {
        label: t.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        total: 0,
        attacks: 0,
        suspicious: 0
      })
    }
    for (const a of alerts) {
      const t = new Date(a.timestamp)
      const key = `${t.getHours()}:${t.getMinutes()}`
      const bucket = minuteBuckets.get(key)
      if (!bucket) continue
      bucket.total += 1
      if (a.classification === 'attack') bucket.attacks += 1
      if (a.classification === 'suspicious') bucket.suspicious += 1
    }
    return Array.from(minuteBuckets.values())
  }, [alerts])
  const severityChartData = useMemo(() => {
    const counts: Record<'critical' | 'high' | 'medium' | 'low', number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0
    }
    for (const a of alerts) counts[a.severity] += 1
    return [
      { name: 'Critical', value: counts.critical, color: '#ff4f6d' },
      { name: 'High', value: counts.high, color: '#ff8c42' },
      { name: 'Medium', value: counts.medium, color: '#f7b731' },
      { name: 'Low', value: counts.low, color: '#28d17c' }
    ]
  }, [alerts])
  const classChartData = useMemo(() => {
    const counts: Record<'attack' | 'suspicious' | 'benign', number> = {
      attack: 0,
      suspicious: 0,
      benign: 0
    }
    for (const a of alerts) counts[a.classification] += 1
    return [
      { name: 'Attack', value: counts.attack },
      { name: 'Suspicious', value: counts.suspicious },
      { name: 'Benign', value: counts.benign }
    ]
  }, [alerts])
  const notificationHistory = useMemo(() => {
    return alerts
      .filter(
        (a) =>
          a.classification === 'attack' ||
          a.classification === 'suspicious' ||
          (a.classification === 'benign' && a.confidence >= 0.08)
      )
      .slice(0, 40)
      .map((a) => ({
        id: a.id,
        classification: a.classification,
        severity: a.severity,
        source: a.source_ip,
        destination: a.destination_ip,
        timestamp: a.timestamp,
        reason: humanizeReason(a.reason),
      }))
  }, [alerts])

  async function refreshMe(t: string) {
    const me = await getMe(t)
    setRole(me.role)
    setUsername(me.username)
  }

  async function refreshMetrics(t: string) {
    const m = await getMetrics(t)
    setMetrics(m)
  }

  async function refreshAlerts(t: string) {
    const a = await getAlerts(t)
    setAlerts(a)
  }

  async function refreshTopologyData() {
    setTopologyLoading(true)
    setTopologyError(null)
    try {
      const [topo, health, blast] = await Promise.all([getTopology(), getSensorHealth(), getBlastRadius()])
      setTopology(topo)
      setSensorHealth(health)
      setBlastAreas(blast.areas)
    } catch (e) {
      setTopologyError(e instanceof Error ? e.message : String(e))
    } finally {
      setTopologyLoading(false)
    }
  }

  async function refreshNodeDetails(nodeIp: string) {
    try {
      const details = await getTopologyNodeDetails(nodeIp)
      setSelectedNodeDetails(details)
    } catch (e) {
      setTopologyError(e instanceof Error ? e.message : String(e))
    }
  }

  async function refreshRulesData(t: string) {
    setRulesLoading(true)
    setRulesError(null)
    try {
      const rows = await getSignatureRules(t)
      setSignatureRules(rows)
    } catch (e) {
      setRulesError(e instanceof Error ? e.message : String(e))
    } finally {
      setRulesLoading(false)
    }
  }

  function pushToast(kind: ToastKind, title: string, message: string) {
    const id = Date.now() + Math.floor(Math.random() * 1000)
    setToastQueue((prev) => [...prev, { id, kind, title, message }])
  }

  function dismissToast(id: number) {
    if (activeToast?.id === id) {
      setActiveToast(null)
      return
    }
    setToastQueue((prev) => prev.filter((x) => x.id !== id))
  }

  function updateNotifSettings(next: Partial<NotificationSettings>) {
    setNotifSettings((prev) => {
      const updated = { ...prev, ...next }
      localStorage.setItem(SETTINGS_KEY, JSON.stringify(updated))
      return updated
    })
  }

  function ensureAudioContext(): AudioContext | null {
    if (typeof window === 'undefined') return null
    if (audioCtxRef.current) return audioCtxRef.current
    const Ctx = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext
    if (!Ctx) return null
    audioCtxRef.current = new Ctx()
    return audioCtxRef.current
  }

  function playAlertTone(kind: 'suspicious' | 'attack') {
    if (!notifSettings.soundsEnabled) return
    if (notifSettings.onlyAttackSound && kind !== 'attack') return
    try {
      const ctx = ensureAudioContext()
      if (!ctx) return
      if (ctx.state === 'suspended') {
        // Best effort; browsers may block until user gesture.
        void ctx.resume()
      }
      const now = ctx.currentTime
      const freqs = kind === 'attack'
        ? [980, 740, 980, 620, 980]
        : [520, 610, 520]
      const duration = kind === 'attack' ? 0.16 : 0.14
      const baseGain = kind === 'attack' ? 0.16 : 0.1
      freqs.forEach((freq, idx) => {
        const osc = ctx.createOscillator()
        const gain = ctx.createGain()
        osc.type = kind === 'attack' ? 'square' : 'triangle'
        osc.frequency.value = freq
        gain.gain.value = 0.0001
        const start = now + idx * (duration + 0.02)
        gain.gain.exponentialRampToValueAtTime(baseGain, start + 0.01)
        gain.gain.exponentialRampToValueAtTime(0.0001, start + duration)
        osc.connect(gain)
        gain.connect(ctx.destination)
        osc.start(start)
        osc.stop(start + duration)
      })
    } catch {
      // Ignore audio errors to keep UX stable.
    }
  }

  async function handleExport(kind?: 'alerts' | 'incidents', fmt?: 'csv' | 'json') {
    if (!token) return
    setExportLoading(true)
    setReportsError(null)
    try {
      const result = await exportRecords(token, {
        kind: kind ?? expKind,
        format: fmt ?? expFormat,
        status: expStatus || undefined,
        severity: expSeverity || undefined,
        classification: expClassification || undefined,
        source_ip: expSourceIp || undefined,
      })
      setExportResult(result)
      setExportHistory((prev) => [result, ...prev].slice(0, 20))
    } catch (e) {
      setReportsError(e instanceof Error ? e.message : String(e))
    } finally {
      setExportLoading(false)
    }
  }

  async function handleGenerateReport() {
    if (!token) return
    setReportLoading(true)
    setReportsError(null)
    try {
      const result = await generateReport(token, { report_type: rptType })
      setReportResult(result)
      setReportHistory((prev) => [result, ...prev].slice(0, 20))
    } catch (e) {
      setReportsError(e instanceof Error ? e.message : String(e))
    } finally {
      setReportLoading(false)
    }
  }

  async function handleDownloadFile(downloadPath: string, filename: string) {
    if (!token) return
    try {
      setReportsError(null)
      await downloadWithAuth(token, downloadPath, filename)
    } catch (e) {
      setReportsError(e instanceof Error ? e.message : String(e))
    }
  }

  async function handleSaveRule() {
    if (!token) return
    if (!ruleDraft.name.trim() || !ruleDraft.pattern.trim()) {
      setRulesError('Rule name and signature pattern are required.')
      return
    }
    setRulesError(null)
    try {
      await upsertSignatureRule(token, {
        id: ruleDraft.id || undefined,
        name: ruleDraft.name.trim(),
        pattern: ruleDraft.pattern.trim(),
        severity: ruleDraft.severity,
        enabled: ruleDraft.enabled,
        description: ruleDraft.description.trim() || undefined,
        protocol: ruleDraft.protocol,
        source_cidr: ruleDraft.source_cidr.trim() || undefined,
        destination_cidr: ruleDraft.destination_cidr.trim() || undefined,
        source_port: ruleDraft.source_port.trim() || undefined,
        destination_port: ruleDraft.destination_port.trim() || undefined,
        direction: ruleDraft.direction,
        action: ruleDraft.action,
      })
      setRuleDraft({
        id: '', name: '', pattern: '', severity: 'medium', enabled: true, description: '',
        protocol: 'any', source_cidr: '', destination_cidr: '', source_port: '', destination_port: '', direction: 'any', action: 'alert'
      })
      await refreshRulesData(token)
    } catch (e) {
      setRulesError(e instanceof Error ? e.message : String(e))
    }
  }

  async function handleDeleteRule(ruleId: string) {
    if (!token) return
    try {
      await deleteSignatureRule(token, ruleId)
      await refreshRulesData(token)
    } catch (e) {
      setRulesError(e instanceof Error ? e.message : String(e))
    }
  }

  async function handleUpdateSignatures() {
    if (!token) return
    try {
      setRulesError(null)
      await updateSignatureFeed(token)
      await refreshRulesData(token)
    } catch (e) {
      setRulesError(e instanceof Error ? e.message : String(e))
    }
  }

  async function handleExportSignatures(format: 'json' | 'suricata') {
    if (!token) return
    try {
      setRulesError(null)
      await exportSignatureRules(token, format)
    } catch (e) {
      setRulesError(e instanceof Error ? e.message : String(e))
    }
  }

  async function handleImportSignatures() {
    if (!token || !importFile) return
    try {
      setRulesError(null)
      await importSignatureRules(token, importFile, importMode)
      setImportFile(null)
      await refreshRulesData(token)
    } catch (e) {
      setRulesError(e instanceof Error ? e.message : String(e))
    }
  }

  async function handleSimulateRuleMatch() {
    if (!token) return
    setSimulatingRule(true)
    try {
      setRulesError(null)
      const out = await simulateSignatureMatch(token, {
        source_ip: simDraft.source_ip.trim(),
        destination_ip: simDraft.destination_ip.trim(),
        source_port: Number(simDraft.source_port),
        destination_port: Number(simDraft.destination_port),
        protocol: simDraft.protocol,
        monitor_ip: simDraft.monitor_ip.trim() || undefined,
      })
      setSimResult({
        match_count: out.match_count,
        predicted_severity: out.predicted_severity,
        predicted_classification: out.predicted_classification,
        matches: out.matches.map((m) => ({
          id: m.id,
          name: m.name,
          severity: m.severity,
          action: m.action,
          pattern: m.pattern
        }))
      })
    } catch (e) {
      setRulesError(e instanceof Error ? e.message : String(e))
    } finally {
      setSimulatingRule(false)
    }
  }

  function handleSaveFromSimulation() {
    if (!simResult || simResult.match_count === 0) {
      setRuleDraft((p) => ({
        ...p,
        id: '',
        name: `Simulated ${simDraft.protocol.toUpperCase()} ${simDraft.source_ip} -> ${simDraft.destination_ip}`,
        pattern: `${simDraft.protocol} ${simDraft.source_ip}:${simDraft.source_port} -> ${simDraft.destination_ip}:${simDraft.destination_port}`,
        severity: simResult?.predicted_severity || 'medium',
        protocol: simDraft.protocol,
        source_cidr: simDraft.source_ip,
        destination_cidr: simDraft.destination_ip,
        source_port: String(simDraft.source_port),
        destination_port: String(simDraft.destination_port),
        direction: 'any',
        action: 'alert',
        description: 'Generated from rule simulation input'
      }))
      return
    }
    const best = simResult.matches[0]
    setRuleDraft((p) => ({
      ...p,
      id: '',
      name: `${best.name} (copy)`,
      pattern: best.pattern,
      severity: best.severity,
      protocol: simDraft.protocol,
      source_cidr: simDraft.source_ip,
      destination_cidr: simDraft.destination_ip,
      source_port: String(simDraft.source_port),
      destination_port: String(simDraft.destination_port),
      direction: 'any',
      action: best.action || 'alert',
      description: 'Generated from matched simulation result'
    }))
  }

  async function openDetail(alert_id: number) {
    if (!token) return
    setDetailLoading(true)
    setError(null)
    setPage('detail')
    try {
      const d = await getAlert(token, alert_id)
      setDetail(d)
    } finally {
      setDetailLoading(false)
    }
  }

  async function updateStatus(alert_id: number, status: Alert['status']) {
    if (!token) return
    setError(null)
    await patchAlertStatus(token, { alert_id, status })
    await refreshAlerts(token)
    await refreshMetrics(token)
    if (detail && detail.id === alert_id) {
      const d = await getAlert(token, alert_id)
      setDetail(d)
    }
  }

  useEffect(() => {
    if (!token) {
      setRole(null)
      setSessionLoading(false)
      return
    }
    let cancelled = false
    setSessionLoading(true)
    setError(null)
    ;(async () => {
      try {
        await refreshMe(token)
        await refreshMetrics(token)
        await refreshAlerts(token)
        if (!cancelled) setDetail(null)
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e)
        if (!cancelled) {
          setError(msg)
          localStorage.removeItem('nids_token')
          setToken(null)
          setRole(null)
        }
      } finally {
        if (!cancelled) setSessionLoading(false)
      }
    })()
    return () => {
      cancelled = true
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token])

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme)
    localStorage.setItem('nids_theme', theme)
  }, [theme])

  useEffect(() => {
    document.documentElement.setAttribute('data-palette', palette)
    localStorage.setItem('nids_palette', palette)
  }, [palette])

  useEffect(() => {
    if (!token) return
    const id = window.setInterval(() => {
      void Promise.all([refreshAlerts(token), refreshMetrics(token)]).catch(() => {
        // Ignore periodic refresh errors; existing error state handles explicit actions.
      })
    }, 2500)
    return () => window.clearInterval(id)
  }, [token])

  useEffect(() => {
    if (!token) return
    if (page !== 'topology') return
    void Promise.all([refreshTopologyData(), refreshRulesData(token)])
    const id = window.setInterval(() => {
      void refreshTopologyData()
    }, 4000)
    return () => window.clearInterval(id)
  }, [page, token])

  useEffect(() => {
    if (page !== 'topology') return
    if (!selectedNodeIp) {
      setSelectedNodeDetails(null)
      return
    }
    void refreshNodeDetails(selectedNodeIp)
  }, [page, selectedNodeIp])

  function onMapWheel(ev: React.WheelEvent<SVGSVGElement>) {
    ev.preventDefault()
    const delta = ev.deltaY < 0 ? 0.1 : -0.1
    setMapScale((s) => Math.max(0.6, Math.min(2.5, +(s + delta).toFixed(2))))
  }

  function onMapMouseDown(ev: React.MouseEvent<SVGSVGElement>) {
    mapDragRef.current = {
      active: true,
      startX: ev.clientX,
      startY: ev.clientY,
      ox: mapOffset.x,
      oy: mapOffset.y,
    }
  }

  function onMapMouseMove(ev: React.MouseEvent<SVGSVGElement>) {
    if (!mapDragRef.current.active) return
    const dx = ev.clientX - mapDragRef.current.startX
    const dy = ev.clientY - mapDragRef.current.startY
    setMapOffset({ x: mapDragRef.current.ox + dx, y: mapDragRef.current.oy + dy })
  }

  function onMapMouseUp() {
    mapDragRef.current.active = false
  }

  useEffect(() => {
    if (!token) return
    if (!initialAlertsLoadedRef.current) {
      seenAlertIdsRef.current = new Set(alerts.map((a) => a.id))
      initialAlertsLoadedRef.current = true
      return
    }

    const seen = seenAlertIdsRef.current
    const newcomers = alerts.filter((a) => !seen.has(a.id))
    if (newcomers.length === 0) return

    newcomers.forEach((a) => {
      seen.add(a.id)
      if (notifSettings.doNotDisturb) return
      if (a.classification === 'attack') {
        pushToast('danger', 'New Attack Alert', `${a.source_ip} -> ${a.destination_ip} (${a.severity})`)
        playAlertTone('attack')
      } else if (a.classification === 'suspicious') {
        pushToast('warning', 'New Suspicious Alert', `${a.source_ip} -> ${a.destination_ip} (${a.severity})`)
        playAlertTone('suspicious')
      } else {
        pushToast('info', 'New Alert', `${a.source_ip} -> ${a.destination_ip}`)
      }
    })
  }, [alerts, token, notifSettings])

  useEffect(() => {
    if (activeToast || toastQueue.length === 0) return
    const [next, ...rest] = toastQueue
    setActiveToast(next)
    setToastQueue(rest)
  }, [toastQueue, activeToast])

  useEffect(() => {
    if (!activeToast) return
    const id = window.setTimeout(() => setActiveToast(null), 3200)
    return () => window.clearTimeout(id)
  }, [activeToast])

  async function onLogin(username: string, password: string) {
    setError(null)
    try {
      const res = await login(username, password)
      localStorage.setItem('nids_token', res.access_token)
      setToken(res.access_token)
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e)
      setError(msg)
    }
  }

  function onLogout() {
    const shouldLogout = window.confirm('Are you sure you want to log out of MMU NIDS?')
    if (!shouldLogout) return
    localStorage.removeItem('nids_token')
    setToken(null)
    setRole(null)
    setUsername('user')
    setMetrics(null)
    setAlerts([])
    setDetail(null)
    setPage('alerts')
    setToastQueue([])
    setActiveToast(null)
    seenAlertIdsRef.current = new Set()
    initialAlertsLoadedRef.current = false
  }

  async function handleFeedback(alert_id: number, label: 'true_positive' | 'false_positive') {
    if (!token) return
    setError(null)
    await submitFeedback(token, { alert_id, label })
    // Refresh list so the feedback state updates.
    await refreshAlerts(token)
    await refreshMetrics(token)
    if (detail && detail.id === alert_id) {
      const d = await getAlert(token, alert_id)
      setDetail(d)
    }
  }

  async function refreshDashboard() {
    if (!token) return
    try {
      setError(null)
      await refreshMetrics(token)
      await refreshAlerts(token)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  async function handleResetRecords() {
    if (!token) return
    const ok = window.confirm('Clear all current alerts/incidents/samples and start fresh?')
    if (!ok) return
    try {
      setError(null)
      await resetRecords(token)
      await refreshDashboard()
      setDetail(null)
      pushToast('info', 'Records Reset', 'Alert store cleared for a fresh live session.')
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  function applyCardFilter(kind: 'all' | 'attack' | 'suspicious' | 'critical' | 'unresolved') {
    setPage('alerts')
    setSearch('')
    setSeverityFilter(kind === 'critical' ? 'critical' : 'all')
    setStatusFilter(kind === 'unresolved' ? 'new' : 'all')
    setClassFilter(kind === 'attack' ? 'attack' : kind === 'suspicious' ? 'suspicious' : 'all')
    setCriticalOnly(kind === 'critical')
  }

  if (!token) return <Login onLogin={onLogin} error={error} />

  if (sessionLoading) {
    return (
      <div className="db-loading">
        <div className="db-loading-icon">🛡️</div>
        <div className="db-loading-text">MMU NIDS</div>
        <div className="db-loading-sub">Loading secure dashboard…</div>
      </div>
    )
  }

  if (!role) return <Login onLogin={onLogin} error={error || 'Session expired. Please sign in again.'} />

  const navItems: { key: Page; label: string; icon: string }[] = [
    { key: 'alerts',        label: 'Alert Feed',     icon: '⚠' },
    { key: 'metrics',       label: 'Metrics',        icon: '📊' },
    { key: 'notifications', label: 'Notifications',  icon: '🔔' },
    { key: 'capture',       label: 'Live Capture',   icon: '📡' },
    { key: 'topology',      label: 'Topology & Rules', icon: '🗺️' },
    { key: 'reports',       label: 'Reports',        icon: '📄' },
  ]

  return (
    <div className="db-shell">
      {/* ambient glow layer */}
      <div className="db-bg-grid" aria-hidden="true" />
      <div className="db-orb db-orb-1" aria-hidden="true" />
      <div className="db-orb db-orb-2" aria-hidden="true" />

      {/* ── TOAST ── */}
      <div className="toast-stack">
        {activeToast && (
          <div key={activeToast.id} className={`toast toast-${activeToast.kind}`}>
            <div>
              <div className="toast-title">{activeToast.title}</div>
              <div className="muted">{activeToast.message}</div>
            </div>
            <button className="toast-close" onClick={() => dismissToast(activeToast.id)}>✕</button>
          </div>
        )}
      </div>

      {/* ── SIDEBAR ── */}
      <aside className="db-sidebar desktop-only">
        <div className="db-sidebar-brand">
          <div className="db-brand-icon">🛡️</div>
          <div>
            <div className="db-brand-name">MMU NIDS</div>
            <div className="db-brand-sub">Security Console</div>
          </div>
        </div>

        <nav className="db-nav">
          {navItems.map((item) => (
            <button
              key={item.key}
              className={`db-nav-item ${page === item.key ? 'db-nav-active' : ''}`}
              onClick={() => setPage(item.key)}
            >
              <span className="db-nav-icon">{item.icon}</span>
              <span>{item.label}</span>
            </button>
          ))}
          {page === 'detail' && (
            <button className="db-nav-item" onClick={() => setPage('alerts')}>
              <span className="db-nav-icon">←</span>
              <span>Back to Alerts</span>
            </button>
          )}
        </nav>

        <div className="db-sidebar-divider" />

        <div className="db-posture">
          <div className="db-posture-label">Live Posture</div>
          <div className="db-posture-row">
            <span>Total</span><strong>{alerts.length}</strong>
          </div>
          <div className="db-posture-row">
            <span>Attack</span><strong className="db-posture-danger">{attackAlertsLive}</strong>
          </div>
          <div className="db-posture-row">
            <span>Precision</span><strong className="db-posture-blue">{confidencePct(precisionLive)}</strong>
          </div>
          <div className={`db-health-badge db-health-${healthState.tone}`}>{healthState.label}</div>
        </div>

        <div className="db-sidebar-footer">
          <button className="db-nav-item db-refresh-btn" onClick={refreshDashboard}>
            <span className="db-nav-icon">↻</span>
            <span>Refresh data</span>
          </button>
          <UserMenu username={username} role={role} onLogout={onLogout} />
        </div>
      </aside>

      {/* ── MAIN ── */}
      <div className="db-main">

        {/* topbar */}
        <header className="db-topbar">
          <div className="db-topbar-left">
            <div className="db-page-title">
              {navItems.find(n => n.key === page)?.icon ?? '←'}&nbsp;
              {page === 'detail' ? 'Alert Detail' : navItems.find(n => n.key === page)?.label ?? 'Dashboard'}
            </div>
            <div className="db-topbar-sub">Signed in as <strong>{username}</strong> · {role}</div>
          </div>
          <div className="db-topbar-right">
            <select
              className="db-select db-palette-select"
              value={palette}
              onChange={(e) => setPalette(e.target.value as 'blue' | 'emerald' | 'violet')}
              aria-label="Choose dashboard color palette"
            >
              <option value="blue">Blue</option>
              <option value="emerald">Emerald</option>
              <option value="violet">Violet</option>
            </select>
            <button className="db-topbar-btn" onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}>
              {theme === 'dark' ? '☀ Light' : '🌙 Dark'}
            </button>
            {navItems.map((item) => (
              <button
                key={item.key}
                className={`db-topbar-btn ${page === item.key ? 'db-topbar-btn-active' : ''}`}
                onClick={() => setPage(item.key)}
              >
                {item.label}
              </button>
            ))}
            {page === 'detail' && (
              <button className="db-topbar-btn" onClick={() => setPage('alerts')}>← Back</button>
            )}
            <UserMenu username={username} role={role} onLogout={onLogout} />
          </div>
        </header>

        <div className="db-content">

          {/* error banner */}
          {error && (
            <div className="db-error-banner">
              <span>⚠ {error}</span>
              <button onClick={() => setError(null)}>✕</button>
            </div>
          )}

          {/* ── ALERTS PAGE ── */}
          {page === 'alerts' && (
            <>
              {/* KPI strip */}
              <div className="db-kpi-strip">
                <div className="db-kpi-card db-kpi-blue" role="button" tabIndex={0} onClick={() => applyCardFilter('all')} onKeyDown={(e) => e.key === 'Enter' && applyCardFilter('all')}>
                  <div className="db-kpi-label">Total Alerts</div>
                  <div className="db-kpi-value">{alerts.length}</div>
                  <div className="db-kpi-sub">Live stream detections (click to view all)</div>
                </div>
                <div className="db-kpi-card db-kpi-red" role="button" tabIndex={0} onClick={() => applyCardFilter('attack')} onKeyDown={(e) => e.key === 'Enter' && applyCardFilter('attack')}>
                  <div className="db-kpi-label">Attack Alerts</div>
                  <div className="db-kpi-value">{attackAlertsLive}</div>
                  <div className="db-kpi-sub">Hostile traffic (click to filter)</div>
                </div>
                <div className="db-kpi-card db-kpi-yellow" role="button" tabIndex={0} onClick={() => applyCardFilter('suspicious')} onKeyDown={(e) => e.key === 'Enter' && applyCardFilter('suspicious')}>
                  <div className="db-kpi-label">Suspicious</div>
                  <div className="db-kpi-value">{suspiciousAlertsLive}</div>
                  <div className="db-kpi-sub">Needs review (click to filter)</div>
                </div>
                <div className="db-kpi-card db-kpi-green" role="button" tabIndex={0} onClick={() => applyCardFilter('unresolved')} onKeyDown={(e) => e.key === 'Enter' && applyCardFilter('unresolved')}>
                  <div className="db-kpi-label">Precision</div>
                  <div className="db-kpi-value">{confidencePct(precisionLive)}</div>
                  <div className="db-kpi-sub">Reviewed accuracy (click to focus open alerts)</div>
                </div>
              </div>

              {/* ops stat row */}
              <div className="db-stat-row">
                <div className="db-stat-tile">
                  <div className="db-stat-icon">🩺</div>
                  <div>
                    <div className="db-stat-label">System Health</div>
                    <div className={`db-health-pill db-health-${healthState.tone}`}>{healthState.label}</div>
                  </div>
                </div>
                <div className="db-stat-tile">
                  <div className="db-stat-icon">🔴</div>
                  <div>
                    <div className="db-stat-label">Critical Open</div>
                    <div className="db-stat-val">{criticalAlerts}</div>
                  </div>
                </div>
                <div className="db-stat-tile">
                  <div className="db-stat-icon">📂</div>
                  <div>
                    <div className="db-stat-label">Unresolved</div>
                    <div className="db-stat-val">{unresolvedAlerts}</div>
                  </div>
                </div>
                <div className="db-stat-tile">
                  <div className="db-stat-icon">📉</div>
                  <div>
                    <div className="db-stat-label">FP Pressure</div>
                    <div className="db-stat-val">{falsePositiveRate}</div>
                  </div>
                </div>
                <div className="db-stat-tile">
                  <div className="db-stat-icon">🕐</div>
                  <div>
                    <div className="db-stat-label">Latest Alert</div>
                    <div className="db-stat-val">{minutesAgo(latestAlertTimestamp)}</div>
                    <div className="db-stat-time">{latestAlertTimestamp ? formatTime(latestAlertTimestamp) : 'No data yet'}</div>
                  </div>
                </div>
              </div>

              {/* alert feed panel */}
              <div className="db-panel">
                <div className="db-panel-header">
                  <div>
                    <div className="db-panel-title">Alert Feed</div>
                    <div className="db-panel-sub">Showing {filteredAlerts.length} of {alerts.length} alerts</div>
                  </div>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                    <button
                      className="db-btn-ghost"
                      disabled={exportLoading || alerts.length === 0}
                      onClick={() => handleExport('alerts', 'csv')}
                      title="Download current alerts as CSV"
                    >
                      {exportLoading ? '…' : '⬇ Export CSV'}
                    </button>
                    <button
                      className="db-btn-ghost"
                      disabled={exportLoading || alerts.length === 0}
                      onClick={() => handleExport('alerts', 'json')}
                      title="Download current alerts as JSON"
                    >
                      {exportLoading ? '…' : '⬇ Export JSON'}
                    </button>
                    <button className="db-btn-ghost" onClick={() => { setSearch(''); setSeverityFilter('all'); setStatusFilter('all'); setClassFilter('all'); setCriticalOnly(false) }}>
                      Clear filters
                    </button>
                    {role === 'admin' && (
                      <button className="db-btn-danger-ghost" onClick={handleResetRecords} title="Clear all records and start fresh">
                        Reset records
                      </button>
                    )}
                  </div>
                </div>
                <div className="db-filters">
                  <input className="db-search" placeholder="🔍  Search IP, reason, class or ID…" value={search} onChange={(e) => setSearch(e.target.value)} />
                  <select className="db-select" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value as FilterSeverity)}>
                    <option value="all">All severities</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                  <select className="db-select" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value as FilterStatus)}>
                    <option value="all">All statuses</option>
                    <option value="new">New</option>
                    <option value="investigating">Investigating</option>
                    <option value="confirmed">Confirmed</option>
                    <option value="false_positive">False Positive</option>
                    <option value="resolved">Resolved</option>
                  </select>
                  <select className="db-select" value={classFilter} onChange={(e) => setClassFilter(e.target.value as FilterClass)}>
                    <option value="all">All classes</option>
                    <option value="attack">Attack</option>
                    <option value="suspicious">Suspicious</option>
                    <option value="benign">Benign</option>
                  </select>
                </div>

                {/* mobile chips */}
                <div className="mobile-chip-strip">
                  {(['all','critical','high','medium','low'] as const).map((level) => (
                    <button key={level} className={`chip-btn ${severityFilter === level ? 'chip-btn-active' : ''}`} onClick={() => setSeverityFilter(level)}>
                      {level === 'all' ? 'All' : level}
                    </button>
                  ))}
                  <button className={`chip-btn ${criticalOnly ? 'chip-btn-active chip-btn-critical' : ''}`} onClick={() => setCriticalOnly((v) => !v)}>
                    Critical only
                  </button>
                </div>

                {/* desktop table */}
                <div className="table-wrap desktop-only">
                  <table className="db-table">
                    <thead>
                      <tr>
                        <th>ID</th><th>Time</th><th>Source</th><th>Destination</th>
                        <th>Class</th><th>Severity</th><th>Confidence</th>
                        <th>Reason</th><th>Status</th><th>Feedback</th>
                        {canFeedback && <th>Action</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {filteredAlerts.length === 0 && (
                        <tr><td colSpan={canFeedback ? 11 : 10} className="db-empty-row">No alerts match this filter.</td></tr>
                      )}
                      {filteredAlerts.map((a) => (
                        <tr key={a.id} className="db-table-row" onClick={() => openDetail(a.id)}>
                          <td className="db-id-cell">#{a.id}</td>
                          <td className="muted">{formatTime(a.timestamp)}</td>
                          <td className="db-mono">{a.source_ip}</td>
                          <td className="db-mono">{a.destination_ip}</td>
                          <td><span className={classificationPillClass(a.classification)}>{a.classification}</span></td>
                          <td><span className={severityPillClass(a.severity)}>{a.severity}</span></td>
                          <td className="muted">{confidencePct(a.confidence)}</td>
                          <td className="muted db-reason-cell">{a.reason}</td>
                          <td className="muted">{a.status}</td>
                          <td className="muted">{a.feedback}</td>
                          {canFeedback && (
                            <td>
                              <div style={{ display: 'flex', gap: 6 }}>
                                <button className="db-action-btn db-action-tp" onClick={(e) => { e.stopPropagation(); handleFeedback(a.id, 'true_positive') }}>TP</button>
                                <button className="db-action-btn db-action-fp" onClick={(e) => { e.stopPropagation(); handleFeedback(a.id, 'false_positive') }}>FP</button>
                              </div>
                            </td>
                          )}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {/* mobile cards */}
                <div className="mobile-only">
                  {filteredAlerts.length === 0
                    ? <div className="muted">No alerts match this filter.</div>
                    : filteredAlerts.map((a) => (
                      <div key={a.id} className="db-mobile-card" onClick={() => openDetail(a.id)}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <strong>Alert #{a.id}</strong>
                          <span className={severityPillClass(a.severity)}>{a.severity}</span>
                        </div>
                        <div className="muted" style={{ marginTop: 4 }}>{formatTime(a.timestamp)}</div>
                        <div style={{ marginTop: 8 }}><span className={classificationPillClass(a.classification)}>{a.classification}</span></div>
                        <div className="db-mobile-fields">
                          <div><span className="muted">From:</span> {a.source_ip}</div>
                          <div><span className="muted">To:</span> {a.destination_ip}</div>
                          <div><span className="muted">Status:</span> {a.status}</div>
                        </div>
                        {canFeedback && (
                          <div style={{ display: 'flex', gap: 8, marginTop: 10 }}>
                            <button className="db-action-btn db-action-tp" onClick={(e) => { e.stopPropagation(); handleFeedback(a.id, 'true_positive') }}>TP</button>
                            <button className="db-action-btn db-action-fp" onClick={(e) => { e.stopPropagation(); handleFeedback(a.id, 'false_positive') }}>FP</button>
                            <button className="db-btn-ghost" onClick={(e) => { e.stopPropagation(); openDetail(a.id) }}>Details</button>
                          </div>
                        )}
                      </div>
                    ))
                  }
                </div>
              </div>
            </>
          )}

          {/* ── METRICS PAGE ── */}
          {page === 'metrics' && (
            <>
              <div className="db-kpi-strip">
                <div className="db-kpi-card db-kpi-blue">
                  <div className="db-kpi-label">Total Alerts</div>
                  <div className="db-kpi-value">{alerts.length}</div>
                </div>
                <div className="db-kpi-card db-kpi-red">
                  <div className="db-kpi-label">Attacks</div>
                  <div className="db-kpi-value">{attackAlertsLive}</div>
                </div>
                <div className="db-kpi-card db-kpi-yellow">
                  <div className="db-kpi-label">Suspicious</div>
                  <div className="db-kpi-value">{suspiciousAlertsLive}</div>
                </div>
                <div className="db-kpi-card db-kpi-green">
                  <div className="db-kpi-label">Precision</div>
                  <div className="db-kpi-value">{confidencePct(precisionLive)}</div>
                </div>
                <div className="db-kpi-card db-kpi-purple">
                  <div className="db-kpi-label">FP Feedback</div>
                  <div className="db-kpi-value">{falsePositiveFeedbackLive}</div>
                </div>
              </div>
              <div className="chart-grid">
                <div className="db-panel chart-card">
                  <div className="db-panel-title" style={{ marginBottom: 12 }}>Realtime Alert Trend (Last 15m)</div>
                  <ResponsiveContainer width="100%" height={240}>
                    <LineChart data={timelineData}>
                      <CartesianGrid stroke="rgba(255,255,255,0.06)" />
                      <XAxis dataKey="label" stroke="#4a6385" tick={{ fill: '#6a82a0', fontSize: 11 }} />
                      <YAxis stroke="#4a6385" tick={{ fill: '#6a82a0', fontSize: 11 }} />
                      <Tooltip contentStyle={{ background: '#0a1525', border: '1px solid rgba(79,140,255,0.25)', borderRadius: 10, color: '#c8d8f0' }} />
                      <Legend wrapperStyle={{ color: '#7a94b8', fontSize: 12 }} />
                      <Line type="monotone" dataKey="total"     stroke="#4f8cff" strokeWidth={2} dot={false} name="Total" />
                      <Line type="monotone" dataKey="attacks"   stroke="#ff4f6d" strokeWidth={2} dot={false} name="Attack" />
                      <Line type="monotone" dataKey="suspicious" stroke="#f7b731" strokeWidth={2} dot={false} name="Suspicious" />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
                <div className="db-panel chart-card">
                  <div className="db-panel-title" style={{ marginBottom: 12 }}>Severity Distribution</div>
                  <ResponsiveContainer width="100%" height={240}>
                    <PieChart>
                      <Pie data={severityChartData} dataKey="value" nameKey="name" outerRadius={90} label>
                        {severityChartData.map((entry) => <Cell key={entry.name} fill={entry.color} />)}
                      </Pie>
                      <Tooltip contentStyle={{ background: '#0a1525', border: '1px solid rgba(79,140,255,0.25)', borderRadius: 10, color: '#c8d8f0' }} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                <div className="db-panel chart-card" style={{ gridColumn: 'span 2' }}>
                  <div className="db-panel-title" style={{ marginBottom: 12 }}>Classification Breakdown</div>
                  <ResponsiveContainer width="100%" height={240}>
                    <BarChart data={classChartData}>
                      <CartesianGrid stroke="rgba(255,255,255,0.06)" />
                      <XAxis dataKey="name" stroke="#4a6385" tick={{ fill: '#6a82a0', fontSize: 12 }} />
                      <YAxis stroke="#4a6385" tick={{ fill: '#6a82a0', fontSize: 12 }} />
                      <Tooltip contentStyle={{ background: '#0a1525', border: '1px solid rgba(79,140,255,0.25)', borderRadius: 10, color: '#c8d8f0' }} />
                      <Bar dataKey="value" fill="#4f8cff" radius={[6, 6, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </>
          )}

          {/* ── NOTIFICATIONS PAGE ── */}
          {page === 'notifications' && (
            <div className="db-panel" style={{ maxWidth: 560 }}>
              <div className="db-panel-title" style={{ marginBottom: 4 }}>🔔 Notification Settings</div>
              <div className="db-panel-sub" style={{ marginBottom: 20 }}>Settings are saved in your browser on this device.</div>
              <div className="settings-grid">
                <label className="toggle-item">
                  <input type="checkbox" checked={notifSettings.soundsEnabled} onChange={(e) => updateNotifSettings({ soundsEnabled: e.target.checked })} />
                  <span>Enable alert sounds</span>
                </label>
                <label className="toggle-item">
                  <input type="checkbox" checked={notifSettings.onlyAttackSound} onChange={(e) => updateNotifSettings({ onlyAttackSound: e.target.checked })} />
                  <span>Only play sound for attack alerts</span>
                </label>
                <label className="toggle-item">
                  <input type="checkbox" checked={notifSettings.doNotDisturb} onChange={(e) => updateNotifSettings({ doNotDisturb: e.target.checked })} />
                  <span>Do not disturb — mute all popups &amp; sounds</span>
                </label>
              </div>
              <div className="db-sound-test">
                <button className="db-btn-ghost" onClick={() => { playAlertTone('suspicious'); if (!notifSettings.doNotDisturb) pushToast('warning', 'Sound Test', 'Suspicious tone played') }}>
                  ▶ Test suspicious sound
                </button>
                <button className="db-btn-danger-ghost" onClick={() => { playAlertTone('attack'); if (!notifSettings.doNotDisturb) pushToast('danger', 'Sound Test', 'Attack tone played') }}>
                  ▶ Test attack sound
                </button>
              </div>

              <div className="db-sound-test" style={{ marginTop: 18 }}>
                <div className="db-panel-title" style={{ fontSize: 14 }}>Recent Attack & Suspicious Descriptions</div>
              </div>
              {notificationHistory.length === 0 ? (
                <div className="muted">No attack or suspicious traffic recorded yet.</div>
              ) : (
                <div className="np-history-list">
                  {notificationHistory.map((item) => (
                    <button key={item.id} type="button" className="np-history-item" onClick={() => openDetail(item.id)}>
                      <div className="np-history-top">
                        <span className={classificationPillClass(item.classification)}>{item.classification}</span>
                        <span className={severityPillClass(item.severity)}>{item.severity}</span>
                        <span className="muted">#{item.id}</span>
                        <span className="muted">{formatTime(item.timestamp)}</span>
                      </div>
                      <div className="np-history-path">{item.source} → {item.destination}</div>
                      <div className="np-history-reason">{item.reason}</div>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* ── LIVE CAPTURE PAGE ── */}
          {page === 'capture' && (
            <div className="cp-root">

              {/* page header + live badge */}
              <div className="cp-header">
                <div>
                  <div className="db-panel-title">📡 Live Interface Capture</div>
                  <div className="db-panel-sub">Select a NIC and start real-time packet inspection + ML classification.</div>
                </div>
                {captureStatus?.is_running
                  ? <div className="cp-live-badge">● LIVE</div>
                  : <div className="cp-idle-badge">○ IDLE</div>}
              </div>

              {/* ── PERMISSION CARD ── */}
              <div className={`db-panel cp-perm-card ${
                permStatus?.has_permission ? 'cp-perm-ok'
                : permStatus ? 'cp-perm-denied'
                : ''}`}
              >
                <div className="cp-perm-row">
                  <div className="cp-perm-left">
                    <div className="cp-perm-icon">
                      {permChecking ? '⏳' : permStatus?.has_permission ? '🟢' : '🔴'}
                    </div>
                    <div>
                      <div className="cp-perm-title">
                        {permChecking
                          ? 'Checking permission…'
                          : permStatus?.has_permission
                            ? 'CAP_NET_RAW — Ready'
                            : 'CAP_NET_RAW — Not Granted'}
                      </div>
                      <div className="cp-perm-sub">
                        {permStatus
                          ? permStatus.message
                          : 'Click "Check" to verify capture privileges.'}
                      </div>
                      {permStatus && (
                        <div className="cp-perm-py">Python: <code>{permStatus.python_exe}</code></div>
                      )}
                    </div>
                  </div>
                  <div className="cp-perm-actions">
                    <button className="db-btn-ghost" onClick={handleCheckPermission} disabled={permChecking}>
                      {permChecking ? '…' : '↻ Check'}
                    </button>
                    {!permStatus?.has_permission && (
                      <button
                        className="cp-btn-grant"
                        onClick={handleGrantPermission}
                        disabled={grantLoading}
                      >
                        {grantLoading ? 'Granting…' : '🔓 Grant Permission'}
                      </button>
                    )}
                  </div>
                </div>

                {/* grant result feedback */}
                {grantResult && !grantResult.success && (
                  <div className="cp-grant-msg cp-grant-fail">
                    {grantResult.message}
                  </div>
                )}
                {grantResult?.success && (
                  <div className="cp-grant-msg cp-grant-ok">
                    ✔ {grantResult.message}
                    {grantResult.needs_restart && (
                      <span> — Restart the backend once for the capability to take effect.</span>
                    )}
                  </div>
                )}

                {/* one-shot setup accordion */}
                {(grantResult?.needs_sudoers || (!permStatus?.has_permission && permStatus)) && (
                  <div className="cp-setup-accordion">
                    <button
                      className="cp-setup-toggle"
                      onClick={() => setSetupExpanded((v) => !v)}
                    >
                      {setupExpanded ? '▾' : '▸'}&nbsp; Run this <strong>once</strong> in a terminal to enable password-free grants forever
                    </button>
                    {setupExpanded && permStatus && (
                      <div className="cp-setup-body">
                        <div className="cp-setup-desc">
                          This adds a <code>sudoers</code> drop-in that lets the dashboard grant
                          <code>CAP_NET_RAW</code> to <code>{permStatus.python_exe}</code> without
                          ever needing a password again.
                        </div>
                        <div className="cp-setup-code-wrap">
                          <pre className="cp-setup-code">{permStatus.setup_once_command}</pre>
                          <button
                            className={`cp-copy-btn ${setupCopied ? 'cp-copy-done' : ''}`}
                            onClick={() => handleCopySetup(permStatus.setup_once_command)}
                          >
                            {setupCopied ? '✔ Copied!' : 'Copy'}
                          </button>
                        </div>
                        <div className="cp-setup-note">
                          After running this command, click <strong>Grant Permission</strong> above — no terminal needed ever again.
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>

              {captureError && (
                <div className="db-error-banner">
                  <span>⚠ {captureError}</span>
                  <button onClick={() => setCaptureError(null)}>✕</button>
                </div>
              )}
              {promiscWarning && (
                <div className="cp-promisc-warn-banner" role="status">
                  <span>⚠ {promiscWarning}</span>
                  <button type="button" onClick={() => setPromiscWarning(null)}>✕</button>
                </div>
              )}

              {/* ── NIC SELECTOR ── */}
              <div className="db-panel cp-nic-panel">
                <div className="cp-nic-row">
                  <div style={{ flex: 1 }}>
                    <div className="cp-field-label">Network Interface</div>
                    <select
                      className="db-select"
                      value={selectedNic}
                      onChange={(e) => setSelectedNic(e.target.value)}
                      disabled={captureStatus?.is_running}
                    >
                      {nics.length === 0 && <option value="">Loading…</option>}
                      {nics.map((n) => (
                        <option key={n.name} value={n.name}>
                          {n.name} — {n.type} · {n.ip_address} · {n.speed}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="cp-nic-actions">
                    <button className="db-btn-ghost" onClick={loadNics} disabled={nicsLoading}>
                      {nicsLoading ? '…' : '↻ Refresh NICs'}
                    </button>
                    <button className="db-btn-ghost" onClick={handleDownloadPcap} disabled={pcapDownloadLoading}>
                      {pcapDownloadLoading ? 'Downloading…' : '⬇ Download PCAP'}
                    </button>
                    {captureStatus?.is_running ? (
                      <button className="cp-btn-stop" onClick={handleStopCapture} disabled={captureLoading}>
                        {captureLoading ? 'Stopping…' : '⏹ Stop Capture'}
                      </button>
                    ) : (
                      <button
                        className="cp-btn-start"
                        onClick={handleStartCapture}
                        disabled={captureLoading || !selectedNic || !permStatus?.has_permission}
                        title={!permStatus?.has_permission ? 'Grant capture permission first' : undefined}
                      >
                        {captureLoading ? 'Starting…' : '▶ Start Capture'}
                      </button>
                    )}
                  </div>
                </div>

                {/* ── PROMISCUOUS MODE CARD ── */}
                <div className="cp-perm-card" style={{ marginTop: 16 }}>
                  <div className="cp-perm-row">
                    <div className={`cp-perm-icon ${captureStatus?.promiscuous?.active ? 'cp-perm-ok' : 'cp-perm-denied'}`}>
                      {captureStatus?.promiscuous?.active ? '👁' : '🚫'}
                    </div>
                    <div style={{ flex: 1 }}>
                      <div className="cp-perm-title">
                        Promiscuous Mode
                        <span
                          style={{ marginLeft: 10 }}
                          className={
                            captureStatus?.promiscuous?.active
                              ? 'cp-promisc-badge cp-promisc-badge-on'
                              : 'cp-promisc-badge cp-promisc-badge-off'
                          }
                        >
                          {captureStatus?.promiscuous?.active ? 'ACTIVE' : 'OFF'}
                        </span>
                        {promiscPerm != null && (
                          <span
                            style={{ marginLeft: 8 }}
                            className={
                              promiscPerm.sudo_ip_available
                                ? 'cp-promisc-badge cp-promisc-badge-on'
                                : 'cp-promisc-badge cp-promisc-badge-off'
                            }
                          >
                            {promiscPerm.sudo_ip_available ? 'Permission OK' : 'Permission needed'}
                          </span>
                        )}
                      </div>
                      <div className="cp-perm-sub">
                        Required to see traffic not directly addressed to this host (SPAN / mirror ports).
                        When enabled, the sniffer captures <em>all frames</em> on the network segment.
                      </div>
                      {captureStatus?.promiscuous?.last_error && (
                        <div className="cp-promisc-err small" style={{ marginTop: 6 }}>
                          Last error: {captureStatus.promiscuous.last_error}
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Enable-on-start checkbox + manual controls */}
                  <div className="cp-promisc-block" style={{ marginTop: 12 }}>
                    <label className="cp-promisc-check">
                      <input
                        type="checkbox"
                        checked={promiscForCapture}
                        onChange={(e) => setPromiscForCapture(e.target.checked)}
                        disabled={!!captureStatus?.is_running}
                      />
                      <span>Automatically enable promiscuous mode when <strong>Start Capture</strong> is clicked</span>
                    </label>
                    {!captureStatus?.is_running && selectedNic && (
                      <div className="cp-promisc-manual" style={{ marginTop: 10 }}>
                        <span className="muted small">Manual now:</span>
                        <button
                          type="button"
                          className="cp-btn-grant"
                          disabled={promiscManualLoading}
                          onClick={() => { void handleManualPromisc(true) }}
                        >
                          {promiscManualLoading ? '…' : '▶ Enable'}
                        </button>
                        <button
                          type="button"
                          className="db-btn-ghost"
                          disabled={promiscManualLoading}
                          onClick={() => { void handleManualPromisc(false) }}
                        >
                          {promiscManualLoading ? '…' : '⏹ Disable'}
                        </button>
                        <button
                          type="button"
                          className="db-btn-ghost"
                          disabled={promiscPermChecking}
                          onClick={() => { void checkPromiscPerm() }}
                        >
                          {promiscPermChecking ? '…' : '↻ Check Permission'}
                        </button>
                      </div>
                    )}
                  </div>

                  {/* One-time sudoers setup if permission not granted */}
                  {promiscPerm && !promiscPerm.sudo_ip_available && (
                    <div className="cp-setup-accordion" style={{ marginTop: 12 }}>
                      <button
                        type="button"
                        className="cp-setup-toggle"
                        onClick={() => setPromiscSetupExpanded((v) => !v)}
                      >
                        {promiscSetupExpanded ? '▾' : '▸'}&nbsp;
                        Run this <strong>once</strong> in a terminal to enable password-free promiscuous mode
                      </button>
                      {promiscSetupExpanded && (
                        <div className="cp-setup-body">
                          <div className="cp-setup-desc">
                            Adds a <code>sudoers</code> drop-in at{' '}
                            <code>{promiscPerm.sudoers_drop_in}</code> so the dashboard can call{' '}
                            <code>ip link set promisc</code> without ever asking for a password.
                          </div>
                          <div className="cp-setup-code-wrap">
                            <pre className="cp-setup-code">{promiscPerm.setup_once_command}</pre>
                            <button
                              className={`cp-copy-btn ${promiscSetupCopied ? 'cp-copy-done' : ''}`}
                              onClick={() => {
                                navigator.clipboard.writeText(promiscPerm.setup_once_command).then(() => {
                                  setPromiscSetupCopied(true)
                                  setTimeout(() => setPromiscSetupCopied(false), 2500)
                                })
                              }}
                            >
                              {promiscSetupCopied ? '✔ Copied!' : 'Copy'}
                            </button>
                          </div>
                          <div className="cp-setup-note">
                            After running, click <strong>Check Permission</strong> — the dashboard can then toggle promisc mode directly.
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {nics.length > 0 && (
                  <div className="cp-nic-table">
                    {nics.map((n) => (
                      <div
                        key={n.name}
                        className={`cp-nic-row-card ${selectedNic === n.name ? 'cp-nic-selected' : ''}`}
                        onClick={() => { if (!captureStatus?.is_running) setSelectedNic(n.name) }}
                      >
                        <div className="cp-nic-type-icon">{n.type === 'wireless' ? '📶' : '🔌'}</div>
                        <div className="cp-nic-details">
                          <div className="cp-nic-name">{n.name}</div>
                          <div className="cp-nic-meta">{n.ip_address} · {n.mac_address}</div>
                        </div>
                        <div className="cp-nic-right">
                          <div className="cp-nic-speed">{n.speed}</div>
                          <div className={`cp-nic-status ${n.is_active ? 'cp-nic-up' : 'cp-nic-down'}`}>
                            {n.is_active ? 'UP' : 'DOWN'}
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* ── LIVE STATS ── */}
              {captureStatus && (
                <div className="cp-stats-grid">
                  <div className={`cp-stat-card ${captureStatus.is_running ? 'cp-stat-running' : 'cp-stat-idle'}`}>
                    <div className="cp-stat-label">Engine</div>
                    <div className="cp-stat-value">{captureStatus.is_running ? '🟢 RUNNING' : '⚪ STOPPED'}</div>
                  </div>
                  <div className="cp-stat-card">
                    <div className="cp-stat-label">Interface</div>
                    <div className="cp-stat-value">{captureStatus.monitoring_interface ?? '—'}</div>
                  </div>
                  <div className="cp-stat-card">
                    <div className="cp-stat-label">Active Flows</div>
                    <div className="cp-stat-big">{captureStatus.active_flows}</div>
                  </div>
                  <div className="cp-stat-card">
                    <div className="cp-stat-label">Conn Rate (pps)</div>
                    <div className="cp-stat-big">{captureStatus.connection_rate.toFixed(1)}</div>
                  </div>
                  <div className="cp-stat-card">
                    <div className="cp-stat-label">Total Alerts</div>
                    <div className="cp-stat-big">{captureStatus.total_alerts}</div>
                  </div>
                  <div className="cp-stat-card cp-stat-warn">
                    <div className="cp-stat-label">Unresolved</div>
                    <div className="cp-stat-big">{captureStatus.unresolved_alerts}</div>
                  </div>
                  <div className="cp-stat-card">
                    <div className="cp-stat-label">Packets Seen</div>
                    <div className="cp-stat-big">{captureStatus.total_packets ?? 0}</div>
                    <div className="cp-stat-sub">
                      {captureStatus.total_bytes
                        ? `${(captureStatus.total_bytes / (1024 * 1024)).toFixed(2)} MB captured`
                        : 'No packet bytes yet'}
                    </div>
                    <div className="cp-stat-sub">
                      PCAP: {captureStatus.pcap?.filename ?? 'Not initialized'}
                    </div>
                  </div>
                  <div className="cp-stat-card">
                    <div className="cp-stat-label">Last Packet</div>
                    <div className="cp-stat-value">
                      {captureStatus.last_packet_seen
                        ? new Date(captureStatus.last_packet_seen).toLocaleString()
                        : 'No packets seen'}
                    </div>
                    <div className="cp-stat-sub">
                      IP: {captureStatus.ip_packets ?? 0} · Non-IP: {captureStatus.non_ip_packets ?? 0}
                    </div>
                  </div>
                  <div className="cp-stat-card">
                    <div className="cp-stat-label">Control Frames</div>
                    <div className="cp-stat-value">
                      ARP {captureStatus.control_frames?.arp ?? 0} · LLDP {captureStatus.control_frames?.lldp ?? 0}
                    </div>
                    <div className="cp-stat-sub">
                      STP {captureStatus.control_frames?.stp ?? 0} · CDP {captureStatus.control_frames?.cdp ?? 0} · Other {captureStatus.control_frames?.other ?? 0}
                    </div>
                  </div>
                  <div className="cp-stat-card">
                    <div className="cp-stat-label">L3 / L4 Mix</div>
                    <div className="cp-stat-value">
                      TCP {captureStatus.transport_packets?.tcp ?? 0} · UDP {captureStatus.transport_packets?.udp ?? 0}
                    </div>
                    <div className="cp-stat-sub">
                      ICMP {captureStatus.transport_packets?.icmp ?? 0}
                    </div>
                  </div>
                </div>
              )}

              {/* ── Intrusion prevention (sensor-side suppression) ── */}
              {captureStatus?.prevention && token && (
                <div className="db-panel cp-dpi-panel" style={{ marginTop: 18 }}>
                  <div className="db-panel-title" style={{ marginBottom: 10 }}>Intrusion prevention</div>
                  <p className="cp-dpi-intro muted" style={{ marginBottom: 14 }}>
                    When enabled, traffic whose <strong>source IP</strong> is on the block list is skipped for live flow
                    analysis (no new alerts from that source on this sensor). On a passive mirror this does not stop
                    production packets; combine with firewall or inline enforcement for real blocking.
                    Signature rules with action drop/reject add the source automatically while prevention is on.
                  </p>
                  <div className="cp-promisc-block" style={{ display: 'flex', flexWrap: 'wrap', gap: '12px 24px', alignItems: 'center' }}>
                    <label className="cp-promisc-check">
                      <input
                        type="checkbox"
                        checked={captureStatus.prevention.enabled}
                        disabled={preventionSaving || !canPreventionAdmin}
                        onChange={async () => {
                          if (!token || !canPreventionAdmin) return
                          setPreventionSaving(true)
                          try {
                            await patchPreventionConfig(token, { enabled: !captureStatus.prevention!.enabled })
                            setCaptureStatus(await getCaptureStatus())
                          } catch (e) {
                            pushToast('danger', 'Prevention', e instanceof Error ? e.message : String(e))
                          } finally {
                            setPreventionSaving(false)
                          }
                        }}
                      />
                      <span>Prevention enabled</span>
                    </label>
                    <label className="cp-promisc-check">
                      <input
                        type="checkbox"
                        checked={captureStatus.prevention.suppress_analysis_for_blocked}
                        disabled={preventionSaving || !canPreventionAdmin}
                        onChange={async () => {
                          if (!token || !canPreventionAdmin) return
                          setPreventionSaving(true)
                          try {
                            await patchPreventionConfig(token, {
                              suppress_analysis_for_blocked: !captureStatus.prevention!.suppress_analysis_for_blocked
                            })
                            setCaptureStatus(await getCaptureStatus())
                          } catch (e) {
                            pushToast('danger', 'Prevention', e instanceof Error ? e.message : String(e))
                          } finally {
                            setPreventionSaving(false)
                          }
                        }}
                      />
                      <span>Suppress live analysis for blocked sources</span>
                    </label>
                    <label className="cp-promisc-check">
                      <input
                        type="checkbox"
                        checked={captureStatus.prevention.auto_block_enabled}
                        disabled={preventionSaving || !canPreventionAdmin}
                        onChange={async () => {
                          if (!token || !canPreventionAdmin) return
                          setPreventionSaving(true)
                          try {
                            await patchPreventionConfig(token, {
                              auto_block_enabled: !captureStatus.prevention!.auto_block_enabled
                            })
                            setCaptureStatus(await getCaptureStatus())
                          } catch (e) {
                            pushToast('danger', 'Prevention', e instanceof Error ? e.message : String(e))
                          } finally {
                            setPreventionSaving(false)
                          }
                        }}
                      />
                      <span>Auto-block on high-severity attack alerts</span>
                    </label>
                    <label className="cp-promisc-check">
                      <input
                        type="checkbox"
                        checked={captureStatus.prevention.auto_block_attack_only}
                        disabled={preventionSaving || !canPreventionAdmin}
                        onChange={async () => {
                          if (!token || !canPreventionAdmin) return
                          setPreventionSaving(true)
                          try {
                            await patchPreventionConfig(token, {
                              auto_block_attack_only: !captureStatus.prevention!.auto_block_attack_only
                            })
                            setCaptureStatus(await getCaptureStatus())
                          } catch (e) {
                            pushToast('danger', 'Prevention', e instanceof Error ? e.message : String(e))
                          } finally {
                            setPreventionSaving(false)
                          }
                        }}
                      />
                      <span>Auto-block attacks only</span>
                    </label>
                    <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <span className="muted">Min severity</span>
                      <select
                        value={captureStatus.prevention.auto_block_min_severity}
                        disabled={preventionSaving || !canPreventionAdmin}
                        onChange={async (ev) => {
                          if (!token || !canPreventionAdmin) return
                          const v = ev.target.value as typeof captureStatus.prevention.auto_block_min_severity
                          setPreventionSaving(true)
                          try {
                            await patchPreventionConfig(token, { auto_block_min_severity: v })
                            setCaptureStatus(await getCaptureStatus())
                          } catch (e) {
                            pushToast('danger', 'Prevention', e instanceof Error ? e.message : String(e))
                          } finally {
                            setPreventionSaving(false)
                          }
                        }}
                      >
                        {(['low', 'medium', 'high', 'critical'] as const).map((s) => (
                          <option key={s} value={s}>{s}</option>
                        ))}
                      </select>
                    </label>
                  </div>
                  <div className="cp-dpi-stat-grid" style={{ marginTop: 14 }}>
                    <div className="cp-dpi-stat">
                      <span className="cp-dpi-stat-k">Blocked IPs</span>
                      <span className="cp-dpi-stat-v">{captureStatus.prevention.blocked_count}</span>
                    </div>
                    <div className="cp-dpi-stat">
                      <span className="cp-dpi-stat-k">Packets suppressed (session)</span>
                      <span className="cp-dpi-stat-v">{captureStatus.prevention.suppressed_packets_session}</span>
                    </div>
                  </div>
                  {canPreventionBlock && (
                    <div style={{ marginTop: 14, display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
                      <input
                        className="form-control form-control-sm"
                        style={{ maxWidth: 220 }}
                        placeholder="IPv4 / IPv6 to block"
                        value={preventionManualIp}
                        onChange={(ev) => setPreventionManualIp(ev.target.value)}
                      />
                      <button
                        type="button"
                        className="btn btn-sm btn-outline-warning"
                        disabled={preventionSaving || !preventionManualIp.trim()}
                        onClick={async () => {
                          if (!token) return
                          setPreventionSaving(true)
                          try {
                            const ipp = preventionManualIp.trim()
                            await preventionBlockIp(token, { ip: ipp, reason: 'Dashboard manual block' })
                            setPreventionManualIp('')
                            setCaptureStatus(await getCaptureStatus())
                            pushToast('info', 'Prevention', `Blocked ${ipp}`)
                          } catch (e) {
                            pushToast('danger', 'Prevention', e instanceof Error ? e.message : String(e))
                          } finally {
                            setPreventionSaving(false)
                          }
                        }}
                      >
                        Add block
                      </button>
                      {canPreventionAdmin && (
                        <button
                          type="button"
                          className="btn btn-sm btn-outline-secondary"
                          disabled={preventionSaving || captureStatus.prevention.blocked_count === 0}
                          onClick={async () => {
                            if (!token) return
                            if (!window.confirm(`Remove all ${captureStatus.prevention!.blocked_count} blocked IPs?`)) return
                            setPreventionSaving(true)
                            try {
                              await preventionClearAllBlocks(token)
                              setCaptureStatus(await getCaptureStatus())
                              pushToast('info', 'Prevention', 'Block list cleared.')
                            } catch (e) {
                              pushToast('danger', 'Prevention', e instanceof Error ? e.message : String(e))
                            } finally {
                              setPreventionSaving(false)
                            }
                          }}
                        >
                          Clear all blocks
                        </button>
                      )}
                    </div>
                  )}
                  {captureStatus.prevention.blocked_count > 0 && (
                    <div className="cp-dpi-table-wrap" style={{ marginTop: 12 }}>
                      <div className="cp-dpi-table-title">Blocked sources</div>
                      <table className="table table-dark table-sm cp-dpi-table mb-0">
                        <thead>
                          <tr>
                            <th>IP</th>
                            <th>Trigger</th>
                            <th>Reason</th>
                            {canPreventionBlock ? <th /> : null}
                          </tr>
                        </thead>
                        <tbody>
                          {Object.entries(captureStatus.prevention.blocked).map(([ip, row]) => (
                            <tr key={ip}>
                              <td><code>{ip}</code></td>
                              <td>{row.trigger}</td>
                              <td className="muted">{row.reason}</td>
                              {canPreventionBlock ? (
                                <td>
                                  <button
                                    type="button"
                                    className="btn btn-sm btn-outline-light"
                                    disabled={preventionSaving}
                                    onClick={async () => {
                                      if (!token) return
                                      setPreventionSaving(true)
                                      try {
                                        await preventionUnblockIp(token, ip)
                                        setCaptureStatus(await getCaptureStatus())
                                      } catch (e) {
                                        pushToast('danger', 'Prevention', e instanceof Error ? e.message : String(e))
                                      } finally {
                                        setPreventionSaving(false)
                                      }
                                    }}
                                  >
                                    Remove
                                  </button>
                                </td>
                              ) : null}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )}

              {/* ── DEEP PACKET INSPECTION (DPI) ── */}
              {captureStatus?.dpi?.enabled && (
                <div className="db-panel cp-dpi-panel">
                  <div className="db-panel-title" style={{ marginBottom: 12 }}>Deep packet inspection</div>
                  <p className="cp-dpi-intro muted" style={{ marginBottom: 14 }}>
                    Cleartext HTTP/DNS/SSH metadata, TLS ClientHello SNI (no decryption), IPv4 header checksum validation,
                    and protocol/port mismatch detection. Encrypted payloads inside TLS are not inspected.
                  </p>
                  <div className="cp-dpi-stat-grid">
                    {captureStatus.dpi.stats && Object.entries(captureStatus.dpi.stats).map(([k, v]) => (
                      <div key={k} className="cp-dpi-stat">
                        <span className="cp-dpi-stat-k">{k.replace(/_/g, ' ')}</span>
                        <span className="cp-dpi-stat-v">{typeof v === 'number' ? v.toLocaleString() : String(v)}</span>
                      </div>
                    ))}
                  </div>
                  {captureStatus.dpi.stats && (captureStatus.dpi.stats.ipv4_checksum_fail ?? 0) > 0 && (
                    <div className="cp-dpi-warn" role="status">
                      IPv4 checksum failures detected — review for link errors or spoofed packets.
                    </div>
                  )}
                  {captureStatus.dpi.recent_findings && captureStatus.dpi.recent_findings.length > 0 && (
                    <div className="cp-dpi-table-wrap">
                      <div className="cp-dpi-table-title">Recent DPI findings</div>
                      <table className="table table-dark table-sm cp-dpi-table mb-0">
                        <thead>
                          <tr>
                            <th>Time</th>
                            <th>Kind</th>
                            <th>Severity</th>
                            <th>Summary</th>
                            <th>Flow</th>
                          </tr>
                        </thead>
                        <tbody>
                          {captureStatus.dpi.recent_findings.slice(0, 25).map((f, i) => (
                            <tr key={`${f.ts}-${i}`}>
                              <td className="text-nowrap">{new Date(f.ts).toLocaleTimeString()}</td>
                              <td><span className="badge bg-secondary">{f.kind}</span></td>
                              <td>{f.severity}</td>
                              <td className="cp-dpi-summary">{f.summary}</td>
                              <td className="text-nowrap small">{f.src_ip}:{f.sport} → {f.dst_ip}:{f.dport}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                  {captureStatus.dpi.notes && (
                    <ul className="cp-dpi-notes small muted mb-0 mt-3">
                      {captureStatus.dpi.notes.map((n) => (
                        <li key={n}>{n}</li>
                      ))}
                    </ul>
                  )}
                </div>
              )}

              {/* ── PROTOCOL TIMELINE ── */}
              {captureTimeline.length > 1 && (
                <div className="cp-chart-grid">
                  <div className="db-panel cp-chart-card">
                    <div className="db-panel-title" style={{ marginBottom: 10 }}>Realtime Capture Throughput & Mix</div>
                    <ResponsiveContainer width="100%" height={260}>
                      <LineChart data={captureTimeline}>
                        <CartesianGrid stroke="rgba(255,255,255,0.08)" />
                        <XAxis dataKey="label" stroke="#6a82a0" tick={{ fill: '#7f95b1', fontSize: 11 }} />
                        <YAxis stroke="#6a82a0" tick={{ fill: '#7f95b1', fontSize: 11 }} />
                        <Tooltip contentStyle={{ background: '#0a1525', border: '1px solid rgba(79,140,255,0.25)', borderRadius: 10 }} />
                        <Legend wrapperStyle={{ color: '#8ca3bf', fontSize: 12 }} />
                        <Line type="monotone" dataKey="pps" name="Packets/sec" stroke="#4f8cff" strokeWidth={2} dot={false} />
                        <Line type="monotone" dataKey="ip" name="IP Packets (total)" stroke="#28d17c" strokeWidth={2} dot={false} />
                        <Line type="monotone" dataKey="nonIp" name="Non-IP Packets (total)" stroke="#f7b731" strokeWidth={2} dot={false} />
                      </LineChart>
                    </ResponsiveContainer>
                  </div>
                  <div className="db-panel cp-chart-card">
                    <div className="db-panel-title" style={{ marginBottom: 10 }}>Control Protocol Visibility (SPAN)</div>
                    <ResponsiveContainer width="100%" height={260}>
                      <LineChart data={captureTimeline}>
                        <CartesianGrid stroke="rgba(255,255,255,0.08)" />
                        <XAxis dataKey="label" stroke="#6a82a0" tick={{ fill: '#7f95b1', fontSize: 11 }} />
                        <YAxis stroke="#6a82a0" tick={{ fill: '#7f95b1', fontSize: 11 }} />
                        <Tooltip contentStyle={{ background: '#0a1525', border: '1px solid rgba(79,140,255,0.25)', borderRadius: 10 }} />
                        <Legend wrapperStyle={{ color: '#8ca3bf', fontSize: 12 }} />
                        <Line type="monotone" dataKey="arp" name="ARP" stroke="#4f8cff" strokeWidth={2} dot={false} />
                        <Line type="monotone" dataKey="lldp" name="LLDP" stroke="#9b6dff" strokeWidth={2} dot={false} />
                        <Line type="monotone" dataKey="stp" name="STP" stroke="#ff8c42" strokeWidth={2} dot={false} />
                        <Line type="monotone" dataKey="cdp" name="CDP" stroke="#28d17c" strokeWidth={2} dot={false} />
                        <Line type="monotone" dataKey="other" name="Other L2" stroke="#f7b731" strokeWidth={2} dot={false} />
                      </LineChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              )}

              {/* ── HOW IT WORKS ── */}
              <div className="db-panel cp-how-panel">
                <div className="db-panel-title" style={{ marginBottom: 14 }}>How it works</div>
                <div className="cp-flow">
                  <div className="cp-flow-step">
                    <div className="cp-flow-num">1</div>
                    <div>
                      <div className="cp-flow-title">Packet Capture</div>
                      <div className="cp-flow-desc">Scapy <code>AsyncSniffer</code> captures full Ethernet traffic on the selected NIC (IP + non-IP control frames such as ARP/LLDP/STP/CDP).</div>
                    </div>
                  </div>
                  <div className="cp-flow-arrow">→</div>
                  <div className="cp-flow-step">
                    <div className="cp-flow-num">2</div>
                    <div>
                      <div className="cp-flow-title">DPI &amp; Flow Aggregation</div>
                      <div className="cp-flow-desc">Deep inspection classifies cleartext protocols, extracts TLS SNI from handshakes, validates IPv4 checksums, and aggregates 5-tuple flows.</div>
                    </div>
                  </div>
                  <div className="cp-flow-arrow">→</div>
                  <div className="cp-flow-step">
                    <div className="cp-flow-num">3</div>
                    <div>
                      <div className="cp-flow-title">Feature Extraction</div>
                      <div className="cp-flow-desc">Each flow is converted to a <code>TrafficSample</code> (packet size, dst port, SYN flag, conn rate, failed logins) every ~1.5 s.</div>
                    </div>
                  </div>
                  <div className="cp-flow-arrow">→</div>
                  <div className="cp-flow-step">
                    <div className="cp-flow-num">4</div>
                    <div>
                      <div className="cp-flow-title">ML Classification</div>
                      <div className="cp-flow-desc">The ML model classifies each sample as <em>benign / suspicious / attack</em>. Positives appear in the Alert Feed.</div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* ── TOPOLOGY & RULES PAGE ── */}
          {page === 'topology' && (
            <div className="tp-root">
              <div className="db-kpi-strip">
                <div className="db-kpi-card db-kpi-blue">
                  <div className="db-kpi-label">Discovered Devices</div>
                  <div className="db-kpi-value">{topology?.nodes.length ?? 0}</div>
                </div>
                <div className="db-kpi-card db-kpi-red">
                  <div className="db-kpi-label">Affected Area</div>
                  <div className="db-kpi-value">{topology?.affected_ips.length ?? 0}</div>
                </div>
                <div className="db-kpi-card db-kpi-yellow">
                  <div className="db-kpi-label">Dropped In</div>
                  <div className="db-kpi-value">{sensorHealth?.dropped_packets.drop_in ?? 0}</div>
                </div>
                <div className="db-kpi-card db-kpi-purple">
                  <div className="db-kpi-label">Dropped Out</div>
                  <div className="db-kpi-value">{sensorHealth?.dropped_packets.drop_out ?? 0}</div>
                </div>
              </div>

              {topologyError && (
                <div className="db-error-banner">
                  <span>⚠ {topologyError}</span>
                  <button onClick={() => setTopologyError(null)}>✕</button>
                </div>
              )}
              {rulesError && (
                <div className="db-error-banner">
                  <span>⚠ {rulesError}</span>
                  <button onClick={() => setRulesError(null)}>✕</button>
                </div>
              )}

              <div className="tp-grid">
                <div className="db-panel">
                  <div className="db-panel-header">
                    <div>
                      <div className="db-panel-title">Network Topology Map</div>
                      <div className="db-panel-sub">Highlighted red devices/links are impacted by attack or suspicious alerts.</div>
                      {topology?.map_basis && <div className="db-panel-sub">Basis: {topology.map_basis}</div>}
                    </div>
                    <button className="db-btn-ghost" onClick={() => void refreshTopologyData()} disabled={topologyLoading}>
                      {topologyLoading ? 'Refreshing…' : '↻ Refresh map'}
                    </button>
                    <button className="db-btn-ghost" onClick={() => { setMapScale(1); setMapOffset({ x: 0, y: 0 }) }}>
                      Reset View
                    </button>
                  </div>
                  {topology ? (
                    <div className="tp-map-wrap">
                      <svg
                        viewBox="0 0 900 380"
                        className="tp-map-svg"
                        role="img"
                        aria-label="Network topology"
                        onWheel={onMapWheel}
                        onMouseDown={onMapMouseDown}
                        onMouseMove={onMapMouseMove}
                        onMouseUp={onMapMouseUp}
                        onMouseLeave={onMapMouseUp}
                      >
                        {(() => {
                          const sensor = topology.nodes.find((n) => n.type === 'sensor')
                          const hosts = topology.nodes.filter((n) => n.type !== 'sensor')
                          const center = { x: 450, y: 190 }
                          const radius = 130
                          const points = new Map<string, { x: number; y: number; node: typeof hosts[number] | typeof sensor }>()
                          if (sensor) points.set(sensor.id, { x: center.x, y: center.y, node: sensor })
                          hosts.forEach((h, idx) => {
                            const a = (Math.PI * 2 * idx) / Math.max(hosts.length, 1)
                            points.set(h.id, { x: center.x + Math.cos(a) * radius, y: center.y + Math.sin(a) * radius, node: h })
                          })
                          const lines = topology.edges.map((e, idx) => {
                            const s = points.get(e.source)
                            const t = points.get(e.target)
                            if (!s || !t) return null
                            return (
                              <line
                                key={`edge-${idx}`}
                                x1={s.x}
                                y1={s.y}
                                x2={t.x}
                                y2={t.y}
                                className={e.affected ? 'tp-edge tp-edge-affected' : 'tp-edge'}
                              />
                            )
                          })
                          const circles = Array.from(points.values()).map((p, idx) => (
                            <g key={`node-${idx}`}>
                              <circle
                                cx={p.x}
                                cy={p.y}
                                r={p.node?.type === 'sensor' ? 24 : 18}
                                className={`${p.node?.affected ? 'tp-node tp-node-affected' : 'tp-node'} tp-node-clickable`}
                                onClick={() => {
                                  setSelectedNodeIp(p.node?.ip ?? null)
                                }}
                              />
                              <text x={p.x} y={p.y + 4} textAnchor="middle" className="tp-node-text">
                                {p.node?.type === 'sensor' ? 'IDS' : 'H'}
                              </text>
                              <text x={p.x} y={p.y + 34} textAnchor="middle" className="tp-node-label">
                                {p.node?.ip}
                              </text>
                            </g>
                          ))
                          return (
                            <g transform={`translate(${mapOffset.x}, ${mapOffset.y}) scale(${mapScale})`}>
                              {lines}
                              {circles}
                            </g>
                          )
                        })()}
                      </svg>
                    </div>
                  ) : (
                    <div className="muted">{topologyLoading ? 'Loading topology…' : 'No topology data yet.'}</div>
                  )}
                </div>

                <div className="db-panel">
                  <div className="db-panel-title" style={{ marginBottom: 8 }}>Sensor Resource Status</div>
                  {!sensorHealth ? (
                    <div className="muted">No sensor health snapshot yet.</div>
                  ) : (
                    <div className="tp-sensor-list">
                      <div><strong>Status:</strong> {sensorHealth.sensor_running ? 'Running' : 'Stopped'}</div>
                      <div><strong>Interface:</strong> {sensorHealth.monitoring_interface || 'N/A'}</div>
                      <div><strong>CPU:</strong> {sensorHealth.cpu_percent}%</div>
                      <div><strong>Memory:</strong> {sensorHealth.memory_percent}%</div>
                      <div><strong>Process RSS:</strong> {sensorHealth.process_rss_mb} MB</div>
                      <div><strong>Threads:</strong> {sensorHealth.threads}</div>
                      <div><strong>Dropped In:</strong> {sensorHealth.dropped_packets.drop_in}</div>
                      <div><strong>Dropped Out:</strong> {sensorHealth.dropped_packets.drop_out}</div>
                      <div><strong>Errors In/Out:</strong> {sensorHealth.dropped_packets.err_in} / {sensorHealth.dropped_packets.err_out}</div>
                    </div>
                  )}
                  <div className="db-sidebar-divider" />
                  <div className="db-panel-title" style={{ marginBottom: 8 }}>Affected Blast Radius</div>
                  {blastAreas.length === 0 ? (
                    <div className="muted">No impacted subnet area currently.</div>
                  ) : (
                    <div className="tp-sensor-list">
                      {blastAreas.slice(0, 6).map((a) => (
                        <div key={a.subnet} className="tp-blast-chip">
                          <strong>{a.subnet}</strong> · hosts {a.host_count} · alerts {a.alerts} · critical {a.critical}
                        </div>
                      ))}
                    </div>
                  )}
                  <div className="db-sidebar-divider" />
                  <div className="db-panel-title" style={{ marginBottom: 8 }}>Node Drill-Down</div>
                  {!selectedNodeIp ? (
                    <div className="muted">Click a node on the topology map to inspect it.</div>
                  ) : !selectedNodeDetails ? (
                    <div className="muted">Loading node details for {selectedNodeIp}…</div>
                  ) : (
                    <div className="tp-sensor-list">
                      <div><strong>Node:</strong> {selectedNodeDetails.node_ip}</div>
                      <div><strong>Flows:</strong> {selectedNodeDetails.flow_count}</div>
                      <div><strong>Traffic:</strong> {(selectedNodeDetails.bytes_total / (1024 * 1024)).toFixed(2)} MB</div>
                      <div><strong>Related Alerts:</strong> {selectedNodeDetails.alert_summary.total}</div>
                      <div><strong>Attack/Suspicious:</strong> {selectedNodeDetails.alert_summary.classification.attack ?? 0} / {selectedNodeDetails.alert_summary.classification.suspicious ?? 0}</div>
                      {selectedNodeDetails.top_peers.length > 0 && (
                        <div><strong>Top Peer:</strong> {selectedNodeDetails.top_peers[0].ip} ({selectedNodeDetails.top_peers[0].connections} conns)</div>
                      )}
                      {selectedNodeDetails.recent_alerts.length > 0 && (
                        <div><strong>Latest Alert:</strong> {selectedNodeDetails.recent_alerts[0].classification} / {selectedNodeDetails.recent_alerts[0].severity}</div>
                      )}
                    </div>
                  )}
                </div>
              </div>

              <div className="db-panel">
                <div className="db-panel-header">
                  <div>
                    <div className="db-panel-title">Rule & Signature Management</div>
                    <div className="db-panel-sub">Use editor to add/update rules. Update Manager refreshes signature feed.</div>
                  </div>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <button className="db-btn-ghost" onClick={() => token && void refreshRulesData(token)} disabled={rulesLoading}>
                      {rulesLoading ? 'Loading…' : '↻ Reload'}
                    </button>
                    <button className="cp-btn-start" onClick={handleUpdateSignatures}>⬇ Update Signatures</button>
                    <button className="db-btn-ghost" onClick={() => void handleExportSignatures('json')}>Export JSON</button>
                    <button className="db-btn-ghost" onClick={() => void handleExportSignatures('suricata')}>Export Rules</button>
                  </div>
                </div>
                <div className="tp-rule-editor">
                  <input className="db-search" placeholder="Rule name" value={ruleDraft.name} onChange={(e) => setRuleDraft((p) => ({ ...p, name: e.target.value }))} />
                  <input className="db-search" placeholder="Pattern / signature expression" value={ruleDraft.pattern} onChange={(e) => setRuleDraft((p) => ({ ...p, pattern: e.target.value }))} />
                  <select className="db-select" value={ruleDraft.severity} onChange={(e) => setRuleDraft((p) => ({ ...p, severity: e.target.value as SignatureRule['severity'] }))}>
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                  </select>
                  <select className="db-select" value={ruleDraft.protocol} onChange={(e) => setRuleDraft((p) => ({ ...p, protocol: e.target.value as NonNullable<SignatureRule['protocol']> }))}>
                    <option value="any">Any Protocol</option>
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                    <option value="icmp">ICMP</option>
                    <option value="ip">IP</option>
                  </select>
                  <input className="db-search" placeholder="Source CIDR or IP (e.g. 10.0.0.0/24)" value={ruleDraft.source_cidr} onChange={(e) => setRuleDraft((p) => ({ ...p, source_cidr: e.target.value }))} />
                  <input className="db-search" placeholder="Destination CIDR or IP" value={ruleDraft.destination_cidr} onChange={(e) => setRuleDraft((p) => ({ ...p, destination_cidr: e.target.value }))} />
                  <input className="db-search" placeholder="Source Port (any, 80, 1000:2000)" value={ruleDraft.source_port} onChange={(e) => setRuleDraft((p) => ({ ...p, source_port: e.target.value }))} />
                  <input className="db-search" placeholder="Destination Port" value={ruleDraft.destination_port} onChange={(e) => setRuleDraft((p) => ({ ...p, destination_port: e.target.value }))} />
                  <select className="db-select" value={ruleDraft.direction} onChange={(e) => setRuleDraft((p) => ({ ...p, direction: e.target.value as NonNullable<SignatureRule['direction']> }))}>
                    <option value="any">Any Direction</option>
                    <option value="inbound">Inbound</option>
                    <option value="outbound">Outbound</option>
                    <option value="lateral">Lateral</option>
                  </select>
                  <select className="db-select" value={ruleDraft.action} onChange={(e) => setRuleDraft((p) => ({ ...p, action: e.target.value as NonNullable<SignatureRule['action']> }))}>
                    <option value="alert">Alert</option>
                    <option value="drop">Drop</option>
                    <option value="reject">Reject</option>
                    <option value="log">Log</option>
                  </select>
                  <input className="db-search" placeholder="Description (optional)" value={ruleDraft.description} onChange={(e) => setRuleDraft((p) => ({ ...p, description: e.target.value }))} />
                  <label className="db-check">
                    <input type="checkbox" checked={ruleDraft.enabled} onChange={(e) => setRuleDraft((p) => ({ ...p, enabled: e.target.checked }))} />
                    Enabled
                  </label>
                  <button className="cp-btn-start" onClick={handleSaveRule}>{ruleDraft.id ? 'Update Rule' : 'Add Rule'}</button>
                </div>
                <div className="tp-import-row">
                  <input
                    type="file"
                    accept=".json,.rules,.txt"
                    onChange={(e) => setImportFile(e.target.files?.[0] ?? null)}
                  />
                  <select className="db-select" value={importMode} onChange={(e) => setImportMode(e.target.value as 'merge' | 'replace')}>
                    <option value="merge">Merge import</option>
                    <option value="replace">Replace all</option>
                  </select>
                  <button className="db-btn-ghost" onClick={handleImportSignatures} disabled={!importFile}>Import Signatures</button>
                </div>
                <div className="tp-rules-table-wrap">
                  <table className="db-table">
                    <thead>
                      <tr>
                        <th>Name</th>
                        <th>Severity</th>
                        <th>Proto</th>
                        <th>Src</th>
                        <th>Dst</th>
                        <th>Action</th>
                        <th>Enabled</th>
                        <th>Pattern</th>
                        <th>Updated</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {signatureRules.length === 0 && (
                        <tr><td colSpan={10} className="muted">No signature rules yet.</td></tr>
                      )}
                      {signatureRules.map((r) => (
                        <tr key={r.id}>
                          <td>{r.name}</td>
                          <td>{r.severity}</td>
                          <td>{r.protocol || 'any'}</td>
                          <td>{(r.source_cidr || 'any')}:{r.source_port || 'any'}</td>
                          <td>{(r.destination_cidr || 'any')}:{r.destination_port || 'any'}</td>
                          <td>{r.action || 'alert'}</td>
                          <td>{r.enabled ? 'Yes' : 'No'}</td>
                          <td className="tp-pattern">{r.pattern}</td>
                          <td>{r.updated_at ? formatTime(r.updated_at) : '-'}</td>
                          <td style={{ whiteSpace: 'nowrap' }}>
                            <button className="db-btn-ghost" onClick={() => setRuleDraft({
                              id: r.id,
                              name: r.name,
                              pattern: r.pattern,
                              severity: r.severity,
                              enabled: r.enabled,
                              description: r.description || '',
                              protocol: r.protocol || 'any',
                              source_cidr: r.source_cidr || '',
                              destination_cidr: r.destination_cidr || '',
                              source_port: r.source_port || '',
                              destination_port: r.destination_port || '',
                              direction: r.direction || 'any',
                              action: r.action || 'alert',
                            })}>Edit</button>
                            <button className="db-btn-ghost" onClick={() => void handleDeleteRule(r.id)} style={{ marginLeft: 8 }}>Delete</button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <div className="db-sidebar-divider" />
                <div className="db-panel-title" style={{ marginBottom: 8 }}>Rule Test / Simulate</div>
                <div className="tp-import-row">
                  <input className="db-search" placeholder="Source IP" value={simDraft.source_ip} onChange={(e) => setSimDraft((p) => ({ ...p, source_ip: e.target.value }))} />
                  <input className="db-search" placeholder="Destination IP" value={simDraft.destination_ip} onChange={(e) => setSimDraft((p) => ({ ...p, destination_ip: e.target.value }))} />
                  <input className="db-search" type="number" placeholder="Source Port" value={simDraft.source_port} onChange={(e) => setSimDraft((p) => ({ ...p, source_port: Number(e.target.value) }))} />
                  <input className="db-search" type="number" placeholder="Destination Port" value={simDraft.destination_port} onChange={(e) => setSimDraft((p) => ({ ...p, destination_port: Number(e.target.value) }))} />
                  <select className="db-select" value={simDraft.protocol} onChange={(e) => setSimDraft((p) => ({ ...p, protocol: e.target.value as 'tcp' | 'udp' | 'icmp' | 'ip' }))}>
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                    <option value="icmp">ICMP</option>
                    <option value="ip">IP</option>
                  </select>
                  <input className="db-search" placeholder="Monitor IP (optional for inbound/outbound)" value={simDraft.monitor_ip} onChange={(e) => setSimDraft((p) => ({ ...p, monitor_ip: e.target.value }))} />
                  <button className="cp-btn-start" onClick={handleSimulateRuleMatch} disabled={simulatingRule}>
                    {simulatingRule ? 'Testing…' : 'Test Rule Match'}
                  </button>
                </div>
                {simResult && (
                  <div className="tp-sim-result">
                    <div>
                      <strong>Result:</strong> {simResult.predicted_classification.toUpperCase()} · severity {simResult.predicted_severity.toUpperCase()} · matched {simResult.match_count}
                    </div>
                    <div style={{ marginTop: 8 }}>
                      <button className="db-btn-ghost" onClick={handleSaveFromSimulation}>
                        Save as New Rule
                      </button>
                    </div>
                    {simResult.matches.length > 0 && (
                      <div className="tp-sensor-list" style={{ marginTop: 8 }}>
                        {simResult.matches.slice(0, 8).map((m) => (
                          <div key={m.id}>
                            <strong>{m.name}</strong> [{m.severity}] {m.action ? `action=${m.action}` : ''} - {m.pattern}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* ── REPORTS PAGE ── */}
          {page === 'reports' && (
            <div className="rp-root">
              <div className="db-kpi-strip">
                <div className="db-kpi-card db-kpi-blue">
                  <div className="db-kpi-label">Stored Alerts</div>
                  <div className="db-kpi-value">{alerts.length}</div>
                </div>
                <div className="db-kpi-card db-kpi-red">
                  <div className="db-kpi-label">Attack Alerts</div>
                  <div className="db-kpi-value">{attackAlertsLive}</div>
                </div>
                <div className="db-kpi-card db-kpi-green">
                  <div className="db-kpi-label">Exports Generated</div>
                  <div className="db-kpi-value">{exportHistory.length}</div>
                </div>
                <div className="db-kpi-card db-kpi-purple">
                  <div className="db-kpi-label">Reports Generated</div>
                  <div className="db-kpi-value">{reportHistory.length}</div>
                </div>
              </div>

              {reportsError && (
                <div className="db-error-banner">
                  <span>⚠ {reportsError}</span>
                  <button onClick={() => setReportsError(null)}>✕</button>
                </div>
              )}

              {/* ── Export records ── */}
              <div className="db-panel">
                <div className="db-panel-title" style={{ marginBottom: 4 }}>⬇ Export Network Records</div>
                <div className="db-panel-sub" style={{ marginBottom: 16 }}>Download alerts or incidents as CSV/JSON files. Apply filters to narrow the export.</div>

                <div className="rp-form-grid">
                  <div>
                    <div className="rp-field-label">Record type</div>
                    <select className="db-select" value={expKind} onChange={(e) => setExpKind(e.target.value as 'alerts' | 'incidents')}>
                      <option value="alerts">Alerts</option>
                      <option value="incidents">Incidents</option>
                    </select>
                  </div>
                  <div>
                    <div className="rp-field-label">Format</div>
                    <select className="db-select" value={expFormat} onChange={(e) => setExpFormat(e.target.value as 'csv' | 'json')}>
                      <option value="csv">CSV</option>
                      <option value="json">JSON</option>
                    </select>
                  </div>
                  <div>
                    <div className="rp-field-label">Severity</div>
                    <select className="db-select" value={expSeverity} onChange={(e) => setExpSeverity(e.target.value)}>
                      <option value="">All</option>
                      <option value="critical">Critical</option>
                      <option value="high">High</option>
                      <option value="medium">Medium</option>
                      <option value="low">Low</option>
                    </select>
                  </div>
                  <div>
                    <div className="rp-field-label">Classification</div>
                    <select className="db-select" value={expClassification} onChange={(e) => setExpClassification(e.target.value)}>
                      <option value="">All</option>
                      <option value="attack">Attack</option>
                      <option value="suspicious">Suspicious</option>
                      <option value="benign">Benign</option>
                    </select>
                  </div>
                  <div>
                    <div className="rp-field-label">Status</div>
                    <select className="db-select" value={expStatus} onChange={(e) => setExpStatus(e.target.value)}>
                      <option value="">All</option>
                      <option value="new">New</option>
                      <option value="investigating">Investigating</option>
                      <option value="confirmed">Confirmed</option>
                      <option value="false_positive">False Positive</option>
                      <option value="resolved">Resolved</option>
                    </select>
                  </div>
                  <div>
                    <div className="rp-field-label">Source IP</div>
                    <input className="db-search" placeholder="e.g. 192.168.1.5" value={expSourceIp} onChange={(e) => setExpSourceIp(e.target.value)} />
                  </div>
                </div>

                <div style={{ marginTop: 16, display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
                  <button className="cp-btn-start" onClick={() => handleExport()} disabled={exportLoading}>
                    {exportLoading ? 'Exporting…' : `⬇ Export ${expKind} as ${expFormat.toUpperCase()}`}
                  </button>
                </div>

                {exportResult && (
                  <div className="rp-result-card rp-result-ok">
                    <div><strong>{exportResult.count}</strong> {exportResult.kind} exported as {exportResult.format.toUpperCase()}</div>
                    <button
                      className="rp-download-link"
                      type="button"
                      onClick={() => handleDownloadFile(exportResult.download_url, exportResult.filename)}
                    >
                      ⬇ Download {exportResult.filename}
                    </button>
                  </div>
                )}
              </div>

              {/* ── Generate report ── */}
              <div className="db-panel">
                <div className="db-panel-title" style={{ marginBottom: 4 }}>📋 Generate Report</div>
                <div className="db-panel-sub" style={{ marginBottom: 16 }}>
                  Generate a comprehensive JSON report with all alerts, incidents, and metrics. Download it for documentation or further analysis.
                </div>

                <div className="rp-form-grid">
                  <div>
                    <div className="rp-field-label">Report type</div>
                    <select className="db-select" value={rptType} onChange={(e) => setRptType(e.target.value as 'summary' | 'alerts' | 'incidents')}>
                      <option value="summary">Full Summary (alerts + incidents + metrics)</option>
                      <option value="alerts">Alerts Only</option>
                      <option value="incidents">Incidents Only</option>
                    </select>
                  </div>
                </div>

                <div style={{ marginTop: 16, display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
                  <button className="cp-btn-start" onClick={handleGenerateReport} disabled={reportLoading}>
                    {reportLoading ? 'Generating…' : '📋 Generate Report'}
                  </button>
                </div>

                {reportResult && (
                  <div className="rp-result-card rp-result-ok">
                    <div>Report <strong>{reportResult.report_id}</strong> generated</div>
                    <button
                      className="rp-download-link"
                      type="button"
                      onClick={() => handleDownloadFile(reportResult.download_url, reportResult.filename)}
                    >
                      ⬇ Download {reportResult.filename}
                    </button>
                  </div>
                )}
              </div>

              {/* ── Download history ── */}
              {(exportHistory.length > 0 || reportHistory.length > 0) && (
                <div className="db-panel">
                  <div className="db-panel-title" style={{ marginBottom: 12 }}>📂 Recent Downloads</div>
                  {reportHistory.length > 0 && (
                    <>
                      <div className="rp-history-subtitle">Reports</div>
                      {reportHistory.map((r) => (
                        <div key={r.report_id} className="rp-history-row">
                          <span className="rp-history-name">{r.filename}</span>
                          <button className="rp-download-link" type="button" onClick={() => handleDownloadFile(r.download_url, r.filename)}>⬇ Download</button>
                        </div>
                      ))}
                    </>
                  )}
                  {exportHistory.length > 0 && (
                    <>
                      <div className="rp-history-subtitle" style={{ marginTop: reportHistory.length > 0 ? 16 : 0 }}>Exports</div>
                      {exportHistory.map((e) => (
                        <div key={e.filename} className="rp-history-row">
                          <span className="rp-history-name">{e.filename}</span>
                          <span className="muted" style={{ marginLeft: 8 }}>{e.count} {e.kind} · {e.format}</span>
                          <button className="rp-download-link" type="button" onClick={() => handleDownloadFile(e.download_url, e.filename)} style={{ marginLeft: 'auto' }}>⬇ Download</button>
                        </div>
                      ))}
                    </>
                  )}
                </div>
              )}
            </div>
          )}

          {/* ── DETAIL PAGE ── */}
          {page === 'detail' && (
            <div className="db-panel db-detail-panel">
              <div className="db-panel-header">
                <div>
                  <div className="db-panel-title">Alert Detail</div>
                  {detailLoading && <div className="muted">Loading…</div>}
                </div>
                <button className="db-btn-ghost" onClick={() => setPage('alerts')}>← Back to Feed</button>
              </div>
              {!detail ? (
                <div className="muted">No alert selected.</div>
              ) : (
                <>
                  <div className="db-detail-meta">
                    <span className="muted">Alert ID:</span> <strong>#{detail.id}</strong>
                    <span className="db-detail-sep" />
                    <span className="muted">{formatTime(detail.timestamp)}</span>
                  </div>
                  <div className="db-detail-grid">
                    <div className="db-detail-cell"><div className="db-detail-label">Source IP</div><div className="db-mono">{detail.source_ip}</div></div>
                    <div className="db-detail-cell"><div className="db-detail-label">Destination IP</div><div className="db-mono">{detail.destination_ip}</div></div>
                    <div className="db-detail-cell"><div className="db-detail-label">Classification</div><span className={classificationPillClass(detail.classification)}>{detail.classification}</span></div>
                    <div className="db-detail-cell"><div className="db-detail-label">Severity</div><span className={severityPillClass(detail.severity)}>{detail.severity}</span></div>
                    <div className="db-detail-cell"><div className="db-detail-label">Confidence</div><div>{confidencePct(detail.confidence)}</div></div>
                    <div className="db-detail-cell"><div className="db-detail-label">Status</div><div>{detail.status}</div></div>
                    <div className="db-detail-cell db-detail-wide"><div className="db-detail-label">Reason</div><div className="muted">{detail.reason}</div></div>
                    <div className="db-detail-cell"><div className="db-detail-label">Feedback</div><div>{detail.feedback}</div></div>
                  </div>
                  {canFeedback && (
                    <div className="db-analyst-box">
                      <div className="db-panel-title" style={{ marginBottom: 12 }}>Analyst Actions</div>
                      <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                        <button className="db-action-full db-action-tp" onClick={() => handleFeedback(detail.id, 'true_positive')}>✔ Mark True Positive</button>
                        <button className="db-action-full db-action-fp" onClick={() => handleFeedback(detail.id, 'false_positive')}>✘ Mark False Positive</button>
                        {canUpdateStatus && (
                          <>
                            <button className="db-btn-ghost" onClick={() => updateStatus(detail.id, 'investigating')}>🔍 Set Investigating</button>
                            <button className="db-btn-ghost" onClick={() => updateStatus(detail.id, 'resolved')}>✅ Resolve</button>
                          </>
                        )}
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>
          )}
        </div>
      </div>

      {/* ── MOBILE BOTTOM BAR ── */}
      <div className="mobile-bottom-bar mobile-only">
        {navItems.map((item) => (
          <button key={item.key} className={`btn ${page === item.key ? 'btn-primary' : ''}`} onClick={() => setPage(item.key)}>
            {item.icon}
          </button>
        ))}
        <button className="btn" onClick={refreshDashboard}>↻</button>
        <UserMenu username={username} role={role} onLogout={onLogout} compact />
      </div>
    </div>
  )
}

