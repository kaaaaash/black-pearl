import { useState } from 'react'
import { motion, AnimatePresence } from 'motion/react'
import {
  Activity, AlertTriangle, ArrowDownRight, ArrowUpRight,
  Bell, Box, CheckCircle2, ChevronDown, ChevronRight,
  CircleDot, Command, Cpu, Crosshair, Database,
  FileSearch, Fingerprint, Gauge, LayoutDashboard,
  LockKeyhole, Menu, Network, Search, Settings2,
  Shield, ShieldAlert, ShieldCheck, Terminal,
  Waves, X, Zap,
} from 'lucide-react'

const navigation = [
  { label: 'Overview', icon: LayoutDashboard, section: 'COMMAND' },
  { label: 'Threat intelligence', icon: Crosshair },
  { label: 'AI investigation', icon: FileSearch },
  { label: 'Response centre', icon: ShieldAlert },
  { label: "Dead Man's Chest", icon: Database, section: 'EVIDENCE' },
  { label: 'Infrastructure', icon: Network, section: 'SYSTEM' },
  { label: 'Settings', icon: Settings2 },
]

const incidents = [
  {
    id: 'INC-0248',
    title: 'Suspicious container execution',
    target: 'payments / api-7d8f9c',
    severity: 'CRITICAL',
    time: '2 min ago',
    type: 'critical',
    technique: 'T1609',
  },
  {
    id: 'INC-0247',
    title: 'Unexpected cluster role binding',
    target: 'cluster-scoped / elevated-binding',
    severity: 'HIGH',
    time: '8 min ago',
    type: 'high',
    technique: 'T1098',
  },
  {
    id: 'INC-0246',
    title: 'Unusual workload source address',
    target: 'identity / worker-node-02',
    severity: 'MEDIUM',
    time: '14 min ago',
    type: 'medium',
    technique: 'T1078',
  },
]

const metrics = [
  {
    label: 'THREATS DETECTED',
    value: '04',
    change: '+2 today',
    icon: Crosshair,
    color: 'green',
  },
  {
    label: 'HIGH SEVERITY',
    value: '02',
    change: 'Requires attention',
    icon: AlertTriangle,
    color: 'red',
  },
  {
    label: 'ACTIONS EXECUTED',
    value: '02',
    change: 'Last 24 hours',
    icon: ShieldCheck,
    color: 'green',
  },
  {
    label: 'LEDGER INTEGRITY',
    value: '100%',
    change: 'Hash chain verified',
    icon: Fingerprint,
    color: 'green',
  },
]

function Sidebar({ active, setActive, mobileOpen, setMobileOpen }) {
  return (
    <>
      {mobileOpen && (
        <button
          className="mobile-backdrop"
          aria-label="Close navigation"
          onClick={() => setMobileOpen(false)}
        />
      )}

      <aside className={`sidebar ${mobileOpen ? 'sidebar-open' : ''}`}>
        <div className="brand">
          <div className="brand-mark">
            <Waves size={21} strokeWidth={1.7} />
          </div>
          <div>
            <div className="brand-name">BLACK PEARL</div>
            <div className="brand-sub">SECURITY OPERATIONS</div>
          </div>
          <button
            className="icon-button mobile-close"
            onClick={() => setMobileOpen(false)}
            aria-label="Close menu"
          >
            <X size={18} />
          </button>
        </div>

        <div className="environment">
          <span className="status-dot" />
          <span>PRODUCTION ENVIRONMENT</span>
          <ChevronDown size={13} />
        </div>

        <nav className="navigation">
          {navigation.map((item) => {
            const Icon = item.icon
            return (
              <div key={item.label}>
                {item.section && (
                  <div className="nav-section">{item.section}</div>
                )}
                <button
                  className={`nav-item ${active === item.label ? 'nav-active' : ''}`}
                  onClick={() => {
                    setActive(item.label)
                    setMobileOpen(false)
                  }}
                >
                  <Icon size={17} strokeWidth={1.7} />
                  <span>{item.label}</span>
                  {item.label === 'Threat intelligence' && (
                    <span className="nav-count">04</span>
                  )}
                </button>
              </div>
            )
          })}
        </nav>

        <div className="sidebar-bottom">
          <div className="operator-card">
            <div className="operator-avatar">OP</div>
            <div className="operator-info">
              <strong>Security Operator</strong>
              <span>ADMINISTRATOR</span>
            </div>
            <CircleDot size={12} className="green" />
          </div>
          <div className="sidebar-version mono">
            KRAKEN CORE <span>·</span> v0.9.0
          </div>
        </div>
      </aside>
    </>
  )
}

function Header({ active, setMobileOpen }) {
  return (
    <header className="topbar">
      <div className="topbar-left">
        <button
          className="icon-button mobile-menu"
          onClick={() => setMobileOpen(true)}
          aria-label="Open navigation"
        >
          <Menu size={19} />
        </button>
        <div className="breadcrumb">
          <span>BLACK PEARL</span>
          <ChevronRight size={13} />
          <strong>{active.toUpperCase()}</strong>
        </div>
      </div>

      <div className="topbar-right">
        <div className="connection">
          <span className="status-dot" />
          ALL SYSTEMS OPERATIONAL
        </div>
        <button className="icon-button notification-button" aria-label="Notifications">
          <Bell size={18} />
          <i />
        </button>
        <div className="topbar-avatar">OP</div>
      </div>
    </header>
  )
}

function MetricCard({ metric, index }) {
  const Icon = metric.icon
  return (
    <motion.div
      className="panel metric-card panel-hover"
      initial={{ opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ delay: index * 0.07, duration: 0.4 }}
    >
      <div className="metric-top">
        <span>{metric.label}</span>
        <Icon size={17} className={metric.color === 'red' ? 'red' : 'green'} />
      </div>
      <div className="metric-value">{metric.value}</div>
      <div className={`metric-change ${metric.color}`}>
        <span className="metric-bullet" />
        {metric.change}
      </div>
    </motion.div>
  )
}

function ThreatChart() {
  const bars = [22, 35, 28, 46, 38, 58, 42, 67, 48, 75, 55, 63, 45, 82, 59, 71, 52, 92, 64, 77, 55, 69, 46, 61]
  return (
    <div className="chart-wrap">
      <div className="chart-y-labels mono">
        <span>100</span>
        <span>075</span>
        <span>050</span>
        <span>025</span>
        <span>000</span>
      </div>
      <div className="chart-main">
        <div className="chart-grid">
          {[0, 1, 2, 3, 4].map((n) => <span key={n} />)}
        </div>
        <div className="chart-bars">
          {bars.map((height, index) => (
            <div className="chart-bar-track" key={index}>
              <motion.div
                className={`chart-bar ${index === 17 ? 'chart-bar-highlight' : ''}`}
                initial={{ height: 0 }}
                animate={{ height: `${height}%` }}
                transition={{ duration: 0.7, delay: index * 0.018 }}
              />
            </div>
          ))}
        </div>
        <div className="chart-x-labels mono">
          <span>00:00</span><span>04:00</span><span>08:00</span>
          <span>12:00</span><span>16:00</span><span>20:00</span>
        </div>
      </div>
    </div>
  )
}

function IncidentFeed() {
  return (
    <div className="incident-list">
      {incidents.map((incident, index) => (
        <motion.div
          className="incident-row"
          key={incident.id}
          initial={{ opacity: 0, x: 12 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ delay: 0.25 + index * 0.09 }}
        >
          <div className={`incident-indicator ${incident.type}`} />
          <div className="incident-content">
            <div className="incident-title">{incident.title}</div>
            <div className="incident-target mono">{incident.target}</div>
            <div className="incident-meta">
              <span className={`severity ${incident.type}`}>{incident.severity}</span>
              <span className="mono">{incident.technique}</span>
              <span>{incident.time}</span>
            </div>
          </div>
          <ChevronRight size={16} className="incident-arrow" />
        </motion.div>
      ))}
    </div>
  )
}

function ClusterHealth() {
  const nodes = [
    { name: 'worker-node-01', status: 'HEALTHY', cpu: 34, memory: 58 },
    { name: 'worker-node-02', status: 'HEALTHY', cpu: 62, memory: 71 },
    { name: 'worker-node-03', status: 'HEALTHY', cpu: 21, memory: 46 },
  ]

  return (
    <div className="node-list">
      {nodes.map((node) => (
        <div className="node-row" key={node.name}>
          <div className="node-icon"><Box size={16} /></div>
          <div className="node-main">
            <div className="node-heading">
              <strong>{node.name}</strong>
              <span className="node-status"><span className="status-dot" />{node.status}</span>
            </div>
            <div className="resource-bars">
              <div className="resource">
                <span>CPU</span>
                <div className="resource-track"><i style={{ width: `${node.cpu}%` }} /></div>
                <span>{node.cpu}%</span>
              </div>
              <div className="resource">
                <span>MEM</span>
                <div className="resource-track"><i style={{ width: `${node.memory}%` }} /></div>
                <span>{node.memory}%</span>
              </div>
            </div>
          </div>
        </div>
      ))}
    </div>
  )
}

function App() {
  const [active, setActive] = useState('Overview')
  const [mobileOpen, setMobileOpen] = useState(false)

  return (
    <div className="app-shell scanline">
      <Sidebar
        active={active}
        setActive={setActive}
        mobileOpen={mobileOpen}
        setMobileOpen={setMobileOpen}
      />

      <main className="main-area grid-bg">
        <Header active={active} setMobileOpen={setMobileOpen} />

        <div className="dashboard-content">
          <div className="demo-banner">
            <span className="demo-indicator" />
            DEMONSTRATION DATA
            <span className="demo-divider">/</span>
            NOT CONNECTED TO LIVE CLUSTER
          </div>

          <section className="page-heading">
            <div>
              <div className="eyebrow mono">COMMAND / OVERVIEW</div>
              <h1>Good evening, Operator.</h1>
              <p>Your cluster security posture at a glance.</p>
            </div>
            <button className="range-button">
              <Activity size={15} />
              LAST 24 HOURS
              <ChevronDown size={14} />
            </button>
          </section>

          <section className="metric-grid">
            {metrics.map((metric, index) => (
              <MetricCard key={metric.label} metric={metric} index={index} />
            ))}
          </section>

          <section className="middle-grid">
            <div className="panel chart-panel">
              <div className="panel-heading">
                <div>
                  <div className="panel-kicker mono">THREAT TELEMETRY</div>
                  <h2>Detection activity</h2>
                </div>
                <div className="chart-legend">
                  <span className="legend-dot" /> EVENTS / HR
                </div>
              </div>
              <div className="chart-summary">
                <strong>28</strong>
                <span>events observed</span>
                <span className="chart-trend"><ArrowUpRight size={14} /> 12.4%</span>
              </div>
              <ThreatChart />
            </div>

            <div className="panel posture-panel">
              <div className="panel-heading">
                <div>
                  <div className="panel-kicker mono">SECURITY POSTURE</div>
                  <h2>Cluster integrity</h2>
                </div>
                <ShieldCheck size={19} className="green" />
              </div>
              <div className="posture-score">
                <div className="score-ring">
                  <div>
                    <strong>94</strong>
                    <span>/ 100</span>
                  </div>
                </div>
                <div className="score-caption">
                  <strong>Healthy posture</strong>
                  <span>Based on demonstration data</span>
                </div>
              </div>
              <div className="posture-checks">
                <div><CheckCircle2 size={15} /> Policy enforcement <span>ACTIVE</span></div>
                <div><CheckCircle2 size={15} /> Audit pipeline <span>ACTIVE</span></div>
                <div><CheckCircle2 size={15} /> Evidence ledger <span>VERIFIED</span></div>
              </div>
            </div>
          </section>

          <section className="bottom-grid">
            <div className="panel incidents-panel">
              <div className="panel-heading">
                <div>
                  <div className="panel-kicker mono">HUNTER / FINDINGS</div>
                  <h2>Recent incidents <span className="heading-count">03</span></h2>
                </div>
                <button className="text-action" onClick={() => setActive('Threat intelligence')}>
                  VIEW ALL <ArrowUpRight size={14} />
                </button>
              </div>
              <IncidentFeed />
            </div>

            <div className="panel infrastructure-panel">
              <div className="panel-heading">
                <div>
                  <div className="panel-kicker mono">KUBERNETES / NODES</div>
                  <h2>Infrastructure</h2>
                </div>
                <span className="node-count">3 NODES</span>
              </div>
              <ClusterHealth />
              <div className="infra-footer">
                <span><span className="status-dot" /> ALL NODES READY</span>
                <span className="mono">DEMO CLUSTER</span>
              </div>
            </div>
          </section>

          <footer className="app-footer">
            <span>BLACK PEARL <i>·</i> KRAKEN SECURITY ENGINE</span>
            <span className="mono">OPERATOR CONSOLE / BUILD 0.1.0</span>
          </footer>
        </div>
      </main>
    </div>
  )
}

export default App