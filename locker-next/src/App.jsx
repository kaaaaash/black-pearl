import { lazy, Suspense, useCallback, useEffect, useState } from 'react'
import { motion, useReducedMotion } from 'motion/react'
import Toolbar from './components/Toolbar'
import BrandMark from './BrandMark'
import { incidents } from './dashboardData'
import { loadLocalKrakenData } from './lib/krakenApi'
import {
  Activity, ArrowUpRight,
  Bell, CheckCircle2, ChevronRight,
  Crosshair, Database, FileSearch, Fingerprint,
  LayoutDashboard, Network, Settings2, ShieldAlert, ShieldCheck,
} from 'lucide-react'

const AbyssCore = lazy(() => import('./abyss/AbyssCore'))
const LandingPage = lazy(() => import('./LandingPage'))
const DashboardPage = lazy(() => import('./DashboardPages'))
const TrustPage = lazy(() => import('./TrustPage'))
const ProfilePage = lazy(() => import('./ProfilePage'))

const navigation = [
  { label: 'Overview', icon: LayoutDashboard, section: 'COMMAND' },
  { label: 'Threat intelligence', icon: Crosshair },
  { label: 'AI investigation', icon: FileSearch },
  { label: 'Response centre', icon: ShieldAlert },
  { label: "Dead Man's Chest", icon: Database, section: 'EVIDENCE' },
  { label: 'Infrastructure', icon: Network, section: 'SYSTEM' },
  { label: 'Settings', icon: Settings2 },
]

const dockTools = navigation.map((item, index) => ({
  id: item.label,
  label: item.label,
  icon: item.icon,
  shortcut: String(index + 1),
}))

const metrics = [
  {
    label: 'AUDIT EVENTS / 5 MIN',
    value: '2,503',
    change: 'AWS EKS · 30 Aug 2026',
    icon: Activity,
    color: 'green',
  },
  {
    label: 'FINDINGS',
    value: '04',
    change: '2 high · 2 medium',
    icon: Crosshair,
    color: 'green',
  },
  {
    label: 'ACTIONS VERIFIED',
    value: '02',
    change: 'Pod quarantine + binding revoke',
    icon: ShieldCheck,
    color: 'green',
  },
  {
    label: 'LEDGER ROWS CHECKED',
    value: '44',
    change: 'Chain intact · 30 Aug 2026',
    icon: Fingerprint,
    color: 'green',
  },
]

function Header({ active, onHome, onAlerts, onProfile, sourceData, profile }) {
  const sourceLabel = sourceData?.findings
    ? 'LOCAL HUNTER RECORDS'
    : sourceData?.ledger
      ? 'LOCAL LEDGER / READ ONLY'
      : sourceData?.connected === false
      ? 'LOCAL API OFFLINE / LAST VERIFIED RECORD'
      : 'AWS EKS / LAST RUN · 30 AUG 2026'

  return (
    <header className="topbar">
      <div className="topbar-left">
        <div className="breadcrumb">
          <button type="button" className="dashboard-home-button" onClick={onHome} aria-label="Black Pearl home">
            <BrandMark className="dashboard-brand-icon" />
            <span className="brand-wordmark">black pearl</span>
          </button>
          <ChevronRight size={13} />
          <strong>{active.toUpperCase()}</strong>
        </div>
      </div>

      <div className="topbar-right">
        <div className="connection">
          <span className="status-dot" />
          {sourceLabel}
        </div>
        <button type="button" className="icon-button notification-button" aria-label="Open threat intelligence" onClick={onAlerts}>
          <Bell size={18} />
          <i />
        </button>
        <button type="button" className="topbar-avatar" onClick={onProfile} aria-label={profile ? `Open profile for ${profile.name || profile.email}` : 'Open profile and sign in'}>
          {profile ? String(profile.name || profile.email || 'OP').split(/[\s@._-]+/).filter(Boolean).slice(0, 2).map((part) => part[0].toUpperCase()).join('') : 'OP'}
        </button>
      </div>
    </header>
  )
}

function MetricCard({ metric, index }) {
  const Icon = metric.icon
  const reduceMotion = useReducedMotion()
  return (
    <motion.div
      className="panel metric-card panel-hover"
      initial={reduceMotion ? false : { opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ delay: reduceMotion ? 0 : index * 0.07, duration: reduceMotion ? 0 : 0.4 }}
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
  const findings = [
    { signal: 'pods/exec', kind: 'new_resource', severity: 'HIGH' },
    { signal: 'cluster role binding', kind: 'new_resource', severity: 'HIGH' },
    { signal: 'create', kind: 'new_verb', severity: 'MEDIUM' },
    { signal: 'get', kind: 'new_verb', severity: 'MEDIUM' },
  ]
  return (
    <div className="recorded-finding-list">
      {findings.map((finding) => (
        <div className="recorded-finding-row" key={`${finding.kind}-${finding.signal}`}>
          <span className={`severity ${finding.severity.toLowerCase()}`}>{finding.severity}</span>
          <strong>{finding.signal}</strong>
          <span className="mono">{finding.kind}</span>
        </div>
      ))}
    </div>
  )
}

function IncidentFeed({ items = incidents }) {
  const reduceMotion = useReducedMotion()
  return (
    <div className="incident-list">
      {items.map((incident, index) => (
        <motion.div
          className="incident-row"
          key={incident.id}
          initial={reduceMotion ? false : { opacity: 0, x: 12 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ delay: reduceMotion ? 0 : 0.25 + index * 0.09, duration: reduceMotion ? 0 : 0.3 }}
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
  return (
    <div className="recorded-cluster-state">
      <div><span>REGION</span><strong>ap-south-1</strong></div>
      <div><span>WORKERS AT START</span><strong>3 × t3.micro · Ready</strong></div>
      <div><span>FINAL STATE</span><strong>Resources removed · AWS APIs returned empty</strong></div>
    </div>
  )
}

function Dashboard({ onHome, onNavigate, profile }) {
  const [active, setActive] = useState('Overview')
  const [sourceData, setSourceData] = useState(null)

  useEffect(() => {
    const controller = new AbortController()
    loadLocalKrakenData(controller.signal)
      .then(setSourceData)
      .catch(() => {})
    return () => controller.abort()
  }, [])

  return (
    <div className="app-shell scanline">
      <a className="dashboard-skip-link" href="#dashboard-content">Skip to dashboard content</a>
      <Suspense fallback={<div className="abyss-core" aria-hidden="true" />}>
        <AbyssCore />
      </Suspense>
      <div className="command-dock">
        <Toolbar
          ariaLabel="Black Pearl quick navigation"
          className="command-dock-stage fixed inset-0 h-dvh w-screen overflow-hidden rounded-none border-0 bg-transparent pointer-events-none"
          defaultEdge="bottom"
          dockClassName="command-dock-glass"
          shortcuts="off"
          tools={dockTools}
          value={active}
          onValueChange={setActive}
        >
          <span />
        </Toolbar>
      </div>
      <main className="main-area grid-bg app-foreground">
        <Header active={active} onHome={onHome} onAlerts={() => setActive('Threat intelligence')} onProfile={() => onNavigate('profile')} sourceData={sourceData} profile={profile} />

        <div className="dashboard-content" id="dashboard-content" tabIndex={-1}>
          <div className="site-source-banner">
            <span className="site-source-indicator" />
            {sourceData?.findings ? 'LOCAL HUNTER RECORDS' : 'AWS EKS INCIDENT RECORD · 30 AUG 2026'}
            <span className="site-source-divider">/</span>
            {sourceData?.findings || sourceData?.ledger ? 'READ ONLY · NOT A LIVE STREAM' : 'RECORDED ACTIVITY · NOT LIVE'}
            {sourceData?.connected === false && <span className="site-source-divider">/ LOCAL API OFFLINE</span>}
          </div>

          {active === 'Overview' ? (
          <>
          <section className="page-heading">
            <div>
              <div className="eyebrow mono">COMMAND / OVERVIEW</div>
              <h1>Good evening, Operator.</h1>
              <p>Verified outcomes from the Day 8 EKS security run.</p>
            </div>
            <span className="range-button">
              <Activity size={15} />
              30 AUG 2026 · DAY 8
            </span>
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
                  <div className="panel-kicker mono">AWS EKS AUDIT / 30 AUG 2026 · FIVE MINUTES</div>
                  <h2>Observed audit findings</h2>
                </div>
                <div className="chart-legend">
                  <span className="legend-dot" /> 30 AUG 2026
                </div>
              </div>
              <div className="chart-summary">
                <strong>2,503</strong>
                <span>audit events reviewed</span>
                <span className="chart-trend">4 findings · 2 high</span>
              </div>
              <ThreatChart />
            </div>

            <div className="panel posture-panel">
              <div className="panel-heading">
                <div>
                  <div className="panel-kicker mono">RESPONSE VERIFICATION</div>
                  <h2>Containment confirmed</h2>
                </div>
                <ShieldCheck size={19} className="green" />
              </div>
              <div className="posture-checks">
                <div><CheckCircle2 size={15} /> Pod quarantine <span>APPLIED</span></div>
                <div><CheckCircle2 size={15} /> Cluster-admin binding <span>NOT FOUND</span></div>
                <div><CheckCircle2 size={15} /> Evidence ledger <span>44 ROWS · INTACT</span></div>
                <div><CheckCircle2 size={15} /> Slack report <span>HTTP 200</span></div>
              </div>
            </div>
          </section>

          <section className="bottom-grid">
            <div className="panel incidents-panel">
              <div className="panel-heading">
                <div>
                  <div className="panel-kicker mono">HUNTER / FINDINGS</div>
                  <h2>Day 8 findings <span className="heading-count">04</span></h2>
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
                  <div className="panel-kicker mono">AWS / EKS SECURITY RUN</div>
                  <h2>Cluster lifecycle</h2>
                </div>
                <span className="node-count">3 WORKERS</span>
              </div>
              <ClusterHealth />
              <div className="infra-footer">
                <span><span className="status-dot" /> LAST RECORDED RUN</span>
                <span className="mono">TEARDOWN VERIFIED</span>
              </div>
            </div>
          </section>
          </>
          ) : (
            <Suspense fallback={<div className="dashboard-page-loading" role="status">LOADING WORKSPACE</div>}>
              <DashboardPage active={active} onNavigate={setActive} localFindings={sourceData?.findings} localLedger={sourceData?.ledger} />
            </Suspense>
          )}

          <footer className="app-footer">
            <span>BLACK PEARL <i>·</i> KRAKEN SECURITY ENGINE</span>
            <span className="mono">OPERATOR CONSOLE / BUILD 0.1.0</span>
            <nav aria-label="Policy pages" className="app-footer-policies">
              <button type="button" onClick={() => onNavigate('privacy')}>Privacy</button>
              <button type="button" onClick={() => onNavigate('terms')}>Terms</button>
              <button type="button" onClick={() => onNavigate('refunds')}>Refunds</button>
              <button type="button" onClick={() => onNavigate('cookies')}>Cookies</button>
              <button type="button" onClick={() => onNavigate('data-deletion')}>Data requests</button>
            </nav>
          </footer>
        </div>
      </main>
    </div>
  )
}

function App() {
  const [pathname, setPathname] = useState(window.location.pathname)
  const [showLandingIntro, setShowLandingIntro] = useState(() => window.location.pathname === '/')
  const [profile, setProfile] = useState(null)
  const [authBusy, setAuthBusy] = useState(false)
  const [authError, setAuthError] = useState('')

  useEffect(() => {
    const onPopState = () => setPathname(window.location.pathname)
    window.addEventListener('popstate', onPopState)
    return () => window.removeEventListener('popstate', onPopState)
  }, [])

  const navigate = (destination) => {
    const routes = {
      landing: '/',
      dashboard: '/dashboard',
      profile: '/profile',
      privacy: '/privacy',
      terms: '/terms',
      refunds: '/refunds',
      cookies: '/cookies',
      'data-deletion': '/data-deletion',
    }
    const nextPath = destination.startsWith('/') ? destination : routes[destination] ?? '/'
    if (window.location.pathname !== nextPath) {
      window.history.pushState({}, '', nextPath)
    }
    setPathname(nextPath)
    window.scrollTo({ top: 0, behavior: 'auto' })
  }
  const verifyGoogleCredential = useCallback(async (credential) => {
    setAuthBusy(true)
    setAuthError('')
    try {
      const response = await fetch('/api/v1/auth/google', {
        method: 'POST',
        headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
        cache: 'no-store',
        credentials: 'omit',
        body: JSON.stringify({ credential }),
      })
      const payload = await response.json().catch(() => ({}))
      if (!response.ok) throw new Error(payload.error || `Google verification returned ${response.status}`)
      if (!payload.profile?.id || !payload.profile?.email_verified) throw new Error('The server did not return a verified Google profile.')
      setProfile(payload.profile)
    } catch (error) {
      setAuthError(error.message || 'Google sign-in could not be verified. Please try again.')
    } finally {
      setAuthBusy(false)
    }
  }, [])

  const signOut = useCallback(() => {
    setProfile(null)
    setAuthError('')
    window.google?.accounts?.id?.disableAutoSelect?.()
  }, [])

  const finishLandingIntro = useCallback(() => setShowLandingIntro(false), [])

  if (pathname.startsWith('/dashboard')) {
    return <Dashboard onHome={() => navigate('landing')} onNavigate={navigate} profile={profile} />
  }

  if (pathname === '/profile') {
    return <Suspense fallback={<div className="profile-page-loading" role="status">Preparing profile…</div>}><ProfilePage profile={profile} busy={authBusy} error={authError} onCredential={verifyGoogleCredential} onGoogleLoadError={setAuthError} onSignOut={signOut} onNavigate={navigate} /></Suspense>
  }

  const trustPage = pathname.replace(/^\//, '')
  if (['privacy', 'terms', 'refunds', 'cookies', 'data-deletion'].includes(trustPage)) {
    return <Suspense fallback={<div className="trust-page-loading" role="status">Loading project information…</div>}><TrustPage page={trustPage} onNavigate={navigate} /></Suspense>
  }

  return (
    <Suspense fallback={<div className="landing-page-loading" role="status">Preparing Black Pearl…</div>}>
      <LandingPage
        onOpenDashboard={() => navigate('dashboard')}
        onOpenProfile={() => navigate('profile')}
        profile={profile}
        onNavigate={navigate}
        onIntroFinish={finishLandingIntro}
        showIntro={showLandingIntro}
      />
    </Suspense>
  )
}

export default App
