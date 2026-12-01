import { useEffect, useMemo, useRef, useState } from 'react'
import { Activity, ArrowRight, ArrowUpRight, CheckCircle2, ChevronRight, ClipboardCheck, Cloud, Database, Fingerprint, LockKeyhole, Network, Search, ShieldAlert, ShieldCheck, SlidersHorizontal } from 'lucide-react'
import { auditEvents, incidents, runtimeSignals } from './dashboardData'
import './DashboardPages.css'

const pageDetails = {
  'Threat intelligence': ['HUNTER / SIGNAL REVIEW', 'Threat intelligence', 'Four findings from the Day 8 EKS audit window, with source, severity, and response evidence.'],
  'AI investigation': ['ANALYST / CASE BRIEFING', 'AI investigation', 'Review the Day 8 findings alongside the Analyst verdict and the evidence that contradicted it.'],
  'Response centre': ['RESPONDER / POLICY CONTROLS', 'Response centre', 'Review response rules. These controls do not send actions to a cluster.'],
  "Dead Man's Chest": ['EVIDENCE / APPEND-ONLY MODEL', "Dead Man’s Chest", 'The 30 Aug 2026 record of detections, operator decisions, response results, and integrity checks.'],
  Infrastructure: ['MULTI-CLOUD / CONNECTIVITY', 'Infrastructure', 'See recorded AWS EKS activity from 30 Aug 2026. Google Cloud is not connected and has no findings recorded.'],
  Settings: ['OPERATOR / SESSION CONTROLS', 'Settings', 'Change the values shown in this tab. Hunter and Responder are not connected to these controls.'],
}

function PageHeading({ active, titleRef, description: customDescription, sourceLabel }) {
  const [eyebrow, title, pageDescription] = pageDetails[active]
  return (
    <section className="page-heading dashboard-view-heading">
      <div><div className="eyebrow mono">{eyebrow}</div><h1 ref={titleRef} tabIndex={-1}>{title}</h1><p>{customDescription || pageDescription}</p></div>
      <span className="source-chip">{sourceLabel || 'RECORDED ACTIVITY · 30 AUG 2026'}</span>
    </section>
  )
}

function SmallStat({ label, value, note, icon: Icon }) {
  return (
    <article className="panel subpage-stat">
      <div><span>{label}</span><Icon size={16} /></div>
      <strong>{value}</strong>
      <small>{note}</small>
    </article>
  )
}

function ThreatIntelligencePage({ incidents: incidentList, onInvestigate, isLocalSnapshot }) {
  const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState('ALL')
  const shown = useMemo(() => incidentList.filter((incident) => {
    const query = search.trim().toLowerCase()
    const matchesQuery = !query || `${incident.id} ${incident.title} ${incident.target} ${incident.technique} ${incident.source}`.toLowerCase().includes(query)
    return matchesQuery && (severity === 'ALL' || incident.severity === severity)
  }), [incidentList, search, severity])
  const highSeverity = incidentList.filter((incident) => ['HIGH', 'CRITICAL'].includes(incident.severity)).length

  return (
    <>
      <div className="subpage-stat-grid">
        <SmallStat label="RECORDED FINDINGS" value={String(incidentList.length).padStart(2, '0')} note={isLocalSnapshot ? 'Local Hunter records' : '30 Aug 2026 · EKS'} icon={Activity} />
        <SmallStat label="HIGH / CRITICAL" value={String(highSeverity).padStart(2, '0')} note="Review queue" icon={ShieldAlert} />
        <SmallStat label="RECORDED SOURCES" value="02" note="Kubernetes audit + RBAC" icon={Network} />
      </div>
      <section className="panel data-panel">
        <div className="panel-heading"><div><div className="panel-kicker mono">AWS EKS / 30 AUG 2026 · AUDIT WINDOW</div><h2>Findings and signals</h2></div><span className="source-chip">{isLocalSnapshot ? 'LOCAL API RECORDS' : 'RECORDED ACTIVITY'}</span></div>
        <div className="table-toolbar">
          <label className="table-search"><Search size={15} /><span className="visually-hidden">Search findings</span><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search signals, targets, techniques…" /></label>
          <label className="table-filter"><span className="visually-hidden">Filter by severity</span><select value={severity} onChange={(event) => setSeverity(event.target.value)}><option value="ALL">All severity</option><option value="CRITICAL">Critical</option><option value="HIGH">High</option><option value="MEDIUM">Medium</option><option value="LOW">Low</option></select></label>
        </div>
        <div className="table-scroll" role="region" tabIndex={0} aria-label="Scrollable findings table"><table className="data-table"><thead><tr><th>Finding</th><th>Source</th><th>Severity</th><th>Signal</th><th>Score</th><th /></tr></thead><tbody>
          {shown.map((incident) => <tr key={incident.id}>
            <td><strong>{incident.title}</strong><small>{incident.id} · {incident.target}</small></td>
            <td>{incident.source}</td><td><span className={`severity ${incident.type}`}>{incident.severity}</span></td><td className="mono">{incident.technique}</td><td>{incident.score == null ? '—' : `${incident.score}%`}</td>
            <td><button className="row-action" type="button" onClick={() => onInvestigate(incident)}>Investigate <ArrowUpRight size={13} /></button></td>
          </tr>)}
          {!shown.length && <tr><td className="empty-table" colSpan="6">{incidentList.length ? 'No findings match this filter.' : 'No Hunter findings are recorded for this source.'}</td></tr>}
        </tbody></table></div>
      </section>
      <section className="signal-source-grid" aria-label="Signal source status">
        {runtimeSignals.map((signal) => <article className="panel signal-source" key={signal.source}><span>{signal.status}</span><h3>{signal.source}</h3><p>{signal.detail}</p></article>)}
      </section>
    </>
  )
}

function InvestigationPage({ onNavigate, incident }) {
  const [showEvidence, setShowEvidence] = useState(false)
  const activeIncident = incident || incidents.find((entry) => entry.id === 'H8-02')
  if (activeIncident) {
    return (
      <>
        <section className="investigation-banner panel">
          <div className={`incident-indicator ${activeIncident.type}`} />
          <div><span>RECORDED FINDING / {activeIncident.id}</span><h2>{activeIncident.title}</h2><p>{activeIncident.target} · {activeIncident.time}</p></div>
          <span className={`severity ${activeIncident.type}`}>{activeIncident.severity}</span>
        </section>
        <div className="investigation-grid">
          <section className="panel analyst-briefing">
            <div className="panel-heading"><div><div className="panel-kicker mono">DAY 8 / ANALYST REVIEW</div><h2>Assessment and evidence</h2></div><Fingerprint size={17} /></div>
            <p className="briefing-lead">{activeIncident.detail || 'No additional detail was recorded for this finding.'}</p>
            <div className="briefing-facts"><div><span>ASSESSMENT</span><strong>{activeIncident.verdict?.assessment ? humanizeAssessment(activeIncident.verdict.assessment) : 'Not recorded'}</strong></div><div><span>SIGNAL</span><strong>{activeIncident.technique}</strong></div><div><span>SOURCE</span><strong>{activeIncident.source || 'AWS EKS security record'}</strong></div></div>
            <div className="briefing-recommendation"><ShieldCheck size={16} /><div><strong>Recorded outcome</strong><p>{activeIncident.detail || 'No separate response result was recorded for this finding.'}</p></div></div>
            <button className="dashboard-primary-action" type="button" onClick={() => onNavigate('Threat intelligence')}>Back to findings <ArrowRight size={15} /></button>
          </section>
          <section className="panel evidence-panel">
            <div className="panel-heading"><div><div className="panel-kicker mono">INCIDENT RECORD / METADATA</div><h2>Finding details</h2></div><span className="source-chip">READ ONLY</span></div>
            <dl className="incident-details"><div><dt>Severity</dt><dd>{activeIncident.severity}</dd></div><div><dt>Target</dt><dd>{activeIncident.target}</dd></div><div><dt>Signal</dt><dd>{activeIncident.technique}</dd></div><div><dt>Captured</dt><dd>{activeIncident.time}</dd></div></dl>
            <button type="button" className="text-action" onClick={() => setShowEvidence((value) => !value)} aria-expanded={showEvidence}>{showEvidence ? 'HIDE RAW DETAIL' : 'VIEW RAW DETAIL'} <ChevronRight size={14} /></button>
            {showEvidence && <pre className="raw-evidence">{activeIncident.detail || 'No raw detail was recorded.'}</pre>}
          </section>
        </div>
      </>
    )
  }
  return <p className="page-footnote">Select a recorded finding to see its details.</p>
}

function ResponseCentrePage({ onNavigate }) {
  const [actions, setActions] = useState({ isolate: true, revoke: true, rollback: false })
  const [overrideSeconds, setOverrideSeconds] = useState('30')
  const [simulation, setSimulation] = useState(false)
  const selected = Object.values(actions).filter(Boolean).length
  const toggle = (key) => setActions((value) => ({ ...value, [key]: !value[key] }))
  return (
    <>
      <div className="dry-run-notice"><ShieldAlert size={16} /><span><strong>NOT CONNECTED</strong> Response controls do not send actions to a Kubernetes cluster.</span></div>
      <div className="response-grid">
        <section className="panel response-policy-panel">
          <div className="panel-heading"><div><div className="panel-kicker mono">POLICY / EKS RBAC INCIDENT</div><h2>First-response rules</h2></div><LockKeyhole size={17} /></div>
          <label className="response-action"><input type="checkbox" checked={actions.isolate} onChange={() => toggle('isolate')} /><span><strong>Isolate namespace</strong><small>Quarantine the suspicious workload from the cluster.</small></span><span className="policy-tag">CONTAIN</span></label>
          <label className="response-action"><input type="checkbox" checked={actions.revoke} onChange={() => toggle('revoke')} /><span><strong>Revoke service-account token</strong><small>Invalidate credentials flagged as potentially compromised.</small></span><span className="policy-tag">IDENTITY</span></label>
          <label className="response-action"><input type="checkbox" checked={actions.rollback} onChange={() => toggle('rollback')} /><span><strong>Request release rollback</strong><small>Argo Rollouts action. A connected cluster is required to execute it.</small></span><span className="policy-tag">DELIVERY</span></label>
          <label className="override-setting">Operator override window<select value={overrideSeconds} onChange={(event) => setOverrideSeconds(event.target.value)}><option value="15">15 seconds</option><option value="30">30 seconds</option><option value="60">60 seconds</option></select></label>
          <button className="dashboard-primary-action" type="button" onClick={() => setSimulation(true)} disabled={!selected}>Simulate policy <ArrowRight size={15} /></button>
          {simulation && <p className="simulation-result" role="status"><CheckCircle2 size={15} /> Dry run prepared: {selected} policy action{selected === 1 ? '' : 's'} · {overrideSeconds}s review window · no cluster changes.</p>}
        </section>
        <aside className="panel response-guardrails">
          <div className="panel-kicker mono">OPERATOR GUARDRAILS</div><h2>Every action has context.</h2>
          <ul><li><CheckCircle2 size={15} />Confidence threshold crossed</li><li><CheckCircle2 size={15} />Policy explains its scope</li><li><CheckCircle2 size={15} />Override window is visible</li><li><CheckCircle2 size={15} />Audit entry prepared first</li></ul>
          <button type="button" className="text-action" onClick={() => onNavigate("Dead Man's Chest")}>Review the audit trail <ArrowUpRight size={14} /></button>
        </aside>
      </div>
    </>
  )
}

function humanizeAssessment(value) {
  return String(value).replace(/[_-]+/g, ' ').replace(/\b\w/g, (letter) => letter.toUpperCase())
}

function DeadMansChestPage({ localLedger }) {
  const [search, setSearch] = useState('')
  const entries = localLedger?.events ?? auditEvents
  const filteredEvents = useMemo(() => entries.filter((entry) => `${entry.actor} ${entry.event} ${entry.ref} ${entry.result}`.toLowerCase().includes(search.toLowerCase())), [entries, search])
  return (
    <>
      <div className="ledger-integrity-strip panel"><Database size={17} /><div><strong>{localLedger ? 'Local read-only ledger' : 'EKS record · 30 Aug 2026'}</strong><span>{localLedger ? `HASH CHAIN ${localLedger.integrity?.intact ? 'VERIFIED' : 'BROKEN'} · ${localLedger.integrity?.rows_checked ?? 0} ROWS CHECKED` : '44 ROWS CHECKED · CHAIN INTACT'}</span></div><span className="ledger-source-badge">{localLedger ? 'READ ONLY' : 'RECORDED ACTIVITY'}</span></div>
      <section className="panel data-panel">
        <div className="panel-heading"><div><div className="panel-kicker mono">DEAD MAN’S CHEST / EVENT HISTORY</div><h2>{localLedger ? 'Local ledger entries' : 'EKS incident · 30 Aug 2026'}</h2></div><span className="heading-count">{filteredEvents.length.toString().padStart(2, '0')}</span></div>
        <label className="table-search ledger-search"><Search size={15} /><span className="visually-hidden">Search audit entries</span><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search actor, event, or incident…" /></label>
        <div className="table-scroll" role="region" tabIndex={0} aria-label="Scrollable audit ledger table"><table className="data-table"><thead><tr><th>Time</th><th>Actor</th><th>Event</th><th>Result</th><th>Reference</th></tr></thead><tbody>
          {filteredEvents.map((entry) => <tr key={`${entry.time}-${entry.actor}`}><td className="mono">{entry.time}</td><td>{entry.actor}</td><td>{entry.event}</td><td><span className="ledger-result">{entry.result}</span></td><td className="mono">{entry.ref}</td></tr>)}
          {!filteredEvents.length && <tr><td className="empty-table" colSpan="5">{localLedger ? 'No read-only ledger entries match this search.' : 'No recorded entries match this search.'}</td></tr>}
        </tbody></table></div>
      </section>
      <p className="page-footnote"><ClipboardCheck size={14} /> {localLedger ? 'This page only reads the ledger; it cannot append or change records.' : 'The product plan records detection, analysis, response, operator, and timestamp before an action executes.'}</p>
    </>
  )
}

const cloudProviderRecords = [
  {
    id: 'aws',
    title: 'AWS / Amazon EKS',
    label: 'RECORDED EKS ACTIVITY',
    summary: 'On 30 Aug 2026, a cluster-admin binding to the default service account was created and later revoked. A Kubernetes API lookup confirmed it was absent after revocation.',
    signal: 'Unexpected cluster-admin binding',
    resource: 'default service account → cluster-admin',
    outcome: 'Revocation succeeded · API confirmed absent',
    source: 'SOURCE / AWS EKS · 30 AUG 2026',
  },
  {
    id: 'gke',
    title: 'Google Cloud / GKE',
    label: 'NOT CONNECTED',
    summary: 'No Google Cloud account, GKE cluster, or Cloud Logging source is connected. No Google Cloud findings are recorded.',
    signal: 'No recorded findings',
    resource: 'Connect a GKE source to collect activity',
    outcome: 'No Google Cloud activity available',
    source: 'SOURCE / NONE CONNECTED',
  },
]

function InfrastructurePage() {
  return (
    <>
      <section className="panel provider-record-section" aria-labelledby="cloud-record-title">
        <div className="panel-heading">
          <div><div className="panel-kicker mono">CLOUD SECURITY / RECORDED ACTIVITY</div><h2 id="cloud-record-title">AWS + Google Cloud</h2></div>
          <span className="source-chip">NO CLOUD ACCOUNTS CONNECTED</span>
        </div>
        <p className="cloud-record-intro">AWS shows security activity recorded on 30 Aug 2026. Google Cloud has no connected source or findings to display.</p>
        <div className="provider-record-grid">
          {cloudProviderRecords.map((provider) => (
            <article className={`provider-record-card provider-record-card-${provider.id}`} key={provider.id}>
              <div className="provider-record-card-heading">
                <div className="provider-record-mark"><Cloud size={17} /><span className="mono">{provider.id === 'aws' ? 'AWS' : 'GCP'}</span></div>
                <span className="source-chip">{provider.label}</span>
              </div>
              <h3>{provider.title}</h3>
              <p className="provider-record-summary">{provider.summary}</p>
              <div className="provider-record-signal">
                <span className="mono">{provider.source}</span>
                <strong>{provider.signal}</strong>
                <small>{provider.resource}</small>
                <small>{provider.outcome}</small>
              </div>
            </article>
          ))}
        </div>
      </section>
      <div className="subpage-stat-grid"><SmallStat label="AUDIT WINDOW" value="5 MIN" note="EKS · 30 Aug 2026" icon={Activity} /><SmallStat label="EVENTS REVIEWED" value="2,503" note="Kubernetes audit" icon={Network} /><SmallStat label="WORKERS AT START" value="03" note="t3.micro · Ready" icon={Database} /></div>
      <section className="panel infra-table-panel"><div className="panel-heading"><div><div className="panel-kicker mono">EKS / VERIFIED OUTCOMES</div><h2>Containment record</h2></div><span className="source-chip">30 AUG 2026</span></div>
        <div className="table-scroll" role="region" tabIndex={0} aria-label="Scrollable AWS EKS security outcomes"><table className="data-table"><thead><tr><th>Evidence</th><th>Recorded outcome</th><th>Verification</th></tr></thead><tbody>
          <tr><td><strong>Four Hunter findings</strong><small>2 high · 2 medium</small></td><td>Two high-severity actions executed</td><td>Both outcomes recorded</td></tr>
          <tr><td><strong>Pod exec</strong><small>default/web workload</small></td><td>Quarantine label applied</td><td>Target pod checked through Kubernetes</td></tr>
          <tr><td><strong>Cluster-admin binding</strong><small>Default service account</small></td><td>Binding revoked</td><td>Kubernetes API returned NotFound</td></tr>
          <tr><td><strong>Evidence chain</strong><small>Dead Man’s Chest</small></td><td>44 rows checked</td><td>Hash chain intact</td></tr>
          <tr><td><strong>Cloud teardown</strong><small>AWS resources</small></td><td>57 resources destroyed</td><td>Five AWS API checks returned empty</td></tr>
        </tbody></table></div>
      </section>
    </>
  )
}

function SettingsPage() {
  const [sensitivity, setSensitivity] = useState(68)
  const [overrideSeconds, setOverrideSeconds] = useState('30')
  const [saved, setSaved] = useState(false)
  return (
    <>
      <div className="settings-grid">
        <section className="panel settings-panel"><div className="panel-heading"><div><div className="panel-kicker mono">HUNTER / DETECTION</div><h2>Baseline sensitivity</h2></div><SlidersHorizontal size={17} /></div>
          <p>Choose a session value. Hunter is not connected to this setting yet.</p>
          <label className="range-setting"><span>Lower noise</span><input type="range" min="1" max="100" value={sensitivity} onChange={(event) => { setSensitivity(event.target.value); setSaved(false) }} aria-label="Session baseline sensitivity" /><span>More signals</span></label>
          <div className="setting-value"><span>THIS TAB ONLY</span><strong>{sensitivity}</strong></div>
        </section>
        <section className="panel settings-panel"><div className="panel-heading"><div><div className="panel-kicker mono">RESPONDER / REVIEW</div><h2>Override window</h2></div><ShieldAlert size={17} /></div>
          <p>Choose a session review window. Responder is not connected to this setting yet.</p>
          <label className="select-setting">Review window<select value={overrideSeconds} onChange={(event) => { setOverrideSeconds(event.target.value); setSaved(false) }}><option value="15">15 seconds</option><option value="30">30 seconds</option><option value="60">60 seconds</option></select></label>
          <div className="settings-notice"><LockKeyhole size={15} /> Preferences are held only in this page session.</div>
        </section>
      </div>
      <div className="settings-save-row"><span>Settings remain in this browser tab and do not change a cluster.</span><button type="button" className="dashboard-primary-action" onClick={() => setSaved(true)}>Save session settings <CheckCircle2 size={15} /></button></div>
      {saved && <p className="simulation-result" role="status"><CheckCircle2 size={15} /> Session settings saved: sensitivity {sensitivity}, override {overrideSeconds}s.</p>}
    </>
  )
}

export default function DashboardPage({ active, onNavigate, localFindings, localLedger }) {
  const titleRef = useRef(null)
  const [selectedIncident, setSelectedIncident] = useState(null)
  const isLocalSnapshot = Array.isArray(localFindings)
  const incidentList = isLocalSnapshot ? localFindings : incidents
  const analysisDescription = active === 'AI investigation' && selectedIncident?.snapshot
    ? 'Review a saved Hunter finding. No live stream or model request is involved.'
    : undefined
  useEffect(() => { titleRef.current?.focus({ preventScroll: true }) }, [active])
  let page
  if (active === 'Threat intelligence') page = <ThreatIntelligencePage incidents={incidentList} isLocalSnapshot={isLocalSnapshot} onInvestigate={(incident) => { setSelectedIncident(incident); onNavigate('AI investigation') }} />
  else if (active === 'AI investigation') page = <InvestigationPage onNavigate={onNavigate} incident={selectedIncident} />
  else if (active === 'Response centre') page = <ResponseCentrePage onNavigate={onNavigate} />
  else if (active === "Dead Man's Chest") page = <DeadMansChestPage localLedger={localLedger} />
  else if (active === 'Infrastructure') page = <InfrastructurePage />
  else if (active === 'Settings') page = <SettingsPage />
  else page = <ThreatIntelligencePage incidents={incidentList} isLocalSnapshot={isLocalSnapshot} onInvestigate={(incident) => { setSelectedIncident(incident); onNavigate('AI investigation') }} />

  const sourceLabel = active === 'Threat intelligence' && isLocalSnapshot
    ? 'LOCAL API RECORDS'
    : active === 'AI investigation' && selectedIncident?.snapshot
      ? 'LOCAL API RECORDS'
      : active === "Dead Man's Chest" && localLedger
        ? 'LOCAL READ ONLY'
      : 'RECORDED ACTIVITY · 30 AUG 2026'

  return <div className="dashboard-subpage" key={active}><PageHeading active={active} titleRef={titleRef} description={analysisDescription} sourceLabel={sourceLabel} />{page}</div>
}
