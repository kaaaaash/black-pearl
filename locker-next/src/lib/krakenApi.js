const apiBase = import.meta.env.VITE_KRAKEN_API_URL?.trim().replace(/\/$/, '')

async function request(path, signal) {
  const response = await fetch(`${apiBase}${path}`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    cache: 'no-store',
    signal,
  })
  const payload = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(payload.error || `Local API returned ${response.status}`)
  return payload
}

function humanize(value) {
  return String(value || 'Unclassified finding').replace(/[_-]+/g, ' ').replace(/\b\w/g, (letter) => letter.toUpperCase())
}

function formatTime(value) {
  if (!value) return 'Time not recorded'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? 'Time not recorded' : date.toLocaleString()
}

export function mapHunterFindings(snapshot) {
  if (!Array.isArray(snapshot?.findings)) return null
  return snapshot.findings.map((finding, index) => {
    const verdict = finding.verdict || null
    const severity = String(verdict?.severity || finding.severity || 'medium').toUpperCase()
    const type = severity.toLowerCase()
    const objects = Array.isArray(finding.objects) ? finding.objects.filter(Boolean).join(', ') : ''
    const target = [finding.resource, objects, finding.principal].filter(Boolean).join(' · ') || 'Target not recorded'
    const rawDetail = finding.detail
    const detail = typeof rawDetail === 'string'
      ? rawDetail
      : rawDetail && typeof rawDetail === 'object'
        ? JSON.stringify(rawDetail, null, 2)
        : ''

    return {
      id: `KRN-${index + 1}`,
      title: humanize(finding.kind),
      target,
      severity,
      type,
      technique: verdict?.technique_id || 'UNMAPPED',
      source: 'Kraken Hunter',
      score: null,
      status: verdict?.assessment ? humanize(verdict.assessment) : 'Needs review',
      time: formatTime(snapshot.generated_at),
      detail,
      verdict,
      snapshot: true,
    }
  })
}

export function mapChestHistory(snapshot) {
  if (!Array.isArray(snapshot?.history)) return null
  return {
    integrity: snapshot.integrity || null,
    events: snapshot.history.map((entry) => ({
      id: String(entry.id),
      time: formatTime(entry.recorded_at),
      actor: entry.principal || 'Unknown operator',
      event: [entry.action, entry.target, entry.reason].filter(Boolean).join(' · '),
      result: String(entry.outcome || 'unknown').toUpperCase(),
      ref: `CHEST-${entry.id}`,
    })),
  }
}

export async function loadLocalKrakenData(signal) {
  if (!apiBase) return null

  try {
    const status = await request('/api/v1/status', signal)
    const [findingsResult, ledgerResult] = await Promise.allSettled([
      status.sources?.findings?.available ? request('/api/v1/findings', signal) : Promise.resolve(null),
      status.sources?.ledger?.configured ? request('/api/v1/ledger', signal) : Promise.resolve(null),
    ])
    return {
      connected: true,
      status,
      findings: findingsResult.status === 'fulfilled' ? mapHunterFindings(findingsResult.value) : null,
      ledger: ledgerResult.status === 'fulfilled' ? mapChestHistory(ledgerResult.value) : null,
    }
  } catch (error) {
    if (error.name === 'AbortError') throw error
    return { connected: false, error: 'Local API unavailable', findings: null, ledger: null }
  }
}
