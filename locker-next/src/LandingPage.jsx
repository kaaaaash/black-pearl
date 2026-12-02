import { useEffect, useRef, useState } from 'react'
import { ArrowDown, ArrowLeft, ArrowRight, ArrowUpRight, Check, Database, Fingerprint, Search, ShieldCheck, UserRound, Waves, X } from 'lucide-react'
import { gsap } from 'gsap'
import { ScrollTrigger } from 'gsap/ScrollTrigger'
import Lenis from 'lenis'
import 'lenis/dist/lenis.css'
import BrandMark from './BrandMark'
import './LandingPage.css'

gsap.registerPlugin(ScrollTrigger)

const SPRITE_WIDTH = 180
const SPRITE_HEIGHT = 90
const FISH_DOT_STEP = 3

const platformPillars = [
  {
    number: '01',
    label: 'HUNTER / SIGNAL',
    title: 'A baseline before an alert.',
    copy: 'The product blueprint compares activity with what is normal for a namespace, service account, and time window. It draws from Kubernetes audit events, Falco runtime alerts, RBAC changes, network activity, and resource anomalies.',
    icon: Waves,
  },
  {
    number: '02',
    label: 'ANALYST / CONTEXT',
    title: 'A finding with a reason.',
    copy: 'The Analyst turns a raw signal into a plain-English briefing, then adds the likely MITRE ATT&CK technique, confidence, possible blast radius, and a recommended response. The aim is a useful narrative, not another wall of alerts.',
    icon: Search,
  },
  {
    number: '03',
    label: 'RESPONDER / CONTROL',
    title: 'Containment with a paper trail.',
    copy: 'Response policies define what may happen next: isolate a namespace, revoke a compromised service-account token, or roll back a release. An operator override window keeps the decision visible; the append-only record captures the reasoning and action.',
    icon: ShieldCheck,
  },
]

const responseSteps = [
  ['01', 'Notice the change', 'A Kubernetes audit event or Falco runtime alert starts the investigation. The Hunter scores it against the learned baseline for that part of the cluster.'],
  ['02', 'Build the context', 'The Analyst explains what happened, maps the behavior to an attack technique, and shows confidence and potential blast radius.'],
  ['03', 'Choose the response', 'A configured policy can contain a suspicious workload or revoke a token, with an operator override window set by the team.'],
  ['04', 'Keep the record', 'Detection, analysis, operator decisions, and response are written to the append-only Dead Man’s Chest before action.'],
]

const incidentWalkthrough = [
  {
    source: '01 / SIGNAL',
    title: 'A service account receives cluster-admin.',
    body: 'At 12:58:49 UTC, the Day 8 EKS exercise grants cluster-admin to the default service account through a new cluster role binding.',
    evidence: 'EKS · DEFAULT SERVICE ACCOUNT · CLUSTER-ADMIN',
  },
  {
    source: '02 / HUNTER',
    title: 'Four findings surface in the audit window.',
    body: 'The Hunter reviews 2,503 Kubernetes audit events across five minutes and returns four findings: two high severity and two medium severity.',
    evidence: '2,503 EVENTS · 4 FINDINGS · 2 HIGH · 2 MEDIUM',
  },
  {
    source: '03 / ANALYST',
    title: 'The Analyst verdict conflicts with evidence.',
    body: 'The Analyst classified all four findings as benign expected activity, including the live cluster-admin grant. The incident record identifies this as a missed malicious signal.',
    evidence: 'ANALYST: BENIGN EXPECTED · LIVE GRANT: VERIFIED',
  },
  {
    source: '04 / RESPONDER',
    title: 'Containment is checked against the cluster.',
    body: 'The Responder quarantines the affected pod and revokes the binding. The Kubernetes API then confirms the cluster-admin binding is absent.',
    evidence: 'POD QUARANTINED · BINDING REVOKED · API: NOT FOUND',
  },
  {
    source: "05 / DEAD MAN’S CHEST",
    title: 'The record stays verifiable after teardown.',
    body: 'The Chest verifies 44 rows with an intact hash chain. The run report reaches Slack with HTTP 200, then all 57 AWS resources are removed and checked through AWS APIs.',
    evidence: '44 ROWS · CHAIN INTACT · SLACK 200 · 57 RESOURCES REMOVED',
  },
]

function useHorizontalRail() {
  const railRef = useRef(null)
  const [progress, setProgress] = useState(0)

  useEffect(() => {
    const rail = railRef.current
    if (!rail) return undefined

    const updateProgress = () => {
      const distance = rail.scrollWidth - rail.clientWidth
      setProgress(distance > 0 ? Math.min(1, Math.max(0, rail.scrollLeft / distance)) : 1)
    }

    updateProgress()
    rail.addEventListener('scroll', updateProgress, { passive: true })
    const observer = new ResizeObserver(updateProgress)
    observer.observe(rail)
    if (rail.firstElementChild) observer.observe(rail.firstElementChild)

    return () => {
      rail.removeEventListener('scroll', updateProgress)
      observer.disconnect()
    }
  }, [])

  const move = (direction) => {
    const rail = railRef.current
    if (!rail) return
    const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    rail.scrollBy({ left: direction * Math.max(rail.clientWidth * .78, 280), behavior: reduceMotion ? 'auto' : 'smooth' })
  }

  return { railRef, progress, move }
}

function RailControls({ label, progress, onMove }) {
  return (
    <div className="landing-rail-controls">
      <div
        className="landing-rail-progress"
        role="progressbar"
        aria-label={`${label} scroll position`}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(progress * 100)}
      >
        <span style={{ transform: `scaleX(${Math.max(.12, progress)})` }} />
      </div>
      <div className="landing-rail-buttons" role="group" aria-label={`${label} controls`}>
        <button type="button" onClick={() => onMove(-1)} aria-label={`Scroll ${label} left`}><ArrowLeft size={15} /></button>
        <button type="button" onClick={() => onMove(1)} aria-label={`Scroll ${label} right`}><ArrowRight size={15} /></button>
      </div>
      <span className="landing-rail-hint">SWIPE OR USE ARROWS</span>
    </div>
  )
}

function IncidentWalkthrough({ open, onClose }) {
  const dialogRef = useRef(null)
  const detailRef = useRef(null)
  const [activeStep, setActiveStep] = useState(0)
  const current = incidentWalkthrough[activeStep]

  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return
    if (open && !dialog.open) dialog.showModal()
    if (!open && dialog.open) dialog.close()
  }, [open])

  useEffect(() => {
    if (!open || !detailRef.current || window.matchMedia('(prefers-reduced-motion: reduce)').matches) return
    gsap.fromTo(detailRef.current, { autoAlpha: 0, y: 10 }, { autoAlpha: 1, y: 0, duration: .34, ease: 'power2.out' })
  }, [activeStep, open])

  const changeStep = (step) => setActiveStep(Math.min(incidentWalkthrough.length - 1, Math.max(0, step)))

  return (
    <dialog
      ref={dialogRef}
      className="incident-walkthrough-dialog"
      aria-labelledby="walkthrough-title"
      onClose={onClose}
      onClick={(event) => { if (event.target === dialogRef.current) dialogRef.current.close() }}
    >
      <div className="walkthrough-shell">
        <header className="walkthrough-header">
          <div><span>INCIDENT RECORD / AWS EKS · 30 AUG 2026</span><h2 id="walkthrough-title">Inside one detection.</h2></div>
          <button type="button" className="walkthrough-close" onClick={() => dialogRef.current?.close()} aria-label="Close incident walkthrough"><X size={18} /></button>
        </header>
        <div className="walkthrough-body">
          <nav className="walkthrough-timeline" aria-label="Incident walkthrough steps">
            {incidentWalkthrough.map((step, index) => (
              <button key={step.source} type="button" className={index === activeStep ? 'is-active' : ''} onClick={() => changeStep(index)} aria-current={index === activeStep ? 'step' : undefined}>
                <span>{step.source}</span><i />
              </button>
            ))}
          </nav>
          <section className="walkthrough-detail" aria-live="polite" aria-atomic="true" ref={detailRef}>
            <span className="walkthrough-step-label">{current.source}</span>
            <h3>{current.title}</h3>
            <p>{current.body}</p>
            <code>{current.evidence}</code>
          </section>
        </div>
        <footer className="walkthrough-footer">
          <span>{String(activeStep + 1).padStart(2, '0')} / {String(incidentWalkthrough.length).padStart(2, '0')}</span>
          <div>
            <button type="button" className="walkthrough-secondary" onClick={() => changeStep(activeStep - 1)} disabled={activeStep === 0}>Previous</button>
            {activeStep < incidentWalkthrough.length - 1
              ? <button type="button" className="walkthrough-next" onClick={() => changeStep(activeStep + 1)}>Next step <ArrowRight size={15} /></button>
              : <button type="button" className="walkthrough-next" onClick={() => dialogRef.current?.close()}><Check size={15} /> Finish</button>}
          </div>
        </footer>
      </div>
    </dialog>
  )
}

function koiSpine(s, time, phase) {
  return 45 + Math.sin(time * 1.45 - s * 3.7 + phase) * (1.2 + 8 * s * s)
}

function koiHalfHeight(s) {
  return 18 * Math.pow(Math.max(0, Math.sin(Math.PI * Math.pow(s, .78))), .72) * (.82 + .18 * s)
}

function drawKoiModel(ctx, fish, time, night) {
  const phase = fish.phase
  const tailBeat = Math.sin(time * 5.2 + phase)
  ctx.clearRect(0, 0, SPRITE_WIDTH, SPRITE_HEIGHT)
  ctx.lineJoin = 'round'
  ctx.lineCap = 'round'

  // Tail fan and fins sit behind the body; their wave carries the swimmer forward.
  ctx.save()
  ctx.translate(27, koiSpine(0, time, phase))
  ctx.rotate(tailBeat * .3)
  const tail = ctx.createLinearGradient(2, -18, 30, 18)
  tail.addColorStop(0, '#f5eee2')
  tail.addColorStop(.45, '#f36b2f')
  tail.addColorStop(1, '#a63828')
  ctx.beginPath()
  ctx.moveTo(5, -3)
  ctx.quadraticCurveTo(-1, -13, -19, -20)
  ctx.quadraticCurveTo(-13, -6, -17, 0)
  ctx.quadraticCurveTo(-12, 7, -19, 20)
  ctx.quadraticCurveTo(1, 13, 8, 4)
  ctx.closePath()
  ctx.fillStyle = tail
  ctx.fill()
  ctx.strokeStyle = 'rgba(255,247,232,.7)'
  ctx.lineWidth = 1.2
  ctx.stroke()
  for (let ray = -2; ray <= 2; ray += 1) {
    ctx.beginPath()
    ctx.moveTo(5, 0)
    ctx.quadraticCurveTo(-5, ray * 3, -15, ray * 7)
    ctx.strokeStyle = 'rgba(74,34,31,.5)'
    ctx.lineWidth = .8
    ctx.stroke()
  }
  ctx.restore()

  // Dorsal and far-side fins.
  ctx.beginPath()
  ctx.moveTo(67, 31)
  ctx.quadraticCurveTo(72, 15, 88, 21)
  ctx.quadraticCurveTo(96, 25, 102, 30)
  ctx.lineTo(69, 37)
  ctx.closePath()
  ctx.fillStyle = '#df6338'
  ctx.fill()
  ctx.strokeStyle = 'rgba(255,242,226,.62)'
  ctx.lineWidth = 1
  ctx.stroke()

  // A gently undulating, tapered body.
  const top = []
  const bottom = []
  for (let step = 0; step <= 40; step += 1) {
    const s = step / 40
    const x = 25 + s * 119
    const y = koiSpine(s, time, phase)
    const half = koiHalfHeight(s)
    top.push([x, y - half])
    bottom.push([x, y + half])
  }
  ctx.beginPath()
  top.forEach(([x, y], i) => i ? ctx.lineTo(x, y) : ctx.moveTo(x, y))
  for (let i = bottom.length - 1; i >= 0; i -= 1) ctx.lineTo(bottom[i][0], bottom[i][1])
  ctx.closePath()
  ctx.save()
  ctx.clip()
  const body = ctx.createLinearGradient(25, 24, 30, 67)
  body.addColorStop(0, night ? '#fff9ed' : '#c7c5be')
  body.addColorStop(.52, night ? '#eee9df' : '#777a7b')
  body.addColorStop(1, night ? '#c8c4bc' : '#45494b')
  ctx.fillStyle = body
  ctx.fillRect(20, 20, 130, 52)

  const patches = fish.pattern % 3 === 0
    ? [[52, 42, 12, 11], [91, 46, 14, 12], [121, 40, 8, 8]]
    : fish.pattern % 3 === 1
      ? [[47, 37, 9, 8], [79, 47, 16, 11], [116, 36, 11, 10]]
      : [[59, 47, 15, 10], [101, 35, 11, 9]]
  patches.forEach(([x, y, rx, ry], i) => {
    const patchY = y + Math.sin(time * 1.1 + phase + i) * 1.2
    ctx.beginPath()
    ctx.ellipse(x, patchY, rx, ry, (i % 2 ? -.25 : .18), 0, Math.PI * 2)
    ctx.fillStyle = i === 1 ? '#f36b2f' : '#f27a37'
    ctx.fill()
    ctx.strokeStyle = 'rgba(78,39,34,.42)'
    ctx.lineWidth = 1.6
    ctx.stroke()
  })
  if (fish.pattern % 2 === 1) {
    ctx.beginPath()
    ctx.ellipse(69, 33, 7, 4, -.28, 0, Math.PI * 2)
    ctx.fillStyle = '#282a2d'
    ctx.fill()
  }
  if (fish.pattern % 3 === 2) {
    ctx.beginPath()
    ctx.ellipse(112, 53, 6, 4, .4, 0, Math.PI * 2)
    ctx.fillStyle = '#303033'
    ctx.fill()
  }

  // Fine scale arcs give the ASCII conversion texture to preserve.
  ctx.strokeStyle = night ? 'rgba(58,55,51,.18)' : 'rgba(255,255,255,.2)'
  ctx.lineWidth = .65
  for (let row = -2; row <= 2; row += 1) {
    for (let col = 0; col < 17; col += 1) {
      const x = 42 + col * 5
      const y = 45 + row * 5 + Math.sin(time * 1.2 - col * .17 + phase) * col * .12
      ctx.beginPath()
      ctx.arc(x, y, 2.2, .15, Math.PI - .15)
      ctx.stroke()
    }
  }
  ctx.restore()

  // Near-side pectoral fin, gill, eye and barbels make the head readable.
  ctx.beginPath()
  ctx.moveTo(93, 48)
  ctx.quadraticCurveTo(82, 53, 76, 69)
  ctx.quadraticCurveTo(94, 63, 107, 53)
  ctx.closePath()
  ctx.fillStyle = '#ed7846'
  ctx.fill()
  ctx.strokeStyle = 'rgba(255,244,227,.75)'
  ctx.lineWidth = 1
  ctx.stroke()
  for (let ray = 0; ray < 4; ray += 1) {
    ctx.beginPath()
    ctx.moveTo(94, 51)
    ctx.lineTo(81 + ray * 5, 64 - ray * 1.6)
    ctx.strokeStyle = 'rgba(74,39,34,.58)'
    ctx.lineWidth = .7
    ctx.stroke()
  }
  ctx.beginPath()
  ctx.arc(122, 44, 7, -.9, .9)
  ctx.strokeStyle = 'rgba(70,48,43,.56)'
  ctx.lineWidth = 1.3
  ctx.stroke()
  ctx.beginPath()
  ctx.arc(134, 41, 2.3, 0, Math.PI * 2)
  ctx.fillStyle = '#15181a'
  ctx.fill()
  ctx.beginPath()
  ctx.arc(134.7, 40.3, .7, 0, Math.PI * 2)
  ctx.fillStyle = '#fff'
  ctx.fill()
  ctx.beginPath()
  ctx.moveTo(141, 45)
  ctx.quadraticCurveTo(148, 48, 150, 45)
  ctx.moveTo(140, 47)
  ctx.quadraticCurveTo(146, 52, 150, 49)
  ctx.strokeStyle = 'rgba(255,244,227,.86)'
  ctx.lineWidth = .85
  ctx.stroke()
}

function drawDotKoi(ctx, spriteCtx, fish, x, y, angle, scale, time, night) {
  drawKoiModel(spriteCtx, fish, time, night)
  const { data } = spriteCtx.getImageData(0, 0, SPRITE_WIDTH, SPRITE_HEIGHT)
  const facing = fish.vx < 0 ? -1 : 1
  ctx.save()
  ctx.translate(x, y)
  ctx.rotate(angle)
  ctx.scale(facing * scale, scale)
  for (let sy = 1.5; sy < SPRITE_HEIGHT; sy += FISH_DOT_STEP) {
    for (let sx = 1.5; sx < SPRITE_WIDTH; sx += FISH_DOT_STEP) {
      const offset = (Math.floor(sy) * SPRITE_WIDTH + Math.floor(sx)) * 4
      const alpha = data[offset + 3]
      if (alpha < 38) continue
      const r = data[offset]
      const g = data[offset + 1]
      const b = data[offset + 2]
      const luminance = .2126 * r + .7152 * g + .0722 * b
      const redMark = r > g * 1.22 && r > b * 1.35
      const darkMark = luminance < 75
      ctx.fillStyle = redMark ? '#f87935' : darkMark ? (night ? '#181a1b' : '#45484a') : (night ? '#f7f2e8' : '#626668')
      ctx.globalAlpha = Math.min(1, alpha / 190) * (darkMark ? .92 : 1)
      ctx.beginPath()
      ctx.arc(sx - SPRITE_WIDTH / 2, sy - SPRITE_HEIGHT / 2, redMark ? 1.62 : 1.48, 0, Math.PI * 2)
      ctx.fill()
    }
  }
  ctx.globalAlpha = 1
  ctx.restore()
}

function ShoalCanvas({ night, pointerRef, rippleRef }) {
  const canvasRef = useRef(null)
  const themeRef = useRef(night)
  useEffect(() => { themeRef.current = night }, [night])

  useEffect(() => {
    const canvas = canvasRef.current
    const ctx = canvas?.getContext('2d', { alpha: false })
    if (!canvas || !ctx) return undefined
    const spriteCanvas = document.createElement('canvas')
    spriteCanvas.width = SPRITE_WIDTH
    spriteCanvas.height = SPRITE_HEIGHT
    const spriteCtx = spriteCanvas.getContext('2d', { willReadFrequently: true })
    if (!spriteCtx) return undefined

    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    const fishCount = 7
    const schoolPositions = [
      [.06, .25], [.48, .1], [.72, .12], [.84, .27], [.52, .47], [.95, .5], [.66, .82],
    ]
    const now = performance.now()
    const fish = Array.from({ length: fishCount }, (_, i) => ({
      x: schoolPositions[i][0],
      y: schoolPositions[i][1],
      vx: 0,
      vy: 0,
      goalX: .08 + Math.random() * .84,
      goalY: .12 + Math.random() * .76,
      speed: 28 + Math.random() * 18,
      nextTurnAt: now + 1800 + Math.random() * 2200,
      lastRippleTime: 0,
      phase: Math.random() * Math.PI * 2,
      size: 0.84 + Math.random() * 0.2,
      pattern: i % 4,
    }))
    let width = 0
    let height = 0
    let frame = 0
    let lastDraw = 0
    let raf = 0
    let isInView = true
    let isDocumentVisible = !document.hidden
    const resize = () => {
      const rect = canvas.getBoundingClientRect()
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5)
      width = rect.width
      height = rect.height
      canvas.width = Math.round(width * dpr)
      canvas.height = Math.round(height * dpr)
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    }
    const observer = new ResizeObserver(resize)
    observer.observe(canvas)
    resize()

    const draw = (time) => {
      if (time - lastDraw < 32) {
        raf = requestAnimationFrame(draw)
        return
      }
      const deltaSeconds = lastDraw === 0 ? 0 : Math.min((time - lastDraw) / 1000, .05)
      lastDraw = time
      frame += reducedMotion ? 0 : deltaSeconds
      const isNight = themeRef.current
      const background = isNight ? '#0b0c0e' : '#faf9f5'
      ctx.fillStyle = background
      ctx.fillRect(0, 0, width, height)

      if (isNight) {
        const water = ctx.createRadialGradient(width * .5, height * .48, 0, width * .5, height * .48, Math.max(width, height) * .78)
        water.addColorStop(0, 'rgba(3, 65, 82, .25)')
        water.addColorStop(.5, 'rgba(2, 39, 54, .19)')
        water.addColorStop(1, 'rgba(0, 7, 12, 0)')
        ctx.fillStyle = water
        ctx.fillRect(0, 0, width, height)

        const algaePatches = [
          [.9, .02, .29], [.99, .39, .24], [.02, .9, .2], [.17, 1.02, .24], [.76, .98, .17],
        ]
        algaePatches.forEach(([px, py, spread]) => {
          const cx = px * width
          const cy = py * height
          const radius = Math.min(width, height) * spread
          const algae = ctx.createRadialGradient(cx, cy, 0, cx, cy, radius)
          algae.addColorStop(0, 'rgba(135, 176, 29, .22)')
          algae.addColorStop(.5, 'rgba(76, 121, 25, .13)')
          algae.addColorStop(1, 'rgba(30, 75, 31, 0)')
          ctx.fillStyle = algae
          ctx.fillRect(0, 0, width, height)
        })

        const dotStep = Math.max(6, Math.min(9, width / 115))
        for (let py = dotStep / 2, row = 0; py < height; py += dotStep, row += 1) {
          for (let px = dotStep / 2, col = 0; px < width; px += dotStep, col += 1) {
            const raw = Math.sin(col * 127.1 + row * 311.7) * 43758.5453
            const grain = raw - Math.floor(raw)
            const flow = .5 + .5 * Math.sin(col * .12 + row * .055 + frame * .5)
            const u = px / width
            const v = py / height
            let green = 0
            algaePatches.forEach(([ax, ay, spread]) => {
              const distance = Math.hypot((u - ax) * width, (v - ay) * height)
              green = Math.max(green, Math.max(0, 1 - distance / (Math.min(width, height) * spread)))
            })
            const bright = grain > .96 || (flow > .94 && grain > .74)
            if (green > .24 && grain > .19) {
              ctx.fillStyle = `rgba(170, 211, 43, ${.32 + green * .48 + flow * .12})`
            } else if (bright) {
              ctx.fillStyle = grain > .985 ? 'rgba(229, 241, 234, .82)' : 'rgba(72, 196, 218, .78)'
            } else {
              ctx.fillStyle = `rgba(25, 132, 157, ${.28 + flow * .24 + grain * .12})`
            }
            const radius = bright ? 1.55 : 1.2 + grain * .28
            ctx.beginPath()
            ctx.arc(px, py, radius, 0, Math.PI * 2)
            ctx.fill()
          }
        }
      } else {
        const dotStep = Math.max(8, Math.min(12, width / 105))
        for (let py = dotStep / 2, row = 0; py < height; py += dotStep, row += 1) {
          for (let px = dotStep / 2, col = 0; px < width; px += dotStep, col += 1) {
            const raw = Math.sin(col * 127.1 + row * 311.7) * 43758.5453
            if (raw - Math.floor(raw) > .55) {
              ctx.fillStyle = 'rgba(28, 121, 143, .12)'
              ctx.fillRect(px, py, 1.15, 1.15)
            }
          }
        }
      }

      const pointer = pointerRef.current
      const ripple = rippleRef.current
      fish.forEach((f) => {
        if (!reducedMotion && time >= f.nextTurnAt) {
          f.goalX = .08 + Math.random() * .84
          f.goalY = .12 + Math.random() * .76
          f.nextTurnAt = time + 3200 + Math.random() * 4200
        }

        let destinationX = f.goalX * width
        let destinationY = f.goalY * height
        if (pointer) {
          const pointerDistance = Math.hypot(pointer.x - f.x * width, pointer.y - f.y * height)
          if (pointerDistance < 250) {
            destinationX = pointer.x
            destinationY = pointer.y
          }
        }

        if (ripple && time - ripple.time < 1500) {
          const dx = ripple.x - f.x * width
          const dy = ripple.y - f.y * height
          const distance = Math.hypot(dx, dy)
          if (distance < 360 && distance > 1 && f.lastRippleTime !== ripple.time) {
            const strength = (1 - distance / 360) * 34
            f.vx += (dx / distance) * strength / Math.max(width, 1)
            f.vy += (dy / distance) * strength / Math.max(height, 1)
            f.lastRippleTime = ripple.time
          }
        }

        const dx = destinationX - f.x * width
        const dy = destinationY - f.y * height
        const distance = Math.hypot(dx, dy) || 1
        const desiredSpeed = f.speed / Math.max(width, 1)
        const desiredVx = dx / distance * desiredSpeed
        const desiredVy = dy / distance * f.speed / Math.max(height, 1)
        const steering = 1 - Math.exp(-2.4 * deltaSeconds)
        f.vx += (desiredVx - f.vx) * steering
        f.vy += (desiredVy - f.vy) * steering
        if (!reducedMotion) {
          f.x += f.vx * deltaSeconds
          f.y += f.vy * deltaSeconds
        }
        if (f.x < -.14) f.x = 1.14
        if (f.x > 1.14) f.x = -.14
        if (f.y < -.14) f.y = 1.14
        if (f.y > 1.14) f.y = -.14

        const x = f.x * width
        const y = f.y * height
        const facing = f.vx < 0 ? -1 : 1
        const angle = Math.max(-.28, Math.min(.28, Math.atan2(f.vy * height, Math.max(Math.abs(f.vx) * width, .001)))) * facing
        const fishScale = f.size * (width < 600 ? .78 : width < 950 ? .96 : 1.14)
        drawDotKoi(ctx, spriteCtx, f, x, y, angle, fishScale, frame, isNight)
      })

      if (ripple && time - ripple.time < 1050) {
        const progress = Math.min(1, (time - ripple.time) / 1050)
        ctx.beginPath()
        ctx.arc(ripple.x, ripple.y, 10 + progress * 190, 0, Math.PI * 2)
        ctx.strokeStyle = isNight ? `rgba(255,255,255,${.24 * (1 - progress)})` : `rgba(20,22,24,${.2 * (1 - progress)})`
        ctx.lineWidth = 1
        ctx.stroke()
        ctx.beginPath()
        ctx.arc(ripple.x, ripple.y, 5 + progress * 115, 0, Math.PI * 2)
        ctx.strokeStyle = isNight ? `rgba(255,255,255,${.12 * (1 - progress)})` : `rgba(20,22,24,${.11 * (1 - progress)})`
        ctx.stroke()
      }
      raf = requestAnimationFrame(draw)
    }

    const startAnimation = () => {
      if (raf || !isInView || !isDocumentVisible) return
      lastDraw = 0
      raf = requestAnimationFrame(draw)
    }
    const stopAnimation = () => {
      if (!raf) return
      cancelAnimationFrame(raf)
      raf = 0
    }
    const visibilityObserver = 'IntersectionObserver' in window
      ? new IntersectionObserver(([entry]) => {
        isInView = entry.isIntersecting
        if (isInView) startAnimation()
        else stopAnimation()
      }, { threshold: 0.01 })
      : null
    const handleDocumentVisibility = () => {
      isDocumentVisible = !document.hidden
      if (isDocumentVisible) startAnimation()
      else stopAnimation()
    }
    visibilityObserver?.observe(canvas)
    document.addEventListener('visibilitychange', handleDocumentVisibility)
    startAnimation()

    return () => {
      stopAnimation()
      observer.disconnect()
      visibilityObserver?.disconnect()
      document.removeEventListener('visibilitychange', handleDocumentVisibility)
    }
  }, [pointerRef, rippleRef])

  return <canvas ref={canvasRef} className="shoal-canvas" aria-hidden="true" />
}

function LoadingShoal({ onFinish, night }) {
  useEffect(() => {
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    const timer = window.setTimeout(onFinish, reduce ? 250 : 2300)
    return () => window.clearTimeout(timer)
  }, [onFinish])

  return (
    <div className="shoal-loading" data-night={night} role="status" aria-label="Loading Black Pearl">
      <div className="shoal-loading-mark"><BrandMark className="shoal-loading-icon" /><span className="brand-wordmark">black pearl</span></div>
      <div className="shoal-loading-center">
        <span className="shoal-overline">SECURITY OPERATIONS / BLACK PEARL</span>
        <h1>the signal is<br /><em>gathering.</em></h1>
        <div className="shoal-loader"><i /></div>
      </div>
      <button className="shoal-skip" onClick={onFinish}>Skip intro <ArrowUpRight size={14} /></button>
    </div>
  )
}

export default function LandingPage({ onOpenDashboard, onOpenProfile, profile, onNavigate, showIntro, onIntroFinish }) {
  const night = true
  const [ripple, setRipple] = useState(null)
  const [walkthroughOpen, setWalkthroughOpen] = useState(false)
  const pointerRef = useRef(null)
  const rippleRef = useRef(null)
  const stageRef = useRef(null)
  const pageRef = useRef(null)
  const platformRail = useHorizontalRail()
  const workflowRail = useHorizontalRail()

  useEffect(() => { rippleRef.current = ripple }, [ripple])

  useEffect(() => {
    const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    if (prefersReducedMotion) return undefined

    const lenis = new Lenis({ autoRaf: false, smoothWheel: true, lerp: 0.085 })
    const updateScroll = (time) => lenis.raf(time * 1000)
    const updateTriggers = () => ScrollTrigger.update()
    lenis.on('scroll', updateTriggers)
    gsap.ticker.add(updateScroll)
    gsap.ticker.lagSmoothing(0)

    const animations = gsap.context(() => {
      gsap.utils.toArray('[data-reveal]').forEach((element) => {
        gsap.fromTo(element,
          { autoAlpha: 0, y: 28 },
          {
            autoAlpha: 1,
            y: 0,
            duration: .82,
            ease: 'power3.out',
            scrollTrigger: { trigger: element, start: 'top 86%', once: true },
          },
        )
      })
    }, pageRef)
    ScrollTrigger.refresh()

    return () => {
      animations.revert()
      lenis.off('scroll', updateTriggers)
      lenis.destroy()
      gsap.ticker.remove(updateScroll)
      gsap.ticker.lagSmoothing(500, 33)
    }
  }, [])

  const trackPointer = (event) => {
    const rect = stageRef.current?.getBoundingClientRect()
    if (!rect) return
    pointerRef.current = { x: event.clientX - rect.left, y: event.clientY - rect.top }
  }
  const releasePointer = () => { pointerRef.current = null }
  const makeRipple = (event) => {
    if (event.target.closest('button, a')) return
    const rect = stageRef.current?.getBoundingClientRect()
    if (!rect) return
    const next = { x: event.clientX - rect.left, y: event.clientY - rect.top, time: performance.now() }
    rippleRef.current = next
    setRipple(next)
  }
  const trackCardLight = (event) => {
    const rect = event.currentTarget.getBoundingClientRect()
    event.currentTarget.style.setProperty('--spot-x', `${event.clientX - rect.left}px`)
    event.currentTarget.style.setProperty('--spot-y', `${event.clientY - rect.top}px`)
  }

  return (
    <main
      id="top"
      className="shoal-page shoal-night"
      ref={pageRef}
    >
      <a className="landing-skip-link" href="#platform">Skip to the Black Pearl overview</a>
      <section
        className="shoal-hero"
        ref={stageRef}
        onPointerMove={trackPointer}
        onPointerLeave={releasePointer}
        onClick={makeRipple}
        aria-labelledby="shoal-title"
      >
        <ShoalCanvas night={night} pointerRef={pointerRef} rippleRef={rippleRef} />
        <div className="shoal-vignette" />

        <header className="shoal-header">
          <a className="shoal-brand" href="/" aria-label="Black Pearl home">
            <BrandMark className="shoal-brand-icon" />
            <span className="brand-wordmark">black pearl</span>
          </a>
          <nav className="shoal-nav" aria-label="Main navigation">
            <a href="#platform">Platform</a>
            <a href="#workflow">Approach</a>
            <a href="#architecture">Architecture</a>
            <a href="#principles">Principles</a>
          </nav>
          <div className="shoal-header-controls">
            <span className="shoal-workspace-tag"><i /> SECURITY WORKSPACE</span>
            <button className="shoal-profile" type="button" onClick={onOpenProfile} aria-label={profile ? `Open profile for ${profile.name || profile.email}` : 'Sign in with Google'}>
              {profile ? <span className="shoal-profile-initial">{String(profile.name || profile.email || 'OP').split(/[\s@._-]+/).filter(Boolean).slice(0, 2).map((part) => part[0].toUpperCase()).join('')}</span> : <UserRound size={15} />}
              <span>{profile ? 'PROFILE' : 'SIGN IN'}</span>
            </button>
            <button className="shoal-enter" onClick={onOpenDashboard}>Open dashboard <ArrowUpRight size={14} /></button>
          </div>
        </header>

        <div className="shoal-content">
          <div className="shoal-heading">
            <h1 id="shoal-title">blackpearl</h1>
            <p>beyond the surface</p>
          </div>
          <a className="shoal-scroll-cue" href="#platform" aria-label="Scroll to the Black Pearl platform">
            <span>Explore Black Pearl</span><ArrowDown size={14} />
          </a>
        </div>
        {showIntro && <LoadingShoal onFinish={onIntroFinish} night={night} />}
      </section>

      <section className="landing-section landing-platform" id="platform" tabIndex={-1} aria-labelledby="platform-title">
        <div className="landing-section-inner">
          <div className="landing-section-kicker" data-reveal><span>01 / THE PLATFORM</span><i /></div>
          <div className="landing-platform-intro" data-reveal>
            <h2 id="platform-title">A security system<br />that can <em>explain itself.</em></h2>
            <p>The PRD places Black Pearl beside Vibranium as a security sidecar: it watches Kubernetes activity without entering the deployment path, then carries an unusual signal through explanation, response, and evidence.</p>
          </div>

          <div className="landing-rail-caption"><span>KRAKEN CORE / THREE ROLES</span><span>PRODUCT BLUEPRINT · TARGET EXPERIENCE</span></div>
          <div className="landing-pillar-grid" ref={platformRail.railRef} tabIndex={0} aria-label="Kraken core roles, scroll horizontally">
            {platformPillars.map((pillar, index) => {
              const Icon = pillar.icon
              return (
                <article className="landing-pillar" key={pillar.number} data-reveal onPointerMove={trackCardLight}>
                  <div className="landing-pillar-top">
                    <span>{pillar.number} / {pillar.label}</span>
                    <Icon size={17} strokeWidth={1.5} aria-hidden="true" />
                  </div>
                  <div className={`pillar-visual pillar-visual-${index}`} aria-hidden="true">
                    {index === 0 && <>
                      <span className="pillar-visual-label">SIGNAL INTAKE</span>
                      <div className="pillar-wave"><i /><i /><i /><i /><i /><i /><i /></div>
                      <span className="pillar-visual-foot">SOURCES <b>AUDIT · FALCO · RBAC</b></span>
                    </>}
                    {index === 1 && <>
                      <span className="pillar-visual-label">INCIDENT BRIEFING</span>
                      <div className="pillar-trace"><i /><i /><i /><i /><span /></div>
                      <span className="pillar-visual-foot">CONTEXT <b>ATT&CK · BLAST RADIUS</b></span>
                    </>}
                    {index === 2 && <>
                      <span className="pillar-visual-label">POLICY-GUIDED ACTION</span>
                      <div className="pillar-checks"><i /><i /><i /><span>APPEND-ONLY RECORD</span></div>
                      <span className="pillar-visual-foot">CONTROL <b>OVERRIDE WINDOW</b></span>
                    </>}
                  </div>
                  <h3>{pillar.title}</h3>
                  <p>{pillar.copy}</p>
                  <span className="landing-pillar-index">BLACK PEARL / KRAKEN 0{index + 1}</span>
                </article>
              )
            })}
          </div>
          <RailControls label="Kraken roles" progress={platformRail.progress} onMove={platformRail.move} />
        </div>
      </section>

      <section className="landing-section landing-flow" id="workflow" aria-labelledby="workflow-title">
        <div className="landing-section-inner landing-flow-inner">
          <div className="landing-flow-copy" data-reveal>
            <div className="landing-section-kicker"><span>02 / THE APPROACH</span><i /></div>
            <h2 id="workflow-title">From first signal<br />to <em>clear next step.</em></h2>
            <p>The PRD’s target workflow moves through detection, context, policy, and evidence. A response should be understandable before it is taken—and traceable afterward.</p>
            <span className="landing-workflow-note">TARGET WORKFLOW / PRD V5</span>
            <div className="landing-workflow-actions">
              <button className="landing-text-link" onClick={() => setWalkthroughOpen(true)}>Walk through a detection <ArrowUpRight size={15} /></button>
              <button className="landing-text-link" onClick={onOpenDashboard}>Explore the workspace <ArrowUpRight size={15} /></button>
            </div>
          </div>
          <div className="landing-flow-visual" data-reveal aria-hidden="true">
            <div className="flow-map-caption"><span>FIELD / 01</span><span>TRACE THE THREAD</span></div>
            <div className="flow-dither"><i /><i /><i /><i /></div>
            <div className="flow-orbit flow-orbit-one" />
            <div className="flow-orbit flow-orbit-two" />
            <div className="flow-node flow-node-a"><span>01</span><i /></div>
            <div className="flow-node flow-node-b"><span>02</span><i /></div>
            <div className="flow-node flow-node-c"><span>03</span><i /></div>
            <div className="flow-node flow-node-d"><span>04</span><i /></div>
            <div className="flow-map-bottom"><span>ACTIVITY</span><b>————</b><span>CONTEXT</span><b>————</b><span>EVIDENCE</span></div>
          </div>
          <div className="landing-steps-wrap">
            <div className="landing-steps" ref={workflowRail.railRef} tabIndex={0} aria-label="Black Pearl response journey, scroll horizontally">
              {responseSteps.map(([number, title, copy]) => (
                <article className="landing-step" key={number} data-reveal>
                  <span className="landing-step-number">{number}</span>
                  <div><h3>{title}</h3><p>{copy}</p></div>
                  <span className="landing-step-dot" aria-hidden="true" />
                </article>
              ))}
            </div>
            <RailControls label="response journey" progress={workflowRail.progress} onMove={workflowRail.move} />
          </div>
        </div>
      </section>

      <section className="landing-section landing-architecture" id="architecture" aria-labelledby="architecture-title">
        <div className="landing-section-inner">
          <div className="landing-section-kicker" data-reveal><span>03 / HOW THE SYSTEM FITS</span><i /></div>
          <div className="landing-architecture-intro" data-reveal>
            <h2 id="architecture-title">Watch the cluster.<br /><em>Leave delivery in control.</em></h2>
            <p>The PRD positions Black Pearl beside Vibranium as a security sidecar. Runtime and audit signals enter Kraken; response evidence flows to the Dead Man’s Chest and operator console.</p>
          </div>

          <div className="architecture-board" data-reveal role="group" aria-label="Black Pearl architecture overview">
            <div className="architecture-lane-label">SIGNALS / CLUSTER ACTIVITY</div>
            <div className="architecture-inputs">
              <article><span>INPUT / 01</span><strong>Kubernetes Audit API</strong><small>Control-plane events</small></article>
              <article><span>INPUT / 02</span><strong>Falco Runtime</strong><small>Behavior inside workloads</small></article>
              <article><span>INPUT / 03</span><strong>RBAC · Network · Resources</strong><small>Identity and workload context</small></article>
            </div>
            <div className="architecture-connector" aria-hidden="true"><i /><i /><i /><span /></div>
            <div className="architecture-kraken">
              <div className="architecture-core-label"><span>KRAKEN CORE</span><span>DETECT → EXPLAIN → RESPOND</span></div>
              <div className="architecture-heads">
                <article><span>HEAD I</span><strong>Hunter</strong><small>Baseline · score</small></article>
                <b aria-hidden="true">→</b>
                <article><span>HEAD II</span><strong>Analyst</strong><small>Brief · map · assess</small></article>
                <b aria-hidden="true">→</b>
                <article><span>HEAD III</span><strong>Responder</strong><small>Policy · contain</small></article>
              </div>
            </div>
            <div className="architecture-connector architecture-connector-down" aria-hidden="true"><span /></div>
            <div className="architecture-outputs">
              <article><Database size={17} /><div><span>EVIDENCE / APPEND-ONLY</span><strong>Dead Man’s Chest</strong></div></article>
              <article><Fingerprint size={17} /><div><span>OPERATOR / REAL-TIME VIEW</span><strong>Davy Jones’ Locker</strong></div></article>
            </div>
            <div className="architecture-vibranium"><span>VIBRANIUM / DELIVERY CONTROL</span><strong>Release path stays with the platform.</strong><small>Black Pearl observes alongside it.</small></div>
          </div>
          <span className="landing-architecture-note">PRODUCT BLUEPRINT / ARCHITECTURE SHOWN IS THE PRD TARGET</span>
        </div>
      </section>

      <section className="landing-section landing-principles" id="principles" aria-labelledby="principles-title">
        <div className="landing-section-inner landing-principles-inner">
          <div className="landing-principles-heading" data-reveal>
            <div className="landing-section-kicker"><span>03 / OPERATING PRINCIPLES</span><i /></div>
            <h2 id="principles-title">Automation with<br /><em>a memory.</em></h2>
            <p>The product plan keeps the operator in the loop while automating noisy detection and a policy-defined first response. Every decision should leave a readable trail.</p>
          </div>
          <div className="landing-principle-list">
            <article data-reveal><span>01</span><div><h3>Automate the detection</h3><p>Let the system compare activity to a baseline so people can focus on the decision, not raw event noise.</p></div><Fingerprint size={18} aria-hidden="true" /></article>
            <article data-reveal><span>02</span><div><h3>Contain with policy</h3><p>Define permitted first actions and an operator override window before an incident happens.</p></div><Waves size={18} aria-hidden="true" /></article>
            <article data-reveal><span>03</span><div><h3>Remember every decision</h3><p>Keep detections, analysis, responses, overrides, and denials in an append-only audit trail.</p></div><ShieldCheck size={18} aria-hidden="true" /></article>
          </div>
        </div>
      </section>

      <section className="landing-section landing-trust" id="trust" aria-labelledby="trust-title">
        <div className="landing-section-inner">
          <div className="landing-section-kicker" data-reveal><span>04 / TRUST & TRANSPARENCY</span><i /></div>
          <div className="landing-trust-intro" data-reveal>
            <h2 id="trust-title">Clear about what’s<br /><em>real today.</em></h2>
            <p>This site displays recorded AWS EKS activity and has no live-cluster connection or persistent account database. Google sign-in is optional and displays a verified profile for the open tab.</p>
          </div>
          <div className="landing-trust-grid">
            <article data-reveal><span>01 / DATA SOURCE</span><h3>Recorded activity. Clear origins.</h3><p>AWS results come from an EKS run recorded on 30 Aug 2026. Google Cloud is not connected and has no findings recorded.</p></article>
            <article data-reveal><span>02 / DATA HANDLING</span><h3>No stored profile.</h3><p>Google sign-in is optional. The verified name and email stay in this tab and are not written to browser storage or an account database.</p></article>
            <article data-reveal><span>03 / REQUEST CHANNEL</span><h3>Aaroh Seth / India.</h3><p>Privacy requests: aarohseth01@gmail.com. The policy pages remain drafts until the legal business identity and final wording are reviewed.</p></article>
          </div>
          <nav className="landing-policy-links" aria-label="Project policies">
            {[
              ['Privacy', 'privacy'], ['Terms', 'terms'], ['Refunds', 'refunds'], ['Cookie policy', 'cookies'], ['Data deletion', 'data-deletion'],
            ].map(([label, path]) => (
              <a key={path} href={`/${path}`} onClick={(event) => { event.preventDefault(); onNavigate?.(path) }}>{label}<ArrowUpRight size={13} /></a>
            ))}
          </nav>
        </div>
      </section>

      <section className="landing-close" aria-labelledby="landing-close-title">
        <div className="landing-close-inner" data-reveal>
          <span className="landing-close-kicker">THE NEXT VIEW IS YOURS</span>
          <h2 id="landing-close-title">Go beyond<br /><em>the surface.</em></h2>
          <p>Step into the Black Pearl operator workspace.</p>
          <button className="landing-close-button" onClick={onOpenDashboard}>Open dashboard <ArrowUpRight size={16} /></button>
        </div>
        <div className="landing-close-glow" aria-hidden="true" />
      </section>

      <footer className="landing-footer">
        <a className="landing-footer-brand" href="#top"><BrandMark className="landing-footer-icon" /><span className="brand-wordmark">black pearl</span><span>·</span> beyond the surface</a>
        <span>SECURITY OPERATIONS / OPERATOR CONSOLE</span>
        <nav aria-label="Footer links">
          <a href="/privacy" onClick={(event) => { event.preventDefault(); onNavigate?.('privacy') }}>Privacy</a>
          <a href="/terms" onClick={(event) => { event.preventDefault(); onNavigate?.('terms') }}>Terms</a>
          <a href="/refunds" onClick={(event) => { event.preventDefault(); onNavigate?.('refunds') }}>Refunds</a>
          <a href="/cookies" onClick={(event) => { event.preventDefault(); onNavigate?.('cookies') }}>Cookies</a>
          <a href="/data-deletion" onClick={(event) => { event.preventDefault(); onNavigate?.('data-deletion') }}>Data requests</a>
          <a href="#top">Back to the surface ↑</a>
        </nav>
      </footer>
      <IncidentWalkthrough open={walkthroughOpen} onClose={() => setWalkthroughOpen(false)} />
    </main>
  )
}
