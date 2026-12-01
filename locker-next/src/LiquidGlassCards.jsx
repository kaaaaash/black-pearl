import { useEffect } from 'react'
import '../liquid-glass-js/glass.css'

/** Adds the downloaded library's real WebGL refraction layer to each card. */
export default function LiquidGlassCards() {
  useEffect(() => {
    let cancelled = false
    let instances = []
    let startTimer
    let onAbyssSettled

    async function attachGlass() {
      try {
        // Let the Abyss Core claim its GPU device before creating WebGL contexts.
        await new Promise(resolve => {
          if (window.__abyssCoreStatus) return resolve()
          onAbyssSettled = () => resolve()
          window.addEventListener('abyss-core-settled', onAbyssSettled, { once: true })
          startTimer = window.setTimeout(onAbyssSettled, 8000)
        })
        window.clearTimeout(startTimer)
        if (cancelled) return
        const [{ default: Container }, { default: html2canvas }] = await Promise.all([
          import('../liquid-glass-js/container.js'),
          import('html2canvas'),
        ])
        if (cancelled) return

        window.html2canvas = html2canvas
        window.glassControls = {
          edgeIntensity: 0.012,
          rimIntensity: 0.045,
          blurRadius: 1.5,
          tintOpacity: 0.035,
          baseIntensity: 0.006,
          edgeDistance: 0.15,
          rimDistance: 0.8,
          baseDistance: 0.1,
          cornerBoost: 0.02,
          rippleEffect: 0.025,
        }

        const cards = [...document.querySelectorAll('.panel')]
        instances = cards.map(card => {
          const radius = Number.parseFloat(getComputedStyle(card).borderTopLeftRadius) || 16
          const glass = new Container({ borderRadius: radius, tintOpacity: 0.08 })
          glass.element.classList.add('liquid-glass-layer')
          Object.assign(glass.element.style, {
            position: 'absolute',
            inset: '0',
            width: '100%',
            height: '100%',
            padding: '0',
            gap: '0',
            display: 'block',
            zIndex: '0',
            pointerEvents: 'none',
            overflow: 'hidden',
          })
          glass.canvas.style.zIndex = '0'
          card.prepend(glass.element)
          card.classList.add('has-liquid-glass')
          glass.updateSizeFromDOM()
          return { card, glass }
        })

        requestAnimationFrame(() => instances.forEach(({ glass }) => glass.render?.()))
      } catch (error) {
        console.error('Liquid Glass could not initialize; using the CSS glass fallback.', error)
      }
    }

    void attachGlass()
    return () => {
      cancelled = true
      window.clearTimeout(startTimer)
      if (onAbyssSettled) window.removeEventListener('abyss-core-settled', onAbyssSettled)
      instances.forEach(({ card, glass }) => {
        card.classList.remove('has-liquid-glass')
        glass.dispose()
      })
    }
  }, [])

  return null
}
