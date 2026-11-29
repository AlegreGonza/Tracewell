import { useEffect, useRef, useState } from 'react'

const QUERY = '(prefers-reduced-motion: reduce)'

/** Animaciones de un SVG: apagadas con movimiento reducido y frenables a mano. */
export function useMotion() {
  const [media] = useState(() => window.matchMedia(QUERY))
  const [reduced, setReduced] = useState(media.matches)
  const [paused, setPaused] = useState(false)
  const ref = useRef<SVGSVGElement>(null)

  useEffect(() => {
    const change = () => setReduced(media.matches)
    media.addEventListener('change', change)
    return () => media.removeEventListener('change', change)
  }, [media])

  // SMIL lo mueve el navegador: no hay un render de React por cuadro.
  useEffect(() => {
    if (paused) ref.current?.pauseAnimations?.()
    else ref.current?.unpauseAnimations?.()
  }, [paused])

  return {
    ref,
    allowed: !reduced,
    running: !reduced && !paused,
    toggle: () => setPaused((p) => !p),
  }
}
