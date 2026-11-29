// Qué luces se dibujan sobre las líneas del mapa (sin React).

const MAX_PARTICLES = 80

type Line = { key: string; sent: number; received: number }

type Particle = {
  id: string
  edge: string
  /** Del servidor hacia quien inició. */
  reply: boolean
  /** Segundos de adelanto, para que no viajen juntas. */
  offset: number
}

export const DURATION = 3.5

/** Hasta dos por sentido con bytes, en el orden recibido y con tope. */
export function particles(lines: readonly Line[]) {
  const result: Particle[] = []
  const max = Math.max(1, ...lines.flatMap((l) => [l.sent, l.received]))
  lines.forEach((line, index) => {
    for (const reply of [false, true]) {
      const bytes = reply ? line.received : line.sent
      if (bytes <= 0) continue
      const count = bytes / max > 0.25 ? 2 : 1
      for (let i = 0; i < count && result.length < MAX_PARTICLES; i++) {
        const phase = (i / count + (reply ? 0.27 : 0) + index * 0.13) % 1
        result.push({
          id: `${line.key}|${reply}|${i}`,
          edge: line.key,
          reply,
          offset: phase * DURATION,
        })
      }
    }
  })
  return result
}
