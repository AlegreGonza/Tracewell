// Pestaña abierta de «Ver la red» en la URL (?vista=flujos).
import { z } from 'zod'

export const VIEWS = [
  { id: 'mapa', label: 'Mapa vivo' },
  { id: 'flujos', label: 'Flujos' },
  { id: 'tendencias', label: 'Tendencias' },
  { id: 'patrones', label: 'Patrones' },
  { id: 'rankings', label: 'Rankings' },
  { id: 'radiografia', label: 'Radiografía' },
] as const

export const redSearchSchema = z.object({
  vista: z
    .enum(VIEWS.map((v) => v.id))
    .optional()
    .catch(undefined),
})
