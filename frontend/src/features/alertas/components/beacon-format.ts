import { z } from 'zod'
import { transportSchema, type Alert } from '@/lib/api/schemas'

// Números del ritmo con decimales: formatDuration redondea a segundos y borra el jitter.

export const num = (n: number | null | undefined) =>
  n == null ? '—' : n.toLocaleString('es-AR', { maximumFractionDigits: 3 })

export const seconds = (n: number | null | undefined) =>
  n == null ? '—' : `${num(n)} s`

// La evidencia es de forma libre: solo con estos campos es una alerta de beaconing.
const evidenceSchema = z.object({
  jitter: z.number(),
  mean_interval_seconds: z.number(),
  destination_port: z.number().int().min(1).max(65535),
  protocol: transportSchema,
})

export const isBeacon = (alert: Alert) =>
  evidenceSchema.safeParse(alert.evidence).success
