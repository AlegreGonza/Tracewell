// Filtros de Alertas en la URL (?severity=high&tactic=Discovery&technique=T1046&alerta=3).
import { z } from 'zod'
import { severitySchema } from '@/lib/api/schemas'

export const alertasSearchSchema = z.object({
  severity: severitySchema.optional().catch(undefined),
  /** Táctica MITRE ATT&CK (por ejemplo "Discovery"). */
  tactic: z.string().max(60).optional().catch(undefined),
  /** Técnica MITRE ATT&CK (por ejemplo "T1046" o "T1568.002"). */
  technique: z.string().max(20).optional().catch(undefined),
  /** Alerta abierta: su id. El texto (rule_id o rule_id#n) es el formato de enlaces viejos. */
  alerta: z
    .union([z.number().int().min(0), z.string().max(64)])
    .optional()
    .catch(undefined),
  /** Vista a pantalla completa; sin ella, matriz y tabla. */
  vista: z.enum(['beaconing', 'historia']).optional().catch(undefined),
})
