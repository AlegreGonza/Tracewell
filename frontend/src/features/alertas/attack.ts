// Lógica pura del mapa MITRE ATT&CK: tácticas canónicas, agrupación de alertas y enlaces.
import { type Alert, type Severity } from '@/lib/api/schemas'
import { SEVERITY_ORDER } from '@/lib/severity'

type Tactic = {
  /** Nombre en inglés, tal como lo emite el backend en `mitre_tactic`. */
  name: string
  label: string
  /** Explicación didáctica. */
  gloss: string
}

/** Las 9 tácticas que se pueden ver en el tráfico de red, en el orden de ATT&CK. */
const TACTICS: readonly Tactic[] = [
  {
    name: 'Reconnaissance',
    label: 'Reconocimiento',
    gloss: 'El atacante investiga a la víctima antes de atacar.',
  },
  {
    name: 'Initial Access',
    label: 'Acceso inicial',
    gloss: 'Intenta entrar por primera vez a la red.',
  },
  {
    name: 'Credential Access',
    label: 'Acceso a credenciales',
    gloss: 'Roba o adivina usuarios y contraseñas.',
  },
  {
    name: 'Discovery',
    label: 'Exploración',
    gloss: 'Mira qué equipos y servicios hay dentro de la red.',
  },
  {
    name: 'Lateral Movement',
    label: 'Movimiento lateral',
    gloss: 'Salta de un equipo a otros de la misma red.',
  },
  {
    name: 'Collection',
    label: 'Recolección',
    gloss: 'Junta los datos que le interesan antes de sacarlos.',
  },
  {
    name: 'Command and Control',
    label: 'Comando y control',
    gloss: 'Recibe órdenes desde un servidor de afuera.',
  },
  {
    name: 'Exfiltration',
    label: 'Exfiltración',
    gloss: 'Saca los datos de la red.',
  },
  {
    name: 'Impact',
    label: 'Impacto',
    gloss: 'Daña, bloquea o interrumpe sistemas y datos.',
  },
]

const mitre = (technique: string, name: string, tactic: string) => ({
  technique,
  name,
  tactic,
})

// `/api/rules` no trae MITRE: copia de `rules/*.yaml`, que un test compara.
export const RULE_TECHNIQUES: Readonly<
  Record<string, ReturnType<typeof mitre>>
> = {
  beaconing: mitre(
    'T1071',
    'Application Layer Protocol',
    'Command and Control'
  ),
  brute_force_remote: mitre('T1110', 'Brute Force', 'Credential Access'),
  dga_nxdomain: mitre(
    'T1568.002',
    'Dynamic Resolution: Domain Generation Algorithms',
    'Command and Control'
  ),
  dns_suspicious: mitre(
    'T1071.004',
    'Application Layer Protocol: DNS',
    'Command and Control'
  ),
  dns_unusual_resolver: mitre(
    'T1071.004',
    'Application Layer Protocol: DNS',
    'Command and Control'
  ),
  ftp_cleartext: mitre('T1040', 'Network Sniffing', 'Credential Access'),
  host_sweep: mitre('T1046', 'Network Service Discovery', 'Discovery'),
  icmp_tunnel: mitre(
    'T1095',
    'Non-Application Layer Protocol',
    'Command and Control'
  ),
  large_upload: mitre(
    'T1048',
    'Exfiltration Over Alternative Protocol',
    'Exfiltration'
  ),
  malicious_ja4: mitre('T1573', 'Encrypted Channel', 'Command and Control'),
  port_scan: mitre('T1046', 'Network Service Discovery', 'Discovery'),
  smb_rpc_lateral: mitre('T1021', 'Remote Services', 'Lateral Movement'),
  suspicious_ports: mitre('T1571', 'Non-Standard Port', 'Command and Control'),
  syn_flood: mitre('T1498', 'Network Denial of Service', 'Impact'),
  tls_certificate: mitre('T1573', 'Encrypted Channel', 'Command and Control'),
  user_agent_scanner: mitre(
    'T1595.002',
    'Active Scanning: Vulnerability Scanning',
    'Reconnaissance'
  ),
  user_agent_script: mitre(
    'T1071.001',
    'Application Layer Protocol: Web Protocols',
    'Command and Control'
  ),
}

type LoadedRule = { id: string; name: string; custom?: boolean }

/** Clave de la columna para alertas sin táctica. */
export const NO_TACTIC = ''
/** Clave de la técnica para alertas sin técnica. */
export const NO_TECHNIQUE = ''

export const severityRank = (s: Severity | string | null | undefined) =>
  SEVERITY_ORDER.indexOf(s as Severity) + 1

/** https://attack.mitre.org/techniques/T1046/ (subtécnica: /T1568/002/). */
export function techniqueUrl(id: string): string {
  return `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`
}

export type TechniqueGroup = {
  id: string
  name: string
  count: number
  /** null = ninguna alerta: solo hay una regla cargada para la técnica. */
  severity: Severity | null
  /** Nombres de las reglas cargadas o disparadas de esta técnica. */
  rules: string[]
}

export type TacticColumn = {
  /** Clave de filtro: el nombre en inglés ('' = sin táctica). */
  key: string
  label: string
  gloss: string
  techniques: TechniqueGroup[]
  /** Cantidad de alertas de la columna. */
  alerts: number
  known: boolean
}

/** Nombre legible de una técnica: las subtécnicas llegan como «Padre: Hija». */
function techniqueName(name: string | null | undefined, id: string) {
  return name?.trim() || id || 'Sin técnica'
}

/** Agrupa alertas y reglas por táctica y técnica; una táctica desconocida no se pierde. */
export function buildAttackColumns(
  alerts: readonly Alert[],
  rules: readonly LoadedRule[] = []
): TacticColumn[] {
  const byTactic = new Map<string, Map<string, TechniqueGroup>>()
  const group = (
    tactic: string,
    id: string,
    name: string | null | undefined
  ) => {
    const techniques = byTactic.get(tactic) ?? new Map<string, TechniqueGroup>()
    byTactic.set(tactic, techniques)
    const t: TechniqueGroup = techniques.get(id) ?? {
      id,
      name: techniqueName(name, id),
      count: 0,
      severity: null,
      rules: [],
    }
    techniques.set(id, t)
    return t
  }
  const addRule = (t: TechniqueGroup, name: string) => {
    if (!t.rules.includes(name)) t.rules.push(name)
  }
  for (const a of alerts) {
    const t = group(
      a.mitre_tactic ?? NO_TACTIC,
      a.mitre_technique ?? NO_TECHNIQUE,
      a.mitre_name
    )
    t.count += 1
    if (severityRank(a.severity) > severityRank(t.severity)) {
      t.severity = a.severity
    }
    addRule(t, a.name)
  }
  // Una regla que ya disparó queda donde la pone su alerta, que manda sobre el catálogo.
  const fired = new Set(alerts.map((a) => a.rule_id))
  for (const r of rules) {
    const known =
      r.custom || fired.has(r.id) ? undefined : RULE_TECHNIQUES[r.id]
    if (known) {
      addRule(group(known.tactic, known.technique, known.name), r.name)
    }
  }

  const build = (
    key: string,
    label: string,
    gloss: string,
    known: boolean
  ): TacticColumn => {
    const techniques = [...(byTactic.get(key)?.values() ?? [])].sort(
      (a, b) =>
        severityRank(b.severity) - severityRank(a.severity) ||
        b.count - a.count ||
        a.id.localeCompare(b.id)
    )
    return {
      key,
      label,
      gloss,
      techniques,
      alerts: techniques.reduce((n, t) => n + t.count, 0),
      known,
    }
  }

  const canonical = new Set(TACTICS.map((t) => t.name))
  const columns = TACTICS.map((t) => build(t.name, t.label, t.gloss, true))
  for (const key of byTactic.keys()) {
    if (canonical.has(key)) continue
    columns.push(
      key === NO_TACTIC
        ? build(
            key,
            'Sin táctica',
            'Alertas cuya regla no declara táctica.',
            false
          )
        : build(key, key, 'Táctica que Tracewell no conoce todavía.', false)
    )
  }
  return columns
}

/** La alerta que pide la URL: por id o, en enlaces viejos, por regla (#n si se repite). */
export function findAlert(
  alerts: readonly Alert[],
  ref: number | string | undefined
): Alert | undefined {
  if (typeof ref !== 'string') return alerts.find((a) => a.id === ref)
  const [rule, n = '0'] = ref.split('#')
  return alerts.filter((a) => a.rule_id === rule)[Number(n)]
}
