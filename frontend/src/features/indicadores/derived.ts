// Indicadores sacados de las alertas. La captura es hostil: solo entran valores con
// forma válida, y los filtros de Wireshark se arman únicamente con esos.
import { type Alert } from '@/lib/api/schemas'

const TYPES = ['IP', 'Dominio', 'JA4', 'SHA-256', 'User-Agent'] as const
type IndicatorType = (typeof TYPES)[number]

export type Indicator = {
  type: IndicatorType
  value: string
  seen: string[]
  alerts: string[]
  /** Entre qué equipos de las alertas apareció (como texto). */
  where: string[]
  filter: string | null
}

const IPV4 =
  /^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/
const DOMAIN = /^(?=.{1,253}$)[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})+$/i
const JA4 = /^[a-z0-9]{10}_[a-f0-9]{12}_[a-f0-9]{12}$/
const SHA256 = /^[a-f0-9]{64}$/i
const PRINTABLE = /^[\x20-\x7e]{1,200}$/

const isIpv6 = (v: string) =>
  v.includes(':') && /^[a-f0-9:.]+$/i.test(v) && URL.canParse(`http://[${v}]`)
export const isIp = (v: string) => IPV4.test(v) || isIpv6(v)
// Un último tramo numérico delata una IP mal formada, no un nombre.
const isDomain = (v: string) => DOMAIN.test(v) && !/\.\d+$/.test(v)

type Source = {
  type: IndicatorType
  seen: string
  /** Campo de Wireshark para `campo=="valor"`; sin él no hay filtro. */
  field?: string
}

const ip = (seen: string): Source => ({ type: 'IP', seen })
const name = (seen: string, field: string): Source => ({
  type: 'Dominio',
  seen,
  field,
})

const EVIDENCE: Readonly<Record<string, Source>> = {
  resolver: ip('servidor DNS'),
  first_destination: ip('destino contado'),
  sample_hosts: ip('equipo de muestra'),
  query: name('consulta DNS', 'dns.qry.name'),
  first_query: name('consulta DNS', 'dns.qry.name'),
  sample_domains: name('consulta DNS', 'dns.qry.name'),
  sni: name('nombre pedido por TLS', 'tls.handshake.extensions_server_name'),
  host: name('cabecera Host HTTP', 'http.host'),
  ja4: { type: 'JA4', seen: 'huella TLS', field: 'tls.handshake.ja4' },
  sha256: { type: 'SHA-256', seen: 'huella del certificado' },
  user_agent: { type: 'User-Agent', seen: 'cabecera HTTP' },
}

const VALID: Record<IndicatorType, (v: string) => boolean> = {
  IP: isIp,
  Dominio: isDomain,
  JA4: (v) => JA4.test(v),
  'SHA-256': (v) => SHA256.test(v),
  'User-Agent': (v) => PRINTABLE.test(v),
}

function filterFor({ type, field }: Source, value: string) {
  if (type === 'IP') {
    return `${value.includes(':') ? 'ipv6' : 'ip'}.addr==${value}`
  }
  return field ? `${field}=="${value}"` : null
}

const add = <T>(list: T[], item: T) => {
  if (!list.includes(item)) list.push(item)
}

const MAX_WHERE = 3

function placeOf({ src_ip, dst_ip, evidence }: Alert) {
  const port = evidence.destination_port ?? evidence.port
  const where = `${src_ip || '?'} → ${dst_ip || '?'}`
  return Number.isInteger(port) ? `${where}, puerto ${port}` : where
}

/** Valores únicos de las alertas, con dónde se vieron; cuenta los que se omiten. */
export function deriveIndicators(alerts: readonly Alert[]) {
  const found = new Map<string, Indicator>()
  const rejected = new Set<string>()
  const take = (source: Source, raw: unknown, alert: Alert) => {
    if (typeof raw !== 'string' || !raw) return
    if (!VALID[source.type](raw)) {
      rejected.add(`${source.type} ${raw}`)
      return
    }
    const key = `${source.type} ${raw.toLowerCase()}`
    const item = found.get(key) ?? {
      type: source.type,
      value: raw,
      seen: [],
      alerts: [],
      where: [],
      filter: filterFor(source, raw),
    }
    found.set(key, item)
    add(item.seen, source.seen)
    add(item.alerts, alert.name)
    if (item.where.length < MAX_WHERE) add(item.where, placeOf(alert))
  }
  for (const alert of alerts) {
    take(ip('origen de la alerta'), alert.src_ip, alert)
    take(ip('destino de la alerta'), alert.dst_ip, alert)
    for (const [key, source] of Object.entries(EVIDENCE)) {
      const value = alert.evidence[key]
      for (const v of Array.isArray(value) ? value : [value]) {
        take(source, v, alert)
      }
    }
  }
  const items = [...found.values()].sort(
    (a, b) =>
      TYPES.indexOf(a.type) - TYPES.indexOf(b.type) ||
      b.alerts.length - a.alerts.length ||
      a.value.localeCompare(b.value)
  )
  return { items, rejected: rejected.size }
}
