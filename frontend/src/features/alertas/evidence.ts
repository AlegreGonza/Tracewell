// La evidencia de una alerta en frases cortas. Viene de tráfico hostil: se valida el tipo.
import { type Alert } from '@/lib/api/schemas'
import { formatBytes } from '@/lib/format'
import { num } from '@/features/analisis/format'

const MAX_TEXT = 120
const MAX_ITEMS = 10

const seconds = (n: number) => `${num(n)} s`

const NUMBERS: ReadonlyArray<
  readonly [string, string, ((n: number) => string)?]
> = [
  ['distinct_ports', 'Puertos distintos contados'],
  ['distinct_hosts', 'Equipos distintos contados'],
  ['distinct_sources', 'Direcciones de origen distintas'],
  ['attempts', 'Intentos de conexión contados'],
  ['syn_packets', 'Pedidos de conexión (SYN) contados'],
  ['events', 'Eventos contados'],
  ['nxdomain_count', 'Respuestas «ese nombre no existe»'],
  ['random_looking', 'Nombres de aspecto aleatorio'],
  ['bytes_sent', 'Enviado por el origen', formatBytes],
  ['bytes_received', 'Recibido por el origen', formatBytes],
  ['ratio', 'Veces más enviado que recibido'],
  ['mean_interval_seconds', 'Espera media entre conexiones', seconds],
  ['jitter', 'Variación del ritmo (jitter)'],
  ['echo_packets', 'Paquetes de ping contados'],
  ['large_packets', 'Paquetes de ping grandes'],
  ['payload_bytes', 'Datos dentro de los pings', formatBytes],
  ['window_seconds', 'Ventana de tiempo', seconds],
  ['threshold', 'Umbral de la regla'],
  ['destination_port', 'Puerto de destino', String],
  ['port', 'Puerto', String],
]

const TEXTS = [
  ['service', 'Servicio (según el puerto)'],
  ['username', 'Usuario visto en claro'],
  ['query', 'Nombre consultado'],
  ['first_query', 'Primer nombre consultado'],
  ['resolver', 'Servidor DNS'],
  ['sni', 'Nombre pedido por TLS (SNI)'],
  ['ja4', 'Huella JA4'],
  ['label', 'Etiqueta de la lista de huellas'],
  ['subject', 'Certificado: a nombre de'],
  ['issuer', 'Certificado: emitido por'],
  ['user_agent', 'User-Agent'],
  ['method', 'Método HTTP'],
  ['host', 'Host HTTP'],
  ['path', 'Ruta HTTP'],
] as const

const LISTS = [
  ['sample_ports', 'Puertos de muestra'],
  ['sample_hosts', 'Equipos de muestra'],
  ['sample_domains', 'Nombres de muestra'],
  ['reasons', 'Motivos'],
] as const

const clip = (s: string) =>
  s.length > MAX_TEXT ? `${s.slice(0, MAX_TEXT)}…` : s

const isScalar = (v: unknown): v is string | number =>
  typeof v === 'string' || Number.isFinite(v)

export function evidenceFacts(evidence: Alert['evidence']): string[] {
  const facts: string[] = []
  for (const [key, label, format = num] of NUMBERS) {
    const v = evidence[key]
    if (typeof v === 'number' && Number.isFinite(v)) {
      facts.push(`${label}: ${format(v)}`)
    }
  }
  for (const [key, label] of TEXTS) {
    const v = evidence[key]
    if (typeof v === 'string' && v) facts.push(`${label}: ${clip(v)}`)
  }
  for (const [key, label] of LISTS) {
    const v = evidence[key]
    if (!Array.isArray(v)) continue
    const items = v.filter(isScalar)
    if (items.length === 0) continue
    const shown = items.slice(0, MAX_ITEMS).map((i) => clip(String(i)))
    const rest = items.length - shown.length
    facts.push(
      `${label}: ${shown.join(', ')}${rest > 0 ? ` y ${rest} más` : ''}`
    )
  }
  return facts
}
