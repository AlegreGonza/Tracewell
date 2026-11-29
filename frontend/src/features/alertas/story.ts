// La historia de una alerta: solo con lo que traen la alerta y sus sesiones.
import { type Alert, type Session } from '@/lib/api/schemas'
import { formatBytes, formatEndpoint, formatTime } from '@/lib/format'
import { num, plural, sessionCount } from '@/features/analisis/format'
import { evidenceFacts } from './evidence'

const SCAN =
  'Que se haya aprovechado algún servicio ni que haya mala intención: un inventario autorizado se ve igual.'
const AGENT =
  'Que detrás haya un atacante: el User-Agent lo escribe el propio programa y se puede falsificar.'

const NOT_PROVE: Readonly<Record<string, string>> = {
  port_scan: SCAN,
  host_sweep: SCAN,
  brute_force_remote:
    'Que alguien haya logrado iniciar sesión, ni que cada conexión fuera un intento de contraseña.',
  ftp_cleartext: 'Que un tercero haya capturado o usado esas credenciales.',
  large_upload: 'Que sea un robo de datos: una copia de seguridad se ve igual.',
  beaconing:
    'Que haya un servidor de control: las actualizaciones y el monitoreo también son regulares.',
  syn_flood: 'Que el servicio haya dejado de responder, ni quién está detrás.',
  dns_suspicious:
    'Que haya un túnel por DNS: algunos servicios legítimos usan nombres largos.',
  dns_unusual_resolver: 'Que ese servidor DNS sea malicioso.',
  dga_nxdomain: 'Que haya malware: un programa mal configurado también falla.',
  icmp_tunnel: 'Que se estén sacando datos dentro de los pings.',
  malicious_ja4:
    'Que el programa sea malware: programas distintos pueden compartir huella.',
  tls_certificate: 'Que el servidor sea malicioso.',
  user_agent_scanner: AGENT,
  user_agent_script: AGENT,
  suspicious_ports: 'Qué programa o servicio había detrás de ese puerto.',
  smb_rpc_lateral:
    'Que alguien se esté moviendo entre equipos: la administración normal se ve igual.',
}

const GENERIC =
  'Que haya un ataque: el tráfico solo coincidió con las condiciones de la regla.'

export type Related = {
  items: readonly Session[]
  /** Sesiones del origen que no se revisaron por el tope de la consulta. */
  unchecked: number
}

export type StoryStep = {
  title: string
  happened: string
  seenTitle: string
  seen: string[]
  notProve: string
}

const IN_CAPTURE = 'Qué se ve en la captura'

function conversations(alert: Alert, related?: Related | 'error') {
  if (!alert.src_ip) {
    return { happened: 'La alerta no trae una IP de origen.', seen: [] }
  }
  if (related === 'error') {
    return { happened: 'No se pudieron cargar las sesiones.', seen: [] }
  }
  if (!related) {
    return { happened: 'Todavía no hay datos de las sesiones.', seen: [] }
  }
  const { items, unchecked } = related
  const partial =
    unchecked > 0
      ? ` Quedaron ${num(unchecked)} sesiones del origen sin revisar: puede haber más.`
      : ''
  if (items.length === 0) {
    return {
      happened: `No se encontraron sesiones entre estas direcciones.${partial}`,
      seen: [],
    }
  }
  let packets = 0
  let bytes = 0
  let first = Infinity
  let last = -Infinity
  for (const s of items) {
    packets += s.packets
    bytes += s.bytes
    first = Math.min(first, s.first_ts)
    last = Math.max(last, s.last_ts)
  }
  return {
    happened: `Entre estas direcciones se encontraron ${sessionCount(items.length)}.${partial}`,
    seen: [
      `${plural(packets, 'paquete', 'paquetes')} y ${formatBytes(bytes)}`,
      `Desde ${formatTime(first)} hasta ${formatTime(last)}`,
    ],
  }
}

export function buildStory(
  alert: Alert,
  related?: Related | 'error'
): StoryStep[] {
  const sources = alert.evidence.distinct_sources
  const many =
    typeof sources === 'number' && sources > 1
      ? ` Hubo ${num(sources)} direcciones de origen distintas: la que se muestra es solo una.`
      : ''
  const guide = alert.guide
  return [
    {
      title: 'Quiénes aparecen',
      happened: `La alerta señala a ${formatEndpoint(alert.src_ip)} como origen y a ${formatEndpoint(alert.dst_ip)} como destino.${many}`,
      seenTitle: IN_CAPTURE,
      seen: [`Hora que registra la alerta: ${formatTime(alert.first_ts)}`],
      notProve:
        'Quién usaba esos equipos ni qué programa generó el tráfico. Una IP puede estar falsificada o compartida entre varios equipos.',
    },
    {
      title: 'Qué contó la regla',
      happened: `Se disparó la regla «${alert.name}».`,
      seenTitle: IN_CAPTURE,
      seen: evidenceFacts(alert.evidence),
      notProve: NOT_PROVE[alert.rule_id] ?? GENERIC,
    },
    {
      title: 'Las conversaciones',
      seenTitle: IN_CAPTURE,
      ...conversations(alert, related),
      notProve:
        'Que todas hayan intervenido en la alerta: se eligen solo por las direcciones.',
    },
    {
      title: 'Qué falta confirmar',
      happened: 'La alerta no cierra el caso: falta revisarla.',
      seenTitle: 'Qué revisar',
      seen: guide?.investigation_steps.length
        ? guide.investigation_steps
        : ['Revisar la evidencia completa y las sesiones relacionadas.'],
      notProve: guide?.false_positives.length
        ? `Que sea un incidente. Posible falso positivo: ${guide.false_positives[0]}`
        : 'Que sea un incidente: puede ser un falso positivo.',
    },
  ]
}
