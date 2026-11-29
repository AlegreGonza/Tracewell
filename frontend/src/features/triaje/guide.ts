// Qué hacer y qué no prueba cada señal del triaje, y el filtro de la conversación.
import { type Alert, type Triage } from '@/lib/api/schemas'
import { isIp } from '@/features/indicadores/derived'

type Item = Triage['items'][number]

const MAX_STEPS = 6

const BY_SIGNAL: Readonly<
  Record<string, { steps: string[]; notProve: string }>
> = {
  ioc: {
    steps: ['Comprobar de dónde salió el indicador y de qué fecha es.'],
    notProve:
      'Que el destino siga siendo malicioso: las listas de indicadores envejecen y hay direcciones compartidas.',
  },
  external_upload: {
    steps: [
      'Identificar qué programa del equipo interno abrió la conexión.',
      'Confirmar si esa transferencia estaba prevista.',
    ],
    notProve:
      'Que sea un robo de datos: una copia de seguridad se ve parecida.',
  },
  remote_access_external: {
    steps: [
      'Revisar el registro de inicios de sesión del servidor.',
      'Confirmar si ese acceso estaba autorizado.',
    ],
    notProve: 'Que alguien haya logrado iniciar sesión.',
  },
}

const ALERT_NOT_PROVE =
  'Que haya un ataque: la conversación coincide con una alerta por equipos, protocolo, puerto y momento.'

/** Pasos de las alertas que suman (por nombre de regla) y de las demás señales. */
export function nextSteps(item: Item, alerts: readonly Alert[]) {
  const steps = item.parts.flatMap((part) => {
    if (BY_SIGNAL[part.key]) return BY_SIGNAL[part.key].steps
    const alert = alerts.find((a) => part.label.endsWith(`: ${a.name}`))
    return alert?.guide?.investigation_steps ?? []
  })
  const unique = [...new Set(steps)].slice(0, MAX_STEPS)
  return unique.length > 0
    ? unique
    : [
        'Abrir la sesión y revisar sus paquetes.',
        'Averiguar quién es cada extremo y si esa conversación era esperada.',
      ]
}

export const notProven = (item: Item) => [
  ...new Set(
    item.parts.map((p) => BY_SIGNAL[p.key]?.notProve ?? ALERT_NOT_PROVE)
  ),
]

const isPort = (p: unknown): p is number =>
  Number.isInteger(p) && (p as number) >= 0 && (p as number) <= 65535

const PORTS: Readonly<Record<string, string>> = { TCP: 'tcp', UDP: 'udp' }
const BARE: Readonly<Record<string, string>> = {
  ICMP: 'icmp',
  ICMPv6: 'icmpv6',
}

/** Solo con IP y puertos válidos: la captura es hostil. null = no se arma. */
export function conversationFilter(item: Item) {
  const ips = [...new Set([item.src_ip, item.dst_ip])]
  if (!ips.every(isIp)) return null
  const parts = ips.map(
    (ip) => `${ip.includes(':') ? 'ipv6' : 'ip'}.addr==${ip}`
  )
  const protocol = PORTS[item.protocol]
  if (protocol) {
    const ports = [...new Set([item.src_port, item.dst_port])].filter(isPort)
    parts.push(
      ...(ports.length
        ? ports.map((p) => `${protocol}.port==${p}`)
        : [protocol])
    )
  } else if (BARE[item.protocol]) {
    parts.push(BARE[item.protocol])
  }
  return parts.join(' && ')
}
