import { type Network } from '@/lib/api/schemas'
import { formatBytes, severityLabel } from '@/lib/format'
import { num } from '@/features/analisis/format'
import { SessionsLink } from '@/features/analisis/sessions-link'
import { hasAlert, REST, volume, type Flow } from './data'

const alertText = (f: Flow) =>
  hasAlert(f)
    ? [f.severity && severityLabel(f.severity), f.alerts.join('; ')]
        .filter(Boolean)
        .join(': ')
    : '—'

/** Todos los flujos recibidos y, si hay, la fila del resto. */
export function flowTable({ flows, others }: Network) {
  const rows = flows.map((f) => [
    <SessionsLink name={f.client} ip={f.client} />,
    f.server,
    f.port === null
      ? `${f.service} (${f.protocol})`
      : `${f.service} (${f.protocol} ${f.port})`,
    formatBytes(f.sent),
    formatBytes(f.received),
    num(f.sessions),
    alertText(f),
  ])
  return {
    head: [
      'Quién inició',
      'Destino',
      'Servicio',
      'Enviado',
      'Recibido',
      'Sesiones',
      'Alertas',
    ],
    rows:
      others.flows > 0 || volume(others) > 0
        ? [
            ...rows,
            [
              `${REST}: ${num(others.flows)} flujos`,
              '—',
              '—',
              formatBytes(others.sent),
              formatBytes(others.received),
              num(others.sessions),
              'Sin detalle',
            ],
          ]
        : rows,
  }
}
