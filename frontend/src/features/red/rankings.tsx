import { type Network } from '@/lib/api/schemas'
import { formatBytes } from '@/lib/format'
import { Notice } from '@/components/notice'
import { BarList } from '@/features/analisis/bar-list'
import { ChartCard } from '@/features/analisis/chart-card'
import { num, plural } from '@/features/analisis/format'
import { SessionsLink } from '@/features/analisis/sessions-link'
import { hostTotals, REST, treeColumns, volume } from './data'
import { Scroll } from './shared'
import { SVG_CLASS, seriesColor, short } from './svg'

const TOP = 15

function Talkers({ data }: { data: Network }) {
  const hosts = hostTotals(data.flows)
  const shown = hosts.slice(0, TOP)
  return (
    <ChartCard
      title='Quién más habla'
      help='red_rankings'
      look={`¿Qué equipos movieron más datos? Barra lisa: lo que envió ese equipo. Barra rayada: lo que recibió. Se muestran hasta ${TOP}; la IP abre sus sesiones.`}
      notProve='Hablar mucho no vuelve sospechoso a un equipo: servidores y copias de seguridad suelen encabezar. Cada conversación cuenta en sus dos extremos, así que estas cifras no se suman entre sí. Solo salen de los flujos detallados: el resto podría cambiar el orden.'
      empty={hosts.length === 0 ? 'No hay flujos para ordenar.' : null}
      table={{
        head: ['Equipo', 'Red', 'Enviado', 'Recibido', 'Flujos'],
        rows: shown.map((h) => [
          h.ip,
          h.internal ? 'Interno' : 'No interno',
          formatBytes(h.sent),
          formatBytes(h.received),
          num(h.flows),
        ]),
      }}
    >
      {hosts.length > TOP && (
        <p className='text-xs text-muted-foreground'>
          Quedan fuera de la lista {num(hosts.length - TOP)} equipos con menos
          tráfico.
        </p>
      )}
      <BarList
        items={shown.map((h) => ({
          key: h.ip,
          label: <SessionsLink name={h.ip} ip={h.ip} />,
          detail: `${h.internal ? 'Interno' : 'No interno'}${h.alert ? ' · ! con alerta' : ''}`,
          bars: [
            { text: `Enviado: ${formatBytes(h.sent)}`, value: h.sent },
            {
              text: `Recibido: ${formatBytes(h.received)}`,
              value: h.received,
              striped: true,
            },
          ],
        }))}
      />
    </ChartCard>
  )
}

const W = 760
const H = 380
const HEAD = 22

function Treemap({ data }: { data: Network }) {
  const columns = treeColumns(data)
  const total = columns.reduce((a, c) => a + c.value, 0)
  const widths = columns.map((c) => (c.value / Math.max(total, 1)) * W)
  const lefts = widths.map((_, i) =>
    widths.slice(0, i).reduce((a, b) => a + b, 0)
  )
  const rest = volume(data.others)
  return (
    <ChartCard
      title='Datos por equipo y destino'
      help='red_rankings'
      look='¿Cuánto del total ocupa cada par? Cada columna es quien inició las conversaciones y cada bloque, un destino: el área es proporcional a los bytes de ida y vuelta. Un bloque con «!» y borde de guiones tiene alerta. Los bloques chicos no llevan texto: están en la tabla.'
      notProve='El tamaño no dice si el tráfico era esperado. Se agrupa por equipo porque la captura no trae departamentos ni VLAN.'
      empty={total === 0 ? 'No hay tráfico para repartir.' : null}
      table={{
        head: ['Quién inició', 'Destino', 'Bytes', 'Alerta'],
        rows: columns.flatMap((c) =>
          c.cells.map((cell) => [
            c.name,
            cell.name,
            formatBytes(cell.value),
            cell.alert ? 'Sí' : cell.name === REST ? 'Sin detalle' : 'No',
          ])
        ),
      }}
    >
      {rest > 0 && (
        <Notice>
          La columna «{REST}» son {plural(data.others.flows, 'flujo', 'flujos')}{' '}
          ({formatBytes(rest)}) que no llegaron con equipo ni destino.
        </Notice>
      )}
      <Scroll label='Mapa de árbol'>
        <svg
          viewBox={`0 0 ${W} ${H}`}
          role='img'
          aria-label={`Mapa de árbol de ${formatBytes(total)}; el detalle está en la tabla`}
          className={SVG_CLASS}
        >
          {columns.map((column, i) => {
            const width = widths[i]
            let y = HEAD
            return (
              <g key={column.name}>
                {width >= 70 && (
                  <text
                    x={lefts[i] + 4}
                    y={14}
                    className='fill-current font-mono text-xs font-semibold'
                  >
                    {short(column.name, Math.floor(width / 8))}
                  </text>
                )}
                {column.cells.map((cell) => {
                  const height = (cell.value / column.value) * (H - HEAD)
                  const top = y
                  y += height
                  return (
                    <g key={cell.name}>
                      <title>{`${column.name} → ${cell.name}: ${formatBytes(cell.value)}`}</title>
                      <rect
                        x={lefts[i] + 1}
                        y={top + 1}
                        width={Math.max(width - 2, 0.5)}
                        height={Math.max(height - 2, 0.5)}
                        rx={4}
                        fill={seriesColor(column.name, i)}
                        fillOpacity={0.38}
                        strokeWidth={cell.alert ? 2.5 : 1}
                        strokeDasharray={cell.alert ? '6 3' : undefined}
                        stroke={
                          cell.alert
                            ? 'var(--sev-high)'
                            : seriesColor(column.name, i)
                        }
                      />
                      {width >= 100 && height >= 40 && (
                        <>
                          <text
                            x={lefts[i] + 8}
                            y={top + 18}
                            className='fill-current text-xs'
                          >
                            {cell.alert ? '! ' : ''}
                            {short(cell.name, Math.floor(width / 8))}
                          </text>
                          <text
                            x={lefts[i] + 8}
                            y={top + 33}
                            className='fill-current text-[11px]'
                          >
                            {short(
                              [cell.service, formatBytes(cell.value)]
                                .filter(Boolean)
                                .join(' · '),
                              Math.floor(width / 7)
                            )}
                          </text>
                        </>
                      )}
                    </g>
                  )
                })}
              </g>
            )
          })}
        </svg>
      </Scroll>
    </ChartCard>
  )
}

export function Rankings({ data }: { data: Network }) {
  return (
    <div className='space-y-4'>
      <Talkers data={data} />
      <Treemap data={data} />
    </div>
  )
}
