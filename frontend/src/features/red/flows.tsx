import { useId, useState } from 'react'
import { type Network } from '@/lib/api/schemas'
import { formatBytes } from '@/lib/format'
import { Notice } from '@/components/notice'
import { ChartCard } from '@/features/analisis/chart-card'
import {
  chordLayout,
  REST,
  sankeyLayout,
  volume,
  type Arc,
  type SankeyLink,
} from './data'
import { flowTable } from './flow-table'
import { Patterns, Scroll } from './shared'
import { READOUT, SVG_CLASS, pressable, seriesColor, short } from './svg'

// Más bandas que esto en el texto no se leen; la tabla tiene todo.
const LISTED = 6

function describe(
  name: string,
  total: number,
  parts: { text: string; value: number }[]
) {
  const top = parts
    .sort((a, b) => b.value - a.value)
    .slice(0, LISTED)
    .map((p) => `${p.text} ${formatBytes(p.value)}`)
  const more =
    parts.length > LISTED ? `; y ${parts.length - LISTED} más en la tabla` : ''
  return `${name}: ${formatBytes(total)}. ${top.join('; ')}${more}.`
}

/* ------------------------------------- Sankey ---------------------------------- */

const X = [160, 380, 580]
const NODE = 12

function band({ from, to, y1, y2 }: SankeyLink) {
  const a = X[from.column] + NODE / 2
  const b = X[to.column] - NODE / 2
  const middle = (a + b) / 2
  return `M${a} ${y1 + 28}C${middle} ${y1 + 28} ${middle} ${y2 + 28} ${b} ${y2 + 28}`
}

function Sankey({ data }: { data: Network }) {
  const [selected, setSelected] = useState<string | null>(null)
  const { nodes, links } = sankeyLayout(data)
  const services = nodes.filter((n) => n.column === 1).map((n) => n.name)
  const color = (link: SankeyLink) => {
    const service = link.from.column === 1 ? link.from : link.to
    return seriesColor(service.name, services.indexOf(service.name))
  }
  const height = Math.max(...nodes.map((n) => n.y + n.height), 0) + 44
  const picked = nodes.find((n) => n.id === selected)

  return (
    <ChartCard
      title='De qué equipo a qué destino'
      help='red_sankey'
      look='¿Por qué servicios sale el tráfico de cada equipo y hacia dónde? A la izquierda quién inició, al medio el servicio y a la derecha el destino. El ancho es proporcional a los bytes de ida y vuelta. Elegí un nombre para resaltar sus bandas.'
      notProve='Una banda ancha no es una anomalía. El servicio sale del número de puerto, y las dos mitades se suman por separado: una banda no permite seguir un equipo concreto hasta un destino concreto (eso está en la tabla).'
      empty={nodes.length === 0 ? 'No hay tráfico para dibujar.' : null}
      table={flowTable(data)}
    >
      <p className='text-xs text-muted-foreground'>
        Se dibujan hasta 8 orígenes, 6 servicios y 8 destinos; lo demás se junta
        en «Otros» y lo que no llegó detallado, en «{REST}».
      </p>
      <Scroll label='Diagrama de Sankey'>
        <svg
          viewBox={`0 0 760 ${height}`}
          role='group'
          aria-label='Diagrama de Sankey: quién inició, servicio y destino'
          className={SVG_CLASS}
        >
          {['Quién inició', 'Servicio', 'Destino'].map((title, i) => (
            <text
              key={title}
              x={X[i]}
              y={14}
              textAnchor='middle'
              className='fill-muted-foreground text-xs'
            >
              {title}
            </text>
          ))}
          {links.map((link) => (
            <path
              key={`${link.from.id}>${link.to.id}`}
              d={band(link)}
              fill='none'
              stroke={color(link)}
              strokeWidth={Math.max(link.width, 1)}
              strokeOpacity={
                !selected ||
                link.from.id === selected ||
                link.to.id === selected
                  ? 0.45
                  : 0.07
              }
              className='motion-safe:transition-[stroke-opacity]'
            >
              <title>{`${link.from.name} → ${link.to.name}: ${formatBytes(link.value)}`}</title>
            </path>
          ))}
          {nodes.map((n) => (
            <g
              key={n.id}
              {...pressable(
                `${n.name}: ${formatBytes(n.value)}`,
                selected === n.id,
                () => setSelected(selected === n.id ? null : n.id)
              )}
            >
              <title>{n.name}</title>
              <rect
                x={X[n.column] - NODE / 2}
                y={n.y + 28}
                width={NODE}
                height={Math.max(n.height, 2)}
                rx={3}
                className='halo fill-foreground'
              />
              <text
                x={X[n.column] + (n.column === 0 ? -12 : 12)}
                y={n.y + 28 + n.height / 2 + 4}
                textAnchor={n.column === 0 ? 'end' : 'start'}
                paintOrder='stroke'
                strokeWidth={3}
                className='fill-current stroke-card text-xs'
              >
                {short(n.name, 22)}
              </text>
            </g>
          ))}
        </svg>
      </Scroll>
      <p role='status' className={READOUT}>
        {picked
          ? describe(
              picked.name,
              picked.value,
              links
                .filter((l) => l.from === picked || l.to === picked)
                .map((l) => ({
                  text:
                    l.from === picked
                      ? `hacia ${l.to.name}`
                      : `desde ${l.from.name}`,
                  value: l.value,
                }))
            )
          : 'Elegí un nombre del diagrama para leer sus bandas.'}
      </p>
    </ChartCard>
  )
}

/* ------------------------------------- cuerdas --------------------------------- */

const CX = 380
const CY = 240
const R = 170

const at = (angle: number, r = R) =>
  `${CX + r * Math.cos(angle)} ${CY + r * Math.sin(angle)}`

const arcTo = (from: number, to: number, r = R) =>
  `A${r} ${r} 0 ${to - from > Math.PI ? 1 : 0} 1 ${at(to, r)}`

const LINE = 14

/** Etiquetas de los arcos; las que se pisarían se corren hasta tener su renglón. */
function chordLabels(arcs: Arc[]) {
  const labels = arcs.map((a) => {
    const middle = (a.from + a.to) / 2
    return {
      x: CX + (R + 24) * Math.cos(middle),
      y: CY + (R + 24) * Math.sin(middle) + 4,
      right: Math.cos(middle) >= 0,
    }
  })
  // Por cuarto de círculo y desde el medio: arriba suben y abajo bajan.
  for (const right of [true, false]) {
    for (const way of [-1, 1]) {
      let previous = -Infinity
      for (const label of labels
        .filter((l) => l.right === right && l.y >= CY === way > 0)
        .sort((a, b) => way * (a.y - b.y))) {
        label.y = way * Math.max(way * label.y, previous + LINE)
        previous = way * label.y
      }
    }
  }
  return labels
}

function Chord({ data }: { data: Network }) {
  const id = useId()
  const [selected, setSelected] = useState<string | null>(null)
  const { arcs, ribbons } = chordLayout(data)
  const services = arcs.filter((a) => !a.host).map((a) => a.name)
  const key = (a: Arc) => `${a.host}:${a.name}`
  const picked = arcs.find((a) => key(a) === selected)
  const rest = volume(data.others)
  const labels = chordLabels(arcs)
  const top = Math.min(0, ...labels.map((l) => l.y - LINE))
  const bottom = Math.max(480, ...labels.map((l) => l.y + 8))

  return (
    <ChartCard
      title='Qué equipo usa qué servicio'
      help='red_cuerdas'
      look='¿Algún equipo usa un servicio que los demás no usan? Cada cinta une a quien inició con el servicio y su ancho es proporcional a los bytes. Los servicios tienen trama y arco grueso; los equipos, arco fino. Elegí un nombre para resaltar sus cintas.'
      notProve='Que un equipo use un servicio no dice qué programa lo hizo ni si estaba permitido. El servicio sale del número de puerto.'
      empty={
        ribbons.length === 0 ? 'No hay flujos detallados para dibujar.' : null
      }
      table={{
        head: ['Quién inició', 'Servicio', 'Bytes'],
        rows: ribbons.map((r) => [
          r.host.name,
          r.service.name,
          formatBytes(r.value),
        ]),
      }}
    >
      {rest > 0 && (
        <Notice>
          Este diagrama no incluye el resto no detallado ({formatBytes(rest)}):
          no se sabe de qué equipo ni de qué servicio es.
        </Notice>
      )}
      <Scroll label='Diagrama de cuerdas'>
        <svg
          viewBox={`0 ${top} 760 ${bottom - top}`}
          role='group'
          aria-label='Diagrama de cuerdas entre equipos y servicios'
          className={SVG_CLASS}
        >
          <Patterns id={id} names={services} />
          {ribbons.map((r) => (
            <path
              key={`${r.host.name}>${r.service.name}`}
              d={
                `M${at(r.a[0])}${arcTo(r.a[0], r.a[1])}` +
                `Q${CX} ${CY} ${at(r.b[0])}${arcTo(r.b[0], r.b[1])}` +
                `Q${CX} ${CY} ${at(r.a[0])}Z`
              }
              fill={`url(#${id}-${services.indexOf(r.service.name)})`}
              opacity={
                !picked || r.host === picked || r.service === picked
                  ? 0.55
                  : 0.08
              }
              className='motion-safe:transition-opacity'
            >
              <title>{`${r.host.name} usó ${r.service.name}: ${formatBytes(r.value)}`}</title>
            </path>
          ))}
          {arcs.map((a, i) => {
            const label = labels[i]
            return (
              <g
                key={key(a)}
                {...pressable(
                  `${a.host ? 'Equipo' : 'Servicio'} ${a.name}: ${formatBytes(a.value)}`,
                  selected === key(a),
                  () => setSelected(selected === key(a) ? null : key(a))
                )}
              >
                <title>{a.name}</title>
                <path
                  d={`M${at(a.from, R + 9)}${arcTo(a.from, a.to, R + 9)}`}
                  fill='none'
                  strokeWidth={a.host ? 6 : 14}
                  stroke={
                    a.host
                      ? 'var(--foreground)'
                      : `url(#${id}-${services.indexOf(a.name)})`
                  }
                  className='halo'
                />
                <text
                  x={label.x}
                  y={label.y}
                  textAnchor={label.right ? 'start' : 'end'}
                  className='fill-current text-xs'
                >
                  {short(a.name, 22)}
                </text>
              </g>
            )
          })}
        </svg>
      </Scroll>
      <p role='status' className={READOUT}>
        {picked
          ? describe(
              picked.name,
              picked.value,
              ribbons
                .filter((r) => r.host === picked || r.service === picked)
                .map((r) => ({
                  text: picked.host ? r.service.name : r.host.name,
                  value: r.value,
                }))
            )
          : 'Elegí un equipo o un servicio para leer sus cintas.'}
      </p>
    </ChartCard>
  )
}

export function Flows({ data }: { data: Network }) {
  return (
    <div className='space-y-4'>
      <Sankey data={data} />
      <Chord data={data} />
    </div>
  )
}
