import { useId, useState } from 'react'
import { type Lateral } from '@/lib/api/schemas'
import { formatTime } from '@/lib/format'
import { useMotion } from '@/hooks/use-motion'
import { Button } from '@/components/ui/button'
import { NodeIcon } from '@/components/node-icon'
import { iconFor } from '@/components/node-icon-data'
import { Notice } from '@/components/notice'
import { num, plural } from '@/features/analisis/format'
import { pressable, short } from '@/features/red/svg'
import { SessionLink } from './session-link'

type Edge = Lateral['edges'][number]
/** Una flecha: todo lo que un equipo le abrió a otro. */
type Arrow = { src: string; dst: string; edges: Edge[] }

// Más que esto deja de leerse; la tabla tiene siempre todo.
const MAX_NODES = 24
const MAX_ARROWS = 40
const MAX_EDGE_LABELS = 12

const W = 760
const CX = W / 2
const RX = 240
// Con pocos equipos, un dibujo alto es casi todo vacío.
const graphHeight = (nodes: number) => (nodes > 6 ? 560 : 400)
// Con pocos equipos entran círculos grandes con ícono.
const nodeRadius = (nodes: number) => (nodes > 10 ? 15 : 30)
const BEND = 28

/** Toma las aristas en orden de primera observación hasta llenar los topes. */
function bounded(edges: Edge[]) {
  const arrows = new Map<string, Arrow>()
  const nodes = new Set<string>()
  let drawn = 0
  for (const edge of edges) {
    const key = `${edge.src}>${edge.dst}`
    let arrow = arrows.get(key)
    if (!arrow) {
      const added = [edge.src, edge.dst].filter((ip) => !nodes.has(ip)).length
      if (arrows.size >= MAX_ARROWS || nodes.size + added > MAX_NODES) continue
      arrow = { src: edge.src, dst: edge.dst, edges: [] }
      arrows.set(key, arrow)
      nodes.add(edge.src).add(edge.dst)
    }
    arrow.edges.push(edge)
    drawn++
  }
  return { arrows: [...arrows.values()], nodes: [...nodes], drawn }
}

type Point = { x: number; y: number }

function ring(ips: string[], height: number) {
  return new Map(
    ips.map((ip, i) => {
      const start = ips.length === 2 ? Math.PI : -Math.PI / 2
      const angle = start + (2 * Math.PI * i) / ips.length
      const cos = Math.cos(angle)
      return [
        ip,
        {
          x: CX + RX * cos,
          y: height / 2 + (height / 2 - 66) * Math.sin(angle),
          // De él sale dónde va el nombre; con dos, debajo para que entre.
          cos: ips.length === 2 ? 0 : cos,
        },
      ] as const
    })
  )
}

const toward = (from: Point, to: Point, distance: number): Point => {
  const length = Math.hypot(to.x - from.x, to.y - from.y) || 1
  return {
    x: from.x + ((to.x - from.x) * distance) / length,
    y: from.y + ((to.y - from.y) * distance) / length,
  }
}

/** Curva de a hacia b; la de vuelta se arquea para el otro lado y no se tapan. */
function curve(a: Point, b: Point, radius: number) {
  const length = Math.hypot(b.x - a.x, b.y - a.y) || 1
  const control = {
    x: (a.x + b.x) / 2 - ((b.y - a.y) * BEND) / length,
    y: (a.y + b.y) / 2 + ((b.x - a.x) * BEND) / length,
  }
  const start = toward(a, control, radius + 3)
  const end = toward(b, control, radius + 6)
  return {
    d: `M${start.x} ${start.y} Q${control.x} ${control.y} ${end.x} ${end.y}`,
    middle: {
      x: (start.x + 2 * control.x + end.x) / 4,
      y: (start.y + 2 * control.y + end.y) / 4,
    },
  }
}

const services = (edges: Edge[]) =>
  [...new Set(edges.map((e) => e.service))].join(', ')

function Step({ arrow, number }: { arrow: Arrow; number: number }) {
  const first = arrow.edges[0]
  const total = arrow.edges.reduce((a, e) => a + e.sessions, 0)
  return (
    <section
      aria-label='Flecha elegida'
      aria-live='polite'
      className='tw-panel space-y-1 p-4 text-sm break-words'
    >
      <h3 className='font-semibold'>
        Paso {number}: {arrow.src} → {arrow.dst} ·{' '}
        {arrow.edges.map((e) => `${e.service} ${e.port}`).join(', ')}
      </h3>
      <p className='text-muted-foreground'>
        Primera conexión observada a las {formatTime(first.first_ts)}. Sesiones
        vistas: {num(total)}.{' '}
        <SessionLink
          id={first.first_session_id}
          label={`Abrir la primera sesión del paso ${number}`}
        >
          Abrir la sesión #{first.first_session_id}
        </SessionLink>
      </p>
      <p className='text-muted-foreground'>
        La cadena de flechas no demuestra que una misma persona haya saltado de
        equipo en equipo. La administración normal puede verse igual.
      </p>
    </section>
  )
}

export function LateralGraph({ edges }: { edges: Edge[] }) {
  const marker = useId()
  const { ref: motionRef, ...motion } = useMotion()
  const [chosen, setChosen] = useState('')
  const { arrows, nodes, drawn } = bounded(edges)
  const height = graphHeight(nodes.length)
  const radius = nodeRadius(nodes.length)
  const position = ring(nodes, height)
  const total = new Set(edges.flatMap((e) => [e.src, e.dst])).size
  const keyOf = (a: Arrow) => `${a.src}>${a.dst}`
  const selected = Math.max(
    0,
    arrows.findIndex((a) => keyOf(a) === chosen)
  )

  return (
    <div className='space-y-2'>
      {drawn < edges.length && (
        <Notice>
          El grafo completo sería demasiado denso para leerse: dibuja{' '}
          {num(drawn)} de {num(edges.length)} conexiones y {num(nodes.length)}{' '}
          de {num(total)} equipos, empezando por las primeras observadas. La
          tabla lista las {num(edges.length)}.
        </Notice>
      )}
      {/* En pantallas angostas se desplaza acá adentro, sin achicar las letras. */}
      <div
        role='region'
        aria-label='Grafo, desplazable'
        tabIndex={0}
        className='tw-panel overflow-x-auto focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-hidden'
      >
        <svg
          ref={motionRef}
          viewBox={`0 0 ${W} ${height}`}
          role='group'
          aria-label={`Grafo dirigido: ${plural(nodes.length, 'equipo', 'equipos')} y ${plural(arrows.length, 'flecha', 'flechas')}`}
          className='mx-auto h-auto w-full max-w-4xl min-w-[36rem] text-foreground'
        >
          <defs>
            {['stroke', 'on'].map((kind) => (
              <marker
                key={kind}
                id={`${marker}-${kind}`}
                viewBox='0 0 10 10'
                refX='8'
                refY='5'
                markerWidth='13'
                markerHeight='13'
                markerUnits='userSpaceOnUse'
                orient='auto'
              >
                <path
                  d='M0 0L10 5L0 10z'
                  className={kind === 'on' ? 'fill-primary' : 'fill-flow-plain'}
                />
              </marker>
            ))}
          </defs>
          {arrows.map((arrow, i) => {
            const { d, middle } = curve(
              position.get(arrow.src)!,
              position.get(arrow.dst)!,
              radius
            )
            const on = i === selected
            const press = () => setChosen(keyOf(arrow))
            return (
              <g
                key={keyOf(arrow)}
                data-edge
                {...pressable(
                  `Paso ${i + 1}: ${arrow.src} hacia ${arrow.dst}, ${services(arrow.edges)}`,
                  on,
                  press
                )}
              >
                <title>
                  {`${arrow.src} → ${arrow.dst}: ${arrow.edges.map((e) => `${e.service} (puerto ${e.port})`).join(', ')}`}
                </title>
                {/* Franja invisible: la flecha es fina para acertarle. */}
                <path d={d} fill='none' stroke='transparent' strokeWidth={22} />
                <path
                  d={d}
                  fill='none'
                  strokeWidth={on ? 4 : 2}
                  strokeDasharray='10 8'
                  markerEnd={`url(#${marker}-${on ? 'on' : 'stroke'})`}
                  className={on ? 'stroke-primary' : 'stroke-flow-plain'}
                >
                  {motion.allowed && (
                    <animate
                      attributeName='stroke-dashoffset'
                      from='18'
                      to='0'
                      dur='0.9s'
                      repeatCount='indefinite'
                    />
                  )}
                </path>
                {arrows.length <= MAX_EDGE_LABELS && (
                  <text
                    x={middle.x}
                    y={middle.y - 20}
                    textAnchor='middle'
                    strokeWidth={4}
                    paintOrder='stroke'
                    className='fill-current stroke-card text-[13px] font-semibold'
                  >
                    {services(arrow.edges)}
                  </text>
                )}
                <circle
                  cx={middle.x}
                  cy={middle.y}
                  r={13}
                  strokeWidth={2}
                  className={`halo fill-card ${on ? 'stroke-primary' : 'stroke-flow-plain'}`}
                />
                <text
                  x={middle.x}
                  y={middle.y + 4}
                  textAnchor='middle'
                  className='fill-current text-[12px] font-bold'
                >
                  {i + 1}
                </text>
              </g>
            )
          })}
          {nodes.map((ip) => {
            const { x, y, cos } = position.get(ip)!
            const side = Math.abs(cos) < 0.2 ? 0 : Math.sign(cos)
            const served = edges.filter((e) => e.dst === ip)
            return (
              <g key={ip} data-node>
                <circle
                  cx={x}
                  cy={y}
                  r={radius}
                  strokeWidth={1.5}
                  className='fill-card stroke-primary'
                />
                <NodeIcon
                  kind={iconFor(served.map((e) => e.service))}
                  x={x}
                  y={y}
                  size={radius * 1.1}
                />
                <text
                  x={x + side * (radius + 8)}
                  y={
                    side === 0
                      ? y + (y < height / 2 - 1 ? -radius - 10 : radius + 20)
                      : y + 4
                  }
                  textAnchor={
                    side === 0 ? 'middle' : side > 0 ? 'start' : 'end'
                  }
                  className='fill-current font-mono text-[13px] font-semibold'
                >
                  {short(ip)}
                  <title>{ip}</title>
                </text>
              </g>
            )
          })}
        </svg>
      </div>
      <div className='flex flex-wrap items-center justify-between gap-2'>
        <p className='text-xs text-muted-foreground'>
          Cada flecha va del equipo que inició la conexión hacia el que la
          recibió; el número es el orden de su primera observación. El ícono
          sale del servicio que se le pidió a cada equipo: no identifica qué
          aparato es.
          {arrows.length <= MAX_EDGE_LABELS
            ? ' El texto sobre la flecha es el servicio.'
            : ' Con tantas flechas no se escribe el servicio: está en la tabla, en el detalle o usando el filtro.'}
        </p>
        {motion.allowed && arrows.length > 0 && (
          <Button variant='outline' size='sm' onClick={motion.toggle}>
            {motion.running ? 'Frenar las líneas' : 'Mover las líneas'}
          </Button>
        )}
      </div>
      {arrows.length > 0 && (
        <Step arrow={arrows[selected]} number={selected + 1} />
      )}
    </div>
  )
}
