// El dibujo del mapa vivo: tarjetas por equipo, líneas y luces (SVG propio).
import { formatBytes } from '@/lib/format'
import { NodeIcon } from '@/components/node-icon'
import { iconFor } from '@/components/node-icon-data'
import {
  hasAlert,
  hostTotals,
  type mapLayout,
  servedBy,
  volume,
  type Edge,
  type Flow,
  type Host,
} from './data'
import { DURATION, particles } from './particles'
import { Scroll } from './shared'
import { pressable, short } from './svg'

const W = 1100
const MARGIN = 24
const CARD_H = 56
const HEAD = 52

type Place = { x: number; y: number; w: number; internal: boolean }

/** Internos a la izquierda; con muchos destinos, dos columnas intercaladas. */
function placeNodes(nodes: Host[]) {
  const [inside, outside] = [true, false].map((internal) =>
    nodes.filter((n) => n.internal === internal)
  )
  const zigzag = outside.length > 5
  const step = zigzag ? 66 : 84
  const height =
    Math.max(inside.length * 84, outside.length * step, 420) + HEAD + 16
  const room = height - HEAD - 16
  const places = new Map<string, Place>()
  inside.forEach((n, i) =>
    places.set(n.ip, {
      x: MARGIN,
      y: HEAD + ((i + 0.5) * room) / inside.length,
      w: 236,
      internal: true,
    })
  )
  outside.forEach((n, i) =>
    places.set(n.ip, {
      x: zigzag ? (i % 2 ? 866 : 642) : 840,
      y: HEAD + ((i + 0.5) * room) / outside.length,
      w: zigzag ? 210 : 236,
      internal: false,
    })
  )
  return { places, height }
}

/** Entre un interno y un externo pasa por el centro; del mismo lado, un arco. */
function edgePath(a: Place, b: Place, center: { x: number; y: number }) {
  const side = (p: Place) => (p.internal ? p.x + p.w : p.x)
  const [x1, x2] = [side(a), side(b)]
  if (a.internal === b.internal) {
    const bulge = x1 + (a.internal ? 120 : -120)
    return `M${x1} ${a.y}C${bulge} ${a.y} ${bulge} ${b.y} ${x2} ${b.y}`
  }
  const { x, y } = center
  return (
    `M${x1} ${a.y}C${(x1 + x) / 2} ${a.y} ${(x1 + x) / 2} ${y} ${x} ${y}` +
    `C${(x2 + x) / 2} ${y} ${(x2 + x) / 2} ${b.y} ${x2} ${b.y}`
  )
}

const color = (alert: boolean, encrypted: boolean) =>
  alert ? 'var(--sev-high)' : encrypted ? 'var(--chart-1)' : 'var(--flow-plain)'

function role(served: string[]) {
  if (served.length === 0) return 'Solo inició'
  return served.length === 1
    ? `Destino ${served[0]}`
    : `Destino: ${served.length} servicios`
}

type DrawingProps = {
  layout: ReturnType<typeof mapLayout>
  flows: Flow[]
  visible: Flow[]
  bin: number | null
  selected: string | null
  onSelect: (ip: string | null) => void
  svgRef: React.Ref<SVGSVGElement>
  /** Luces (apagadas con movimiento reducido). */
  lights: boolean
  moving: boolean
}

export function MapDrawing({
  layout,
  flows,
  visible,
  bin,
  selected,
  onSelect,
  svgRef,
  lights,
  moving,
}: DrawingProps) {
  const { nodes, edges } = layout
  const { places, height } = placeNodes(nodes)
  const center = { x: 450, y: (height + HEAD) / 2 }
  const active = new Set(hostTotals(visible).map((h) => h.ip))
  const key = (f: Flow) => JSON.stringify([f.client, f.server])
  const pairs = new Set(visible.map(key))
  const alertedPairs = new Set(visible.filter(hasAlert).map(key))
  const alertedHosts = new Set(
    visible.filter(hasAlert).flatMap((f) => [f.client, f.server])
  )
  const shown = bin === null ? edges : edges.filter((e) => pairs.has(e.key))
  const max = Math.max(1, ...edges.map((e) => e.bytes))
  const touches = (e: Edge) => !selected || e.a === selected || e.b === selected
  const lines = shown.map((e) => {
    const alert = bin === null ? e.alert : alertedPairs.has(e.key)
    return {
      edge: e,
      alert,
      d: edgePath(places.get(e.a)!, places.get(e.b)!, center),
      color: color(alert, e.encrypted),
    }
  })
  const lineOf = new Map(lines.map((l) => [l.edge.key, l]))
  const dots = lights ? particles(shown.filter(touches)) : []

  return (
    <Scroll label='Mapa'>
      <svg
        ref={svgRef}
        data-map
        viewBox={`0 0 ${W} ${height}`}
        role='group'
        aria-label='Mapa de conversaciones: equipos internos a la izquierda y no internos a la derecha'
        className='tw-dots mx-auto block h-auto w-full max-w-6xl min-w-[48rem] text-foreground'
      >
        <rect
          x={8}
          y={8}
          width={center.x - 74}
          height={height - 16}
          rx={24}
          className='fill-primary/5 stroke-primary/25'
        />
        <text
          x={MARGIN}
          y={34}
          className='fill-muted-foreground text-[13px] tracking-[0.18em]'
        >
          Equipos internos
        </text>
        <text
          x={W - MARGIN}
          y={34}
          textAnchor='end'
          className='fill-muted-foreground text-[13px] tracking-[0.18em]'
        >
          No internos
        </text>
        {lines.map(({ edge: e, alert, d, color: stroke }) => {
          const width = 1.5 + 6 * Math.sqrt(e.bytes / max)
          return (
            <g
              key={e.key}
              opacity={touches(e) ? 1 : 0.12}
              className='motion-safe:transition-opacity'
            >
              <path
                d={d}
                fill='none'
                stroke={stroke}
                strokeWidth={width + 7}
                strokeLinecap='round'
                opacity={alert ? 0.18 : 0.07}
              />
              <path
                data-edge
                d={d}
                fill='none'
                stroke={stroke}
                strokeWidth={width}
                strokeDasharray={!alert && !e.encrypted ? '9 5' : undefined}
                opacity={alert ? 0.95 : 0.65}
              >
                <title>{`${e.a} → ${e.b}: ${formatBytes(e.bytes)}${alert ? ' (con alerta)' : ''}`}</title>
              </path>
            </g>
          )
        })}
        <g aria-hidden='true'>
          {dots.map((dot) => {
            const line = lineOf.get(dot.edge)!
            return (
              <g key={dot.id} data-particle={dot.reply ? 'respuesta' : 'envio'}>
                {dot.reply ? (
                  <rect
                    x={-3.5}
                    y={-3.5}
                    width={7}
                    height={7}
                    transform='rotate(45)'
                    fill='var(--card)'
                    stroke={line.color}
                    strokeWidth={2}
                  />
                ) : (
                  <>
                    <circle r={7} className='fill-foreground/20' />
                    <circle r={3} className='fill-foreground' />
                  </>
                )}
                <animateMotion
                  dur={`${DURATION}s`}
                  begin={`-${dot.offset.toFixed(2)}s`}
                  repeatCount='indefinite'
                  calcMode='linear'
                  keyPoints={dot.reply ? '1;0' : '0;1'}
                  keyTimes='0;1'
                  path={line.d}
                />
              </g>
            )
          })}
        </g>
        <g aria-hidden='true' className='text-primary'>
          <circle
            cx={center.x}
            cy={center.y}
            r={60}
            fill='none'
            className='stroke-primary/20'
          />
          <circle
            cx={center.x}
            cy={center.y}
            r={40}
            strokeWidth={1.5}
            className='tw-glow fill-card stroke-primary'
          />
          <NodeIcon kind='red' x={center.x} y={center.y} size={36} />
        </g>
        <text
          x={center.x}
          y={height - 20}
          textAnchor='middle'
          className='fill-muted-foreground text-[13px]'
        >
          El punto central solo ordena el dibujo
        </text>
        {nodes.map((n) => {
          const p = places.get(n.ip)!
          const present = active.has(n.ip)
          const alert = bin === null ? n.alert : alertedHosts.has(n.ip)
          const served = servedBy(flows, n.ip)
          const top = p.y - CARD_H / 2
          return (
            <g
              key={n.ip}
              {...pressable(
                `${n.ip}, equipo ${n.internal ? 'interno' : 'no interno'}, ${role(served)}, ${formatBytes(volume(n))}${n.alert ? ', con alerta' : ''}`,
                selected === n.ip,
                () => onSelect(selected === n.ip ? null : n.ip)
              )}
              opacity={present ? 1 : 0.35}
            >
              <title>{`${n.ip}: ${role(served)}; ${formatBytes(volume(n))} en toda la captura`}</title>
              <rect
                x={p.x}
                y={top}
                width={p.w}
                height={CARD_H}
                rx={14}
                strokeWidth={selected === n.ip ? 3 : 1.5}
                className={`halo fill-card ${
                  selected === n.ip
                    ? 'stroke-primary'
                    : alert
                      ? 'tw-glow-alert stroke-sev-high'
                      : 'stroke-border'
                }`}
              />
              <rect
                x={p.x + 9}
                y={p.y - 18}
                width={36}
                height={36}
                rx={10}
                className='fill-primary/15'
              />
              <NodeIcon kind={iconFor(served)} x={p.x + 27} y={p.y} />
              <text
                x={p.x + 54}
                y={p.y - 3}
                className='fill-current font-mono text-[14px] font-semibold'
              >
                {short(n.ip, p.w > 220 ? 21 : 17)}
              </text>
              <text
                x={p.x + 54}
                y={p.y + 15}
                className='fill-muted-foreground text-[12px]'
              >
                {role(served)}
              </text>
              {alert && (
                <g aria-hidden='true'>
                  {moving && (
                    <circle
                      cx={p.x + p.w - 4}
                      cy={top + 4}
                      r={8}
                      className='origin-center fill-sev-high [transform-box:fill-box] motion-safe:animate-ping'
                    />
                  )}
                  <circle
                    cx={p.x + p.w - 4}
                    cy={top + 4}
                    r={9}
                    className='fill-sev-high'
                  />
                  <text
                    x={p.x + p.w - 4}
                    y={top + 8}
                    textAnchor='middle'
                    className='fill-card text-xs font-bold'
                  >
                    !
                  </text>
                </g>
              )}
            </g>
          )
        })}
      </svg>
    </Scroll>
  )
}
