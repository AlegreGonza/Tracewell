import { useState } from 'react'
import { Link } from '@tanstack/react-router'
import { useAnalytics } from '@/lib/api/queries'
import { type Network } from '@/lib/api/schemas'
import { formatBytes, formatDuration, formatEndpoint } from '@/lib/format'
import { Notice } from '@/components/notice'
import { QueryBoundary } from '@/components/query-boundary'
import { CardSkeleton } from '@/components/skeletons'
import { ChartCard } from '@/features/analisis/chart-card'
import { num } from '@/features/analisis/format'
import { moveBetweenLinks } from '@/features/analisis/roving'
import { LINK } from '@/features/analisis/styles'
import { HeatmapChart } from '@/features/analisis/time-charts'
import { Scroll } from './shared'
import { READOUT, SVG_CLASS, short } from './svg'

const W = 760
const H = 340
const LEFT = 76
const RIGHT = 740
const TOP = 16
const BOTTOM = 296
const TICKS = [0, 1 / 3, 2 / 3, 1]
const TABLE_ROWS = 100
const MAX_LABELS = 5

type PointData = Network['points'][number]

const describe = (p: PointData) =>
  `Sesión ${p.session_id}, ${p.client} → ${formatEndpoint(p.server, p.port)}, ${p.service}: duró ${formatDuration(p.duration)}, ${formatBytes(p.bytes)}${p.alert ? ', con alerta' : ''}`

const toSession = (p: PointData) => ({
  sesion: p.session_id,
  page: 1,
  size: 50,
})

/** Escala logarítmica de 0 al máximo, con su inversa para las marcas. */
function logScale(max: number, from: number, to: number) {
  const top = Math.log1p(Math.max(max, 1))
  return {
    at: (v: number) => from + (Math.log1p(Math.max(v, 0)) / top) * (to - from),
    ticks: TICKS.map((f) => Math.expm1(f * top)),
  }
}

function Scatter({ data }: { data: Network }) {
  const [reading, setReading] = useState<PointData>()
  const [active, setActive] = useState<number>()
  // Por duración: las flechas recorren el gráfico de izquierda a derecha.
  const points = data.points.toSorted((a, b) => a.duration - b.duration)
  // En milisegundos: en segundos, lo que dura menos de 1 s quedaba aplastado.
  const x = logScale(
    1000 * Math.max(0, ...points.map((p) => p.duration)),
    LEFT,
    RIGHT
  )
  const y = logScale(Math.max(0, ...points.map((p) => p.bytes)), BOTTOM, TOP)
  const tabStop = active ?? points[0]?.session_id
  const first = new Map(
    points.filter((p) => p.alert).map((p) => [p.client, p.session_id])
  )
  const labelled = new Set(first.size <= MAX_LABELS ? first.values() : [])
  // Primero las que tienen alerta y después las de más bytes.
  const listed = data.points
    .toSorted((a, b) => Number(b.alert) - Number(a.alert) || b.bytes - a.bytes)
    .slice(0, TABLE_ROWS)

  return (
    <ChartCard
      title='Duración frente a datos'
      help='red_dispersion'
      look='¿Hay sesiones muy largas con pocos datos, o muy cortas con muchos? Cada marca es una sesión: a la derecha duró más y arriba movió más. Círculo: sin alerta. Rombo con «!»: con alerta. Elegí una marca para abrir la sesión. Con teclado: Tab entra y las flechas (Inicio y Fin) cambian de marca.'
      notProve='Estar lejos del grupo significa distinta, no maliciosa. Las escalas son logarítmicas: la distancia en el dibujo no es proporcional. Una sesión cortada por el inicio o el fin de la captura parece más corta de lo que fue.'
      empty={points.length === 0 ? 'No hay sesiones para ubicar.' : null}
      table={{
        head: ['Sesión', 'Extremos', 'Servicio', 'Duración', 'Bytes', 'Alerta'],
        rows: listed.map((p) => [
          <Link to='/capturas/sesiones' search={toSession(p)} className={LINK}>
            Sesión {p.session_id}
          </Link>,
          `${p.client} → ${formatEndpoint(p.server, p.port)}`,
          p.service,
          formatDuration(p.duration),
          formatBytes(p.bytes),
          p.alert ? 'Sí' : 'No',
        ]),
      }}
    >
      {data.points.length < data.sessions_total && (
        <Notice>
          El gráfico dibuja {num(data.points.length)} de{' '}
          {num(data.sessions_total)} sesiones (primero las que tienen alerta,
          después las de más bytes): no es la captura completa.
        </Notice>
      )}
      {listed.length < data.points.length && (
        <Notice>
          La tabla lista {num(listed.length)} de las {num(data.points.length)}{' '}
          sesiones dibujadas: primero las que tienen alerta y después las de más
          bytes.
        </Notice>
      )}
      <Scroll label='Dispersión'>
        <svg
          viewBox={`0 0 ${W} ${H}`}
          role='group'
          aria-label='Dispersión de sesiones: duración en el eje horizontal, bytes en el vertical'
          className={SVG_CLASS}
          onKeyDown={moveBetweenLinks}
        >
          {y.ticks.map((v, i) => (
            <g key={i}>
              <path
                d={`M${LEFT} ${y.at(v)}H${RIGHT}`}
                className='stroke-border'
              />
              <text
                x={LEFT - 8}
                y={y.at(v) + 4}
                textAnchor='end'
                className='fill-muted-foreground text-[11px]'
              >
                {formatBytes(Math.round(v))}
              </text>
            </g>
          ))}
          {x.ticks.map((ms, i) => (
            <text
              key={i}
              x={x.at(ms)}
              y={BOTTOM + 20}
              textAnchor={i === TICKS.length - 1 ? 'end' : 'middle'}
              className='fill-muted-foreground text-[11px]'
            >
              {formatDuration(ms / 1000)}
            </text>
          ))}
          <text
            x={(LEFT + RIGHT) / 2}
            y={H - 4}
            textAnchor='middle'
            className='fill-muted-foreground text-xs'
          >
            Duración (escala logarítmica); arriba, más bytes
          </text>
          {points.map((p) => {
            const cx = x.at(p.duration * 1000)
            const cy = y.at(p.bytes)
            return (
              <Link
                key={p.session_id}
                to='/capturas/sesiones'
                search={toSession(p)}
                aria-label={`${describe(p)}. Abrir la sesión`}
                tabIndex={p.session_id === tabStop ? 0 : -1}
                onFocus={() => {
                  setActive(p.session_id)
                  setReading(p)
                }}
                onPointerEnter={() => setReading(p)}
                className='outline-hidden [&:focus-visible>.mark]:stroke-foreground [&:focus-visible>.mark]:stroke-[4px]'
              >
                <title>{describe(p)}</title>
                {p.alert ? (
                  <>
                    <path
                      d={`M${cx} ${cy - 9}l9 9-9 9-9-9z`}
                      className='mark fill-sev-high'
                    />
                    <text
                      x={cx}
                      y={cy + 4}
                      textAnchor='middle'
                      className='fill-card text-[11px] font-bold'
                    >
                      !
                    </text>
                    {labelled.has(p.session_id) && (
                      <text
                        aria-hidden='true'
                        x={cx > RIGHT - 150 ? cx + 9 : cx + 13}
                        y={cx > RIGHT - 150 ? cy + 24 : cy + 4}
                        textAnchor={cx > RIGHT - 150 ? 'end' : 'start'}
                        className='fill-current font-mono text-[11px] font-semibold'
                      >
                        {short(p.client, 19)}
                      </text>
                    )}
                  </>
                ) : (
                  <circle
                    cx={cx}
                    cy={cy}
                    r={5}
                    fill='var(--chart-1)'
                    fillOpacity={0.7}
                    className='mark'
                  />
                )}
              </Link>
            )
          })}
        </svg>
      </Scroll>
      <p className={READOUT}>
        {reading
          ? describe(reading)
          : 'Pasá el mouse o poné el foco en una marca para leerla.'}
      </p>
    </ChartCard>
  )
}

function Heatmap() {
  const query = useAnalytics()
  return (
    <QueryBoundary query={query} skeleton={<CardSkeleton />}>
      {(analytics) => <HeatmapChart data={analytics} cells />}
    </QueryBoundary>
  )
}

export function PatternsView({ data }: { data: Network }) {
  return (
    <div className='space-y-4'>
      <Heatmap />
      <Scatter data={data} />
    </div>
  )
}
