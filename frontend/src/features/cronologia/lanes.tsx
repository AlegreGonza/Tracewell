import { useRef, useState, type KeyboardEvent } from 'react'
import { type z } from 'zod'
import { Link } from '@tanstack/react-router'
import { type caseTimelineSchema } from '@/lib/api/schemas'
import { formatDateTime, formatDuration, severityLabel } from '@/lib/format'
import { Button } from '@/components/ui/button'
import { ReadingNotes } from '@/components/reading-notes'
import { num } from '@/features/analisis/format'
import { LINK } from '@/features/analisis/styles'
import { EventLink } from './event-link'
import { KIND_LABEL } from './kinds'

type Timeline = z.infer<typeof caseTimelineSchema>

const MAX_POINTS = 500
const LANE = 64
const AXIS = 22
const TICKS = [0, 0.25, 0.5, 0.75, 1]
const OTHER = 'otros'

// Cada carril tiene su forma, para no depender del color.
const LANES = [
  {
    kind: 'alerta',
    label: 'Alertas',
    shape: 'M0-8L8 6H-8Z',
    color: 'fill-sev-high',
    halo: 'fill-sev-high/25',
  },
  {
    kind: 'ioc',
    label: 'IOC',
    shape: 'M0-8L8 0 0 8-8 0Z',
    color: 'fill-sev-critical',
    halo: 'fill-sev-critical/25',
  },
  {
    kind: 'dns',
    label: 'DNS',
    shape: 'M-6 0a6 6 0 1 0 12 0a6 6 0 1 0-12 0Z',
    color: 'fill-sev-low',
    halo: 'fill-sev-low/25',
  },
  {
    kind: 'sesion',
    label: 'Sesiones',
    shape: 'M-6-6h12v12h-12Z',
    color: 'fill-primary',
    halo: 'fill-primary/25',
  },
  {
    kind: OTHER,
    label: 'Otros',
    shape: 'M-7-3h4v-4h6v4h4v6h-4v4h-6v-4h-4Z',
    color: 'fill-foreground',
    halo: 'fill-foreground/25',
  },
]

const laneOf = (kind: string) => {
  const i = LANES.findIndex((l) => l.kind === kind)
  return i === -1 ? LANES.length - 1 : i
}

/** Los hechos del caso dibujados por carril; una sola parada de Tab y flechas. */
export function TimelineLanes({ data }: { data: Timeline }) {
  const events = data.items.slice(0, MAX_POINTS)
  const [index, setIndex] = useState(0)
  const chart = useRef<SVGSVGElement>(null)
  const current = Math.min(index, events.length - 1)
  const event = events[current]

  let first = Infinity
  let last = -Infinity
  const counts = LANES.map(() => 0)
  for (const e of events) {
    first = Math.min(first, e.ts)
    last = Math.max(last, e.ts)
    counts[laneOf(e.kind)] += 1
  }
  const lanes = counts[LANES.length - 1] ? LANES : LANES.slice(0, -1)
  const x = (ts: number) =>
    `${last > first ? 3 + ((ts - first) / (last - first)) * 94 : 50}%`

  const move = (to: number) => {
    const next = Math.max(0, Math.min(to, events.length - 1))
    setIndex(next)
    chart.current?.querySelector<SVGGElement>(`[data-index="${next}"]`)?.focus()
  }
  const onKeyDown = (e: KeyboardEvent, i: number) => {
    const to = {
      ArrowRight: i + 1,
      ArrowDown: i + 1,
      ArrowLeft: i - 1,
      ArrowUp: i - 1,
      Home: 0,
      End: events.length - 1,
      Enter: i,
      ' ': i,
    }[e.key]
    if (to === undefined) return
    e.preventDefault()
    move(to)
  }

  return (
    <div className='space-y-3'>
      <ReadingNotes
        look='¿Qué pasó antes y qué pasó después? Cada marca es un hecho; más a la derecha, más tarde. Tocá una marca o recorrelas con las flechas del teclado. Los hechos muy seguidos se superponen: la lista de abajo los muestra todos.'
        notProve='Que un hecho venga después de otro no prueba que uno haya causado al otro. Solo aparecen alertas, DNS sospechoso, sesiones marcadas e IOC: un carril vacío no significa que no haya pasado nada.'
      />
      <div className='tw-panel space-y-1 p-3'>
        <h2 className='font-semibold'>
          ¿Qué pasó antes y después?
          {data.host && <span className='break-all'> · {data.host}</span>}
        </h2>
        <svg
          ref={chart}
          width='100%'
          height={lanes.length * LANE + AXIS}
          role='group'
          aria-label={`Cronología por carriles: ${num(events.length)} hechos. Con las flechas se recorren en orden.`}
        >
          {lanes.map((lane, i) => (
            <g key={lane.kind}>
              <rect
                x={0}
                y={i * LANE + 2}
                width='100%'
                height={LANE - 6}
                rx={14}
                className='fill-muted/50'
              />
              <text
                x={10}
                y={i * LANE + 18}
                className='fill-foreground text-xs font-semibold'
              >
                {lane.label} ({num(counts[i])})
              </text>
              <line
                x1='3%'
                x2='97%'
                y1={i * LANE + 40}
                y2={i * LANE + 40}
                className='stroke-border'
                strokeWidth={2}
              />
            </g>
          ))}
          {last > first &&
            TICKS.map((t) => (
              <text
                key={t}
                aria-hidden='true'
                x={`${3 + t * 94}%`}
                y={lanes.length * LANE + 15}
                textAnchor={t === 0 ? 'start' : t === 1 ? 'end' : 'middle'}
                className='fill-muted-foreground text-[11px]'
              >
                +{formatDuration(t * (last - first))}
              </text>
            ))}
          {events.map((e, i) => {
            const lane = laneOf(e.kind)
            return (
              <svg key={i} x={x(e.ts)} y={lane * LANE + 40} overflow='visible'>
                <g
                  role='button'
                  tabIndex={i === current ? 0 : -1}
                  data-index={i}
                  aria-pressed={i === current}
                  aria-label={`${formatDateTime(e.ts)}, ${KIND_LABEL[e.kind] ?? e.kind}: ${e.title}`}
                  onClick={() => setIndex(i)}
                  onKeyDown={(k) => onKeyDown(k, i)}
                  className='group cursor-pointer outline-hidden'
                >
                  <circle
                    r={13}
                    strokeWidth={2}
                    strokeDasharray={i === current ? '4 3' : undefined}
                    className={
                      i === current
                        ? 'fill-transparent stroke-foreground group-focus-visible:stroke-ring group-focus-visible:stroke-[4px]'
                        : 'fill-transparent group-focus-visible:stroke-ring'
                    }
                  />
                  <circle
                    r={i === current ? 18 : 12}
                    className={`pointer-events-none ${LANES[lane].halo}`}
                  />
                  <path d={LANES[lane].shape} className={LANES[lane].color} />
                </g>
              </svg>
            )
          })}
        </svg>
        <p className='flex flex-wrap justify-between gap-x-3 font-mono text-xs text-muted-foreground'>
          <span>Desde {formatDateTime(first)}</span>
          <span>Hasta {formatDateTime(last)}</span>
        </p>
      </div>
      {data.items.length > events.length && (
        <p className='text-sm text-muted-foreground'>
          El gráfico dibuja los primeros {num(events.length)} hechos y quedan{' '}
          {num(data.items.length - events.length)} que solo están en la lista.
        </p>
      )}
      <section
        aria-label='Hecho elegido'
        className='tw-panel space-y-2 p-4 text-sm break-words'
      >
        <div aria-live='polite' className='space-y-1'>
          <p className='text-xs text-muted-foreground'>
            Hecho {num(current + 1)} de {num(events.length)} ·{' '}
            {KIND_LABEL[event.kind] ?? event.kind}
            {event.severity && ` · ${severityLabel(event.severity)}`} ·{' '}
            {formatDateTime(event.ts)}
          </p>
          <p className='font-semibold'>{event.title}</p>
          {event.detail && (
            <p className='text-muted-foreground'>{event.detail}</p>
          )}
        </div>
        <div className='flex flex-wrap items-center gap-2'>
          <Button
            type='button'
            variant='outline'
            size='sm'
            disabled={current === 0}
            onClick={() => setIndex(current - 1)}
          >
            Anterior
          </Button>
          <Button
            type='button'
            variant='outline'
            size='sm'
            disabled={current === events.length - 1}
            onClick={() => setIndex(current + 1)}
          >
            Siguiente
          </Button>
          <EventLink event={event} />
          {event.ips.map((ip) => (
            <Link
              key={ip}
              to='/capturas/sesiones'
              search={{ ip, page: 1, size: 50 }}
              className={LINK}
            >
              Sesiones de la IP {ip}
            </Link>
          ))}
        </div>
      </section>
    </div>
  )
}
