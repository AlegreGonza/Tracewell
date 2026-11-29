import { useId, useState, type PointerEvent, type ReactNode } from 'react'
import { type Network } from '@/lib/api/schemas'
import { formatBytes, formatTime } from '@/lib/format'
import { ChartCard } from '@/features/analisis/chart-card'
import { hasAlert, topGroups } from './data'
import { Patterns, Scroll, Swatch } from './shared'
import { READOUT, SVG_CLASS } from './svg'

const W = 760
const H = 270
const LEFT = 76
const RIGHT = 745
const TOP = 16
const BOTTOM = 232
// El análisis manda hasta 5 y «Otros»; esto solo frena una respuesta más larga.
const MAX_STACK = 6

const SPREAD =
  'Los bytes de cada conversación se reparten por igual a lo largo de su duración, así que no muestran el instante exacto ni las ráfagas reales.'

const sum = (values: number[]) => values.reduce((a, b) => a + b, 0)

/** Marco con eje de tiempo y lectura por tramo (mouse, dedo o teclado). */
function TimeChart({
  label,
  max,
  start,
  step,
  count,
  readout,
  children,
}: {
  label: string
  max: number
  start: number
  step: number
  count: number
  readout: (i: number) => string
  children: (
    x: (i: number) => number,
    steps: (values: number[]) => string[]
  ) => ReactNode
}) {
  const [bin, setBin] = useState(0)
  const at = Math.min(bin, count - 1)
  const slot = (RIGHT - LEFT) / count
  const x = (i: number) => LEFT + (i + 0.5) * slot
  const y = (v: number) => BOTTOM - (v / Math.max(max, 1)) * (BOTTOM - TOP)
  const time = (i: number) => formatTime(start + i * step)
  // Un escalón por tramo: unir los puntos inventaría valores intermedios.
  const steps = (values: number[]) =>
    values.map(
      (v, i) => `${x(i) - slot / 2} ${y(v)}L${x(i) + slot / 2} ${y(v)}`
    )

  function point(event: PointerEvent<SVGSVGElement>) {
    const box = event.currentTarget.getBoundingClientRect()
    if (!box.width) return
    const viewX = ((event.clientX - box.left) / box.width) * W
    const i = Math.floor((viewX - LEFT) / slot)
    setBin(Math.max(0, Math.min(count - 1, i)))
  }

  return (
    <div className='space-y-2'>
      <Scroll label={label}>
        <svg
          viewBox={`0 0 ${W} ${H}`}
          role='img'
          aria-label={`${label}. Leé cada tramo con el control de abajo o con la tabla.`}
          className={SVG_CLASS}
          onPointerMove={point}
          onPointerDown={point}
        >
          {[0, 0.5, 1].map((f) => (
            <g key={f}>
              <path
                d={`M${LEFT} ${y(max * f)}H${RIGHT}`}
                className='stroke-border'
              />
              <text
                x={LEFT - 6}
                y={y(max * f) + 4}
                textAnchor='end'
                className='fill-muted-foreground text-[11px]'
              >
                {formatBytes(Math.round(max * f))}
              </text>
            </g>
          ))}
          {children(x, steps)}
          <path
            d={`M${x(at)} ${TOP}V${BOTTOM}`}
            className='stroke-foreground'
            strokeDasharray='3 3'
          />
          <text
            x={LEFT}
            y={H - 12}
            className='fill-muted-foreground text-[11px]'
          >
            {time(0)}
          </text>
          <text
            x={RIGHT}
            y={H - 12}
            textAnchor='end'
            className='fill-muted-foreground text-[11px]'
          >
            {time(count - 1)}
          </text>
        </svg>
      </Scroll>
      <input
        type='range'
        aria-label={`Tramo a leer: ${label}`}
        aria-valuetext={`Desde las ${time(at)}`}
        min={0}
        max={count - 1}
        value={at}
        onChange={(event) => setBin(Number(event.target.value))}
        className='w-full accent-primary'
      />
      <p role='status' className={READOUT}>
        Tramo desde las {time(at)}: {readout(at)}
      </p>
    </div>
  )
}

export function Trends({ data }: { data: Network }) {
  const id = useId()
  const { start, bin_seconds, services, bytes, outbound, inbound } = data.series
  const count = outbound.length
  const filled = (values: number[] = []) =>
    Array.from({ length: count }, (_, i) => values[i] ?? 0)
  const all = services.map((name, i) => ({ name, values: filled(bytes[i]) }))
  const group = topGroups(
    all.map((s) => [s.name, sum(s.values)] as const),
    MAX_STACK,
    'servicios'
  )
  const merged = new Map<string, number[]>()
  for (const s of all) {
    const key = group(s.name)
    const previous = merged.get(key)
    merged.set(
      key,
      previous ? previous.map((v, i) => v + s.values[i]) : s.values
    )
  }
  const stack = [...merged]
    .map(([name, values]) => ({ name, values }))
    .sort((a, b) => sum(b.values) - sum(a.values))
  const totals = filled().map((_, i) => sum(stack.map((s) => s.values[i])))
  // Tramo en que empieza cada conversación con alerta (solo las detalladas).
  const starts = new Map<number, number>()
  if (start !== null && bin_seconds > 0) {
    for (const f of data.flows) {
      if (!hasAlert(f) || f.first_ts === null) continue
      const i = Math.min(
        count - 1,
        Math.max(0, Math.floor((f.first_ts - start) / bin_seconds))
      )
      starts.set(i, (starts.get(i) ?? 0) + 1)
    }
  }
  const missing =
    start === null || count < 2
      ? 'Datos insuficientes: hace falta más de un tramo de tiempo para ver cómo cambia el tráfico.'
      : null
  const time = (i: number) => formatTime((start ?? 0) + i * bin_seconds)
  const columns = (names: string[], values: number[][]) => ({
    head: ['Tramo desde', ...names],
    rows: filled().map((_, i) => [
      time(i),
      ...values.map((v) => formatBytes(v[i])),
    ]),
  })
  const ends = [filled(outbound), filled(inbound)]
  const lineMax = Math.max(0, ...ends.flat())
  const lines = [
    { name: 'Salida', color: 'var(--sev-high)', dash: undefined },
    { name: 'Entrada', color: 'var(--flow-plain)', dash: '8 5' },
  ]

  return (
    <div className='space-y-4'>
      <ChartCard
        title='Tráfico por servicio en el tiempo'
        help='red_tendencias'
        look='¿Cuándo hubo más tráfico y de qué servicio? Cada franja es un servicio y la altura total es la suma. Pasá el mouse o mové el control para leer un tramo. Se muestran hasta 5 servicios; el resto va junto.'
        notProve={`Un pico no es un incidente. ${SPREAD} El servicio sale del número de puerto.`}
        empty={missing}
        table={columns(
          stack.map((s) => s.name),
          stack.map((s) => s.values)
        )}
      >
        <ul className='flex flex-wrap gap-x-4 gap-y-1 text-xs'>
          {stack.map((s, i) => (
            <li key={s.name} className='flex min-w-0 items-center gap-1.5'>
              <Swatch id={id} index={i} />
              <span className='break-all'>
                {i + 1}. {s.name}
              </span>
            </li>
          ))}
          <li className='text-muted-foreground'>
            Numeradas de abajo hacia arriba. ▲ empieza una conversación con
            alerta (solo entre las detalladas).
          </li>
        </ul>
        <TimeChart
          label='Tráfico por servicio'
          max={Math.max(0, ...totals)}
          start={start ?? 0}
          step={bin_seconds}
          count={count}
          readout={(i) => {
            const parts = stack.map(
              (s) => `${s.name}: ${formatBytes(s.values[i])}`
            )
            const alerts = starts.get(i)
            return `${parts.join(' · ')}. Total ${formatBytes(totals[i])}.${alerts ? ` ▲ Empiezan ${alerts} conversaciones con alerta.` : ''}`
          }}
        >
          {(x, steps) => {
            const base = filled()
            return (
              <>
                <Patterns id={id} names={stack.map((s) => s.name)} />
                {stack.map((s, k) => {
                  const low = [...base]
                  s.values.forEach((v, i) => (base[i] += v))
                  // El borde de abajo se recorre al revés para cerrar la forma.
                  const bottom = steps(low)
                    .map((s) => s.split('L').reverse().join('L'))
                    .reverse()
                  return (
                    <path
                      key={s.name}
                      d={`M${[...steps(base), ...bottom].join('L')}Z`}
                      fill={`url(#${id}-${k})`}
                      fillOpacity={0.85}
                      className='stroke-card'
                    >
                      <title>{s.name}</title>
                    </path>
                  )
                })}
                {[...starts.keys()].map((i) => (
                  <path
                    key={i}
                    d={`M${x(i)} ${BOTTOM + 3}l6 11h-12z`}
                    className='fill-sev-high'
                  />
                ))}
              </>
            )
          }}
        </TimeChart>
      </ChartCard>
      <ChartCard
        title='Salida y entrada'
        help='red_tendencias'
        look='¿En qué momentos salió de la red interna más de lo que entró? Línea continua: salida. Línea de guiones: entrada. Solo cuentan las sesiones con exactamente un extremo externo; lo interno y el multicast no entran.'
        notProve={`Que salga mucho no demuestra que se hayan robado datos: copias de seguridad o videollamadas se ven igual. ${SPREAD}`}
        empty={
          missing ??
          (lineMax === 0
            ? 'No se contó tráfico entre un equipo interno y uno externo en lo analizado. Eso no prueba que no haya salido nada: la captura puede no haberlo visto.'
            : null)
        }
        table={columns(
          lines.map((l) => l.name),
          ends
        )}
      >
        <ul className='flex flex-wrap gap-4 text-xs'>
          {lines.map((l) => (
            <li key={l.name} className='flex items-center gap-1.5'>
              <svg aria-hidden='true' width='32' height='8'>
                <path
                  d='M0 4H32'
                  stroke={l.color}
                  strokeWidth={3}
                  strokeDasharray={l.dash}
                />
              </svg>
              {l.name}
            </li>
          ))}
        </ul>
        <TimeChart
          label='Salida y entrada'
          max={lineMax}
          start={start ?? 0}
          step={bin_seconds}
          count={count}
          readout={(i) =>
            lines
              .map((l, k) => `${l.name}: ${formatBytes(ends[k][i])}`)
              .join(' · ')
          }
        >
          {(_x, steps) =>
            lines.map((l, k) => (
              <path
                key={l.name}
                d={`M${steps(ends[k]).join('L')}`}
                fill='none'
                stroke={l.color}
                strokeWidth={2.5}
                strokeDasharray={l.dash}
              />
            ))
          }
        </TimeChart>
      </ChartCard>
    </div>
  )
}
