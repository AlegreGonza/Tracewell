import { type Beacon } from '@/lib/api/schemas'
import { formatDuration, formatTime } from '@/lib/format'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { num, seconds } from './beacon-format'

/** Hasta acá, una barra por espera; con más, el histograma del backend. */
const MAX_BARS = 60
const MAX_ROWS = 100
/** Con más barras o marcas que esto no entran los números ni los puntos. */
const MAX_LABELS = 16
// Alto útil en %: arriba queda el valor y abajo el número de espera.
const BASE = 86
const SPAN = 74

// Coordenadas en % y sin viewBox: nada se deforma ni desborda en pantallas angostas.
const SVG = 'w-full overflow-hidden rounded-md border bg-muted/30'

const usesHistogram = (data: Beacon) => data.intervals.length > MAX_BARS

export function TimesChart({ times }: { times: number[] }) {
  if (times.length === 0) {
    return (
      <p className='text-sm text-muted-foreground'>
        No hay momentos para dibujar.
      </p>
    )
  }
  const first = times[0]
  const last = times[times.length - 1]
  const x = (t: number) =>
    last > first ? 1 + (98 * (t - first)) / (last - first) : 50
  return (
    <>
      <svg
        role='img'
        aria-label={`Cuándo se conectó: ${times.length} momentos, de ${formatTime(first)} a ${formatTime(last)}`}
        className={`h-14 ${SVG}`}
      >
        {times.map((t, i) => (
          <line
            key={i}
            data-mark='time'
            x1={`${x(t)}%`}
            x2={`${x(t)}%`}
            y1='25%'
            y2='80%'
            strokeWidth={2.5}
            className='stroke-primary'
          />
        ))}
        {times.length <= MAX_BARS &&
          times.map((t, i) => (
            <circle
              key={i}
              cx={`${x(t)}%`}
              cy='25%'
              r={4}
              className='fill-primary'
            />
          ))}
      </svg>
      <p className='flex flex-wrap justify-between gap-x-2 font-mono text-xs text-muted-foreground'>
        <span>{formatTime(first)}</span>
        <span>{formatTime(last)}</span>
      </p>
      <p className='text-xs text-muted-foreground'>
        {`De la primera a la última raya pasan ${formatDuration(last - first)}.`}
      </p>
    </>
  )
}

type Bar = { x: number; width: number; value: number }

/** Una barra por espera, en orden; la altura es lo que esperó. */
function intervalBars(intervals: number[]): Bar[] {
  const slot = 100 / intervals.length
  return intervals.map((value, i) => ({
    x: i * slot,
    width: slot * 0.8,
    value,
  }))
}

/** Histograma: el eje horizontal es la duración y la altura, cuántas esperas hubo. */
function histogramAxis(histogram: Beacon['histogram']) {
  const low = histogram[0].from
  const span = histogram[histogram.length - 1].to - low
  const at = (v: number) =>
    span > 0 ? Math.min(Math.max((100 * (v - low)) / span, 0), 100) : 50
  const bars: Bar[] = histogram.map((b) => {
    const width =
      span > 0 ? Math.max((100 * (b.to - b.from)) / span - 0.5, 0.5) : 100
    const x = span > 0 ? Math.min(at(b.from), 100 - width) : 0
    return { x, width, value: b.count }
  })
  return { bars, at }
}

export function GapsChart({ data }: { data: Beacon }) {
  const grouped = usesHistogram(data)
  const { intervals, histogram, median } = data
  if (intervals.length === 0 || (grouped && histogram.length === 0)) {
    return (
      <p className='text-sm text-muted-foreground'>
        No hay esperas para dibujar: hacen falta al menos dos momentos.
      </p>
    )
  }
  const axis = grouped ? histogramAxis(histogram) : null
  const bars = axis ? axis.bars : intervalBars(intervals)
  const top =
    Math.max(...bars.map((b) => b.value), axis ? 0 : (median ?? 0)) || 1
  // Una espera de 0 s es un dato: queda una marca mínima. Un tramo vacío, no.
  const height = (v: number) => Math.max((SPAN * v) / top, axis ? 0 : 1.5)
  const labelled = !axis && bars.length <= MAX_LABELS
  // El color acompaña al veredicto, que también está escrito.
  const tone =
    data.regular === null
      ? 'fill-primary/70'
      : data.regular
        ? 'fill-sev-high/75'
        : 'fill-flow-plain/75'
  const medianText =
    median === null ? 'sin mediana' : `mediana ${seconds(median)}`
  const medianAt =
    median === null
      ? null
      : `${axis ? axis.at(median) : BASE - (SPAN * median) / top}%`
  return (
    <>
      <svg
        role='img'
        aria-label={`Cuánto esperó entre una y otra: ${intervals.length} esperas, ${medianText}`}
        className={`h-52 ${SVG}`}
      >
        {bars.map((b, i) => (
          <rect
            key={i}
            data-mark='bar'
            x={`${b.x}%`}
            y={`${BASE - height(b.value)}%`}
            width={`${b.width}%`}
            height={`${height(b.value)}%`}
            rx={5}
            className={tone}
          />
        ))}
        {labelled &&
          bars.map((b, i) => (
            <g key={i} className='text-[11px]'>
              <text
                x={`${b.x + b.width / 2}%`}
                y={`${BASE - height(b.value) - 3}%`}
                textAnchor='middle'
                className='fill-foreground font-semibold'
              >
                {Math.round(b.value)}
              </text>
              <text
                x={`${b.x + b.width / 2}%`}
                y='96%'
                textAnchor='middle'
                className='fill-muted-foreground'
              >
                #{i + 1}
              </text>
            </g>
          ))}
        {medianAt !== null && (
          <line
            data-mark='median'
            x1={axis ? medianAt : '0%'}
            x2={axis ? medianAt : '100%'}
            y1={axis ? '0%' : medianAt}
            y2={axis ? '100%' : medianAt}
            strokeWidth={2}
            strokeDasharray='6 4'
            className='stroke-foreground'
          />
        )}
      </svg>
      <p className='text-xs text-muted-foreground'>
        {grouped
          ? `Como son muchas, están agrupadas: de izquierda (${seconds(histogram[0].from)}) a derecha (${seconds(histogram[histogram.length - 1].to)}), y la barra más alta junta ${num(top)} esperas.`
          : `Una barra por espera, en orden; la más alta equivale a ${seconds(top)}.${labelled ? ' El número es la espera en segundos, redondeada.' : ''}`}
        {median !== null && ` La línea cortada es la ${medianText}.`}
      </p>
    </>
  )
}

const CAPTION = 'caption-top pb-1 text-start text-xs font-medium'

/** Alternativa en texto de los dos gráficos, plegada y con tope de filas. */
export function BeaconTable({ data }: { data: Beacon }) {
  const { times, intervals, histogram } = data
  const rows = times.slice(0, MAX_ROWS)
  return (
    <details className='text-sm'>
      <summary className='cursor-pointer rounded font-medium focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-hidden'>
        Ver los datos en tabla
      </summary>
      <div className='mt-2 space-y-3'>
        {usesHistogram(data) && (
          <Table>
            <caption className={CAPTION}>Esperas agrupadas por tramo</caption>
            <TableHeader>
              <TableRow>
                <TableHead>Desde</TableHead>
                <TableHead>Hasta</TableHead>
                <TableHead>Esperas</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {histogram.map((b, i) => (
                <TableRow key={i}>
                  <TableCell>{seconds(b.from)}</TableCell>
                  <TableCell>{seconds(b.to)}</TableCell>
                  <TableCell>{num(b.count)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
        <Table>
          <caption className={CAPTION}>Conexiones y esperas</caption>
          <TableHeader>
            <TableRow>
              <TableHead>N.º</TableHead>
              <TableHead>Hora</TableHead>
              <TableHead>Espera previa</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((t, i) => (
              <TableRow key={i}>
                <TableCell>{i + 1}</TableCell>
                <TableCell className='font-mono text-xs'>
                  {formatTime(t)}
                </TableCell>
                <TableCell>
                  {i === 0 ? '—' : seconds(intervals[i - 1])}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {times.length > rows.length && (
          <p className='text-xs text-muted-foreground'>
            {`Se muestran las primeras ${rows.length} de ${times.length} filas.`}
          </p>
        )}
      </div>
    </details>
  )
}
