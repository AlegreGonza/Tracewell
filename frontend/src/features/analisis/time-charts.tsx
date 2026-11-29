import { Link } from '@tanstack/react-router'
import { type Analytics } from '@/lib/api/schemas'
import { formatDuration, formatTime } from '@/lib/format'
import { SEVERITY_LABEL, SEVERITY_ORDER } from '@/lib/severity'
import { ChartCard } from './chart-card'
import { num, plural, sessionCount } from './format'
import { SessionsLink } from './sessions-link'
import { Strip } from './strip'
import { LINK } from './styles'

const sum = (values: number[]) => values.reduce((a, b) => a + b, 0)

function Axis({ from, to, step }: { from: number; to: number; step: number }) {
  return (
    <p className='flex flex-wrap justify-between gap-x-2 font-mono text-xs text-muted-foreground'>
      <span>{formatTime(from)}</span>
      <span>cada tramo = {formatDuration(step)}</span>
      <span>{formatTime(to)}</span>
    </p>
  )
}

function StripHint() {
  return (
    <p className='text-xs text-muted-foreground'>
      Elegí un tramo con marca para ver sus sesiones. Con teclado: Tab entra a
      cada fila, las flechas (e Inicio y Fin) cambian de tramo y Enter lo abre.
      Si las marcas quedan muy finas, usá los enlaces de la tabla.
    </p>
  )
}

export function HeatmapChart({
  data,
  cells = false,
}: {
  data: Analytics
  cells?: boolean
}) {
  const { start, bin_seconds, bins, hosts } = data.heatmap
  const origin = start ?? 0
  const at = (i: number) => formatTime(origin + i * bin_seconds)
  // El último tramo va sin `to`: así incluye el instante final de la captura.
  const range = (i: number) => ({
    from: origin + i * bin_seconds,
    to: i < bins - 1 ? origin + (i + 1) * bin_seconds : undefined,
  })
  const rows = hosts.map((h) => {
    const values = Array.from({ length: bins }, (_, i) => h.values[i] ?? 0)
    return {
      ip: h.ip,
      values,
      total: sum(values),
      peak: Math.max(0, ...values),
    }
  })
  const max = Math.max(0, ...rows.map((r) => r.peak))
  return (
    <ChartCard
      title='Cuándo hubo sesiones de cada equipo local'
      help='analisis_calor'
      look='¿Qué equipos de la red tuvieron sesiones y en qué momento? Cada sesión se cuenta en el tramo en que empezó, la haya abierto el equipo o la haya recibido. Buscá ráfagas, equipos activos cuando el resto está quieto o un ritmo que se repite. Todas las filas usan la misma escala; se muestran hasta 12 equipos. La IP abre todas las sesiones del equipo; cada tramo con marca, las del equipo en ese tramo. Ahí pueden aparecer más que en la marca: entran también las que ya estaban abiertas.'
      notProve='Tener muchas sesiones no significa que un equipo esté comprometido: abrir una página web ya genera decenas. Tampoco dice quién estaba usando el equipo.'
      empty={
        start === null || max === 0
          ? 'No hay sesiones de equipos locales para ubicar en el tiempo.'
          : null
      }
      table={{
        head: ['Equipo', 'Tramo desde', 'Sesiones que empezaron'],
        rows: rows.flatMap((r) =>
          r.values.flatMap((v, i) =>
            v > 0
              ? [
                  [
                    r.ip,
                    <SessionsLink
                      name={at(i)}
                      label={`Sesiones de ${r.ip} en el tramo de las ${at(i)}`}
                      ip={r.ip}
                      {...range(i)}
                    />,
                    num(v),
                  ],
                ]
              : []
          )
        ),
      }}
    >
      <ul className='space-y-2'>
        {rows.map((r) => {
          const peakText =
            r.peak > 0
              ? `, máximo ${num(r.peak)} en el tramo de las ${at(r.values.indexOf(r.peak))}`
              : ''
          return (
            <li key={r.ip} className='text-sm'>
              <div className='flex flex-wrap justify-between gap-x-2'>
                <span className='min-w-0 font-mono text-xs break-all'>
                  <SessionsLink name={r.ip} ip={r.ip} />
                </span>
                <span className='text-xs text-muted-foreground'>
                  {num(r.total)} en total · máximo {num(r.peak)} por tramo
                </span>
              </div>
              <Strip
                cells={cells}
                values={r.values}
                max={max}
                label={`${r.ip}: ${sessionCount(r.total)} en total${peakText}`}
                titleAt={(i) => `${at(i)}: ${num(r.values[i])}`}
                bin={(i) => ({
                  label: `${r.ip}, tramo desde las ${at(i)}: ${sessionCount(r.values[i])} que empezaron. Ver sesiones`,
                  search: { ip: r.ip, ...range(i) },
                })}
                className='fill-chart-1'
              />
            </li>
          )
        })}
      </ul>
      <Axis from={origin} to={origin + bins * bin_seconds} step={bin_seconds} />
      <StripHint />
    </ChartCard>
  )
}

const FILL = {
  low: 'fill-sev-low',
  medium: 'fill-sev-medium',
  high: 'fill-sev-high',
  critical: 'fill-sev-critical',
} as const

export function AlertsChart({ data }: { data: Analytics }) {
  const { bin_seconds, items } = data.alerts
  // De la más grave a la menos; solo las que tienen alguna alerta.
  const series = SEVERITY_ORDER.toReversed()
    .map((severity) => {
      const values = items.map((it) => it.counts[severity] ?? 0)
      return { severity, values, total: sum(values) }
    })
    .filter((s) => s.total > 0)
  const max = Math.max(0, ...series.flatMap((s) => s.values))
  const at = (i: number) => formatTime(items[i].t)
  // `to` es el inicio del tramo siguiente; el último no lo lleva.
  const range = (i: number) => ({ from: items[i].t, to: items[i + 1]?.t })
  return (
    <ChartCard
      title='Alertas en el tiempo'
      help='alertas'
      look='¿Cuándo saltaron las alertas y de qué severidad? Cada alerta se ubica en el momento en que empieza. Hay una fila por severidad, todas con la misma escala. Varias filas con marcas en el mismo momento indican por dónde empezar a mirar. El nombre de la severidad abre esas alertas; un tramo con marca abre Sesiones con todo lo que estuvo activo en ese tramo, no solo las de las alertas.'
      notProve='Que dos alertas coincidan en el tiempo no demuestra que estén relacionadas. Puede haber falsos positivos, y un tramo sin alertas no garantiza que no haya pasado nada.'
      empty={
        series.length === 0 ? 'No hay alertas para ubicar en el tiempo.' : null
      }
      table={{
        head: ['Tramo desde', ...series.map((s) => SEVERITY_LABEL[s.severity])],
        rows: items.flatMap((_, i) =>
          series.some((s) => s.values[i] > 0)
            ? [
                [
                  <SessionsLink
                    name={at(i)}
                    label={`Sesiones activas en el tramo de las ${at(i)}`}
                    {...range(i)}
                  />,
                  ...series.map((s) => num(s.values[i])),
                ],
              ]
            : []
        ),
      }}
    >
      <ul className='space-y-2'>
        {series.map(({ severity, values, total }) => {
          const name = SEVERITY_LABEL[severity]
          const count = plural(total, 'alerta', 'alertas')
          return (
            <li key={severity} className='text-sm'>
              <div className='flex justify-between gap-2'>
                <Link
                  to='/capturas/alertas'
                  search={{ severity }}
                  aria-label={`Ver alertas de severidad ${name}`}
                  className={LINK}
                >
                  {name}
                </Link>
                <span className='text-xs text-muted-foreground'>{count}</span>
              </div>
              <Strip
                values={values}
                max={max}
                label={`${name}: ${count}`}
                titleAt={(i) => `${at(i)}: ${num(values[i])}`}
                bin={(i) => ({
                  label: `${name}, tramo desde las ${at(i)}: ${plural(values[i], 'alerta', 'alertas')}. Ver sesiones activas`,
                  search: range(i),
                })}
                className={FILL[severity]}
              />
            </li>
          )
        })}
      </ul>
      {items.length > 0 && (
        <Axis
          from={items[0].t}
          to={items[items.length - 1].t + bin_seconds}
          step={bin_seconds}
        />
      )}
      <StripHint />
    </ChartCard>
  )
}
