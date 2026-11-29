import { useId, useState } from 'react'
import { type Network } from '@/lib/api/schemas'
import { formatBytes } from '@/lib/format'
import { ChartCard } from '@/features/analisis/chart-card'
import {
  directionShares,
  encryptionShares,
  percents,
  percentText,
  REST,
  serviceShares,
  sumValues,
  type Share,
} from './data'
import { Patterns, Swatch } from './shared'

const RADIUS = 74

const shareTable = (shares: Share[]) => ({
  head: ['Parte', 'Bytes', 'Porcentaje'],
  rows: shares.map((s) => [
    s.name,
    formatBytes(s.value),
    percentText(s.value, sumValues(shares)),
  ]),
})

function ShareList({
  id,
  shares,
  active,
  onActive,
}: {
  id: string
  shares: Share[]
  active?: string
  onActive?: (name?: string) => void
}) {
  const all = sumValues(shares)
  return (
    <ul className='space-y-1 text-sm'>
      {shares.map((s, i) => (
        <li key={s.name}>
          <button
            type='button'
            aria-pressed={active === s.name}
            disabled={!onActive}
            onClick={() => onActive?.(active === s.name ? undefined : s.name)}
            className='flex w-full items-center gap-2 rounded px-1 text-start focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-hidden aria-pressed:bg-muted'
          >
            <Swatch id={id} index={i} />
            <span className='min-w-0 flex-1 break-all'>{s.name}</span>
            <span className='shrink-0 text-xs text-muted-foreground'>
              {formatBytes(s.value)} · {percentText(s.value, all)}
            </span>
          </button>
        </li>
      ))}
    </ul>
  )
}

function Donut({ label, shares }: { label: string; shares: Share[] }) {
  const id = useId()
  const [active, setActive] = useState<string>()
  const all = sumValues(shares)
  const picked = shares.find((s) => s.name === active)
  return (
    <>
      <svg
        viewBox='0 0 200 200'
        role='img'
        aria-label={`${label}; los valores están en la lista`}
        className='mx-auto block size-48 text-foreground'
      >
        <Patterns id={id} names={shares.map((s) => s.name)} />
        {shares.map((s, i) => {
          const size = (s.value / all) * 100
          const offset = (sumValues(shares.slice(0, i)) / all) * 100
          // Un corte fino separa las porciones aunque los colores se parezcan.
          const dash = Math.max(size - 0.8, Math.min(size, 0.2))
          return (
            <circle
              key={s.name}
              cx={100}
              cy={100}
              r={RADIUS}
              fill='none'
              stroke={`url(#${id}-${i})`}
              strokeWidth={active === s.name ? 40 : 30}
              pathLength={100}
              strokeDasharray={`${dash} ${100 - dash}`}
              strokeDashoffset={-offset}
              transform='rotate(-90 100 100)'
              onClick={() => setActive(active === s.name ? undefined : s.name)}
              className='motion-safe:transition-[stroke-width]'
            >
              <title>{`${s.name}: ${formatBytes(s.value)}`}</title>
            </circle>
          )
        })}
        <text
          x={100}
          y={100}
          textAnchor='middle'
          className='fill-current text-xl font-semibold'
        >
          {formatBytes(picked?.value ?? all)}
        </text>
        <text
          x={100}
          y={120}
          textAnchor='middle'
          className='fill-muted-foreground text-xs'
        >
          {picked ? percentText(picked.value, all) : 'en total'}
        </text>
      </svg>
      <ShareList id={id} shares={shares} active={active} onActive={setActive} />
    </>
  )
}

function Waffle({ shares }: { shares: Share[] }) {
  const encrypted = shares.find((s) => s.name.startsWith('Puerto'))
  const id = useId()
  const parts = percents(shares.map((s) => s.value))
  const cells = parts.flatMap((n, i) => Array<number>(n).fill(i))
  return (
    <>
      <svg
        viewBox='0 0 198 198'
        role='img'
        aria-label={`Cien cuadros: ${shares.map((s) => `${s.name}, ${percentText(s.value, sumValues(shares))}`).join('; ')}`}
        className='mx-auto block size-48'
      >
        <Patterns id={id} names={shares.map((s) => s.name)} />
        {cells.map((share, i) => (
          <rect
            key={i}
            x={(i % 10) * 20}
            y={Math.floor(i / 10) * 20}
            width={18}
            height={18}
            rx={5}
            fill={`url(#${id}-${share})`}
          />
        ))}
      </svg>
      <ShareList id={id} shares={shares} />
      <p className='text-sm'>
        <strong>{percentText(encrypted?.value ?? 0, sumValues(shares))}</strong>{' '}
        de los bytes pasó por puertos que suelen ir cifrados.
      </p>
    </>
  )
}

export function XRay({ data }: { data: Network }) {
  const services = serviceShares(data)
  const directions = directionShares(data)
  const encryption = encryptionShares(data)
  const empty = (shares: Share[]) =>
    sumValues(shares) === 0 ? 'No hay bytes para repartir.' : null
  return (
    <div className='grid grid-cols-1 gap-4 lg:grid-cols-3'>
      <ChartCard
        title='Datos por servicio'
        help='red_reparto'
        look='¿Qué tipo de tráfico ocupa la mayor parte? Elegí un nombre de la lista para destacar su porción.'
        notProve={`El servicio sale del número de puerto, no del contenido. «${REST}» no tiene desglose: ahí puede haber cualquier servicio.`}
        empty={empty(services)}
        table={shareTable(services)}
      >
        <Donut label='Dona de datos por servicio' shares={services} />
      </ChartCard>
      <ChartCard
        title='Cuánto salió y cuánto entró'
        help='red_reparto'
        look='Visto desde la red interna: cuánto salió, cuánto entró y cuánto quedó adentro.'
        notProve='«Interno» sale de la dirección IP. Lo no interno incluye Internet y también multicast (difusión a un grupo), que no abandona la red; por eso puede diferir de Tendencias. Que salga mucho no demuestra una fuga de datos.'
        empty={empty(directions)}
        table={shareTable(directions)}
      >
        <Donut label='Dona de salida y entrada' shares={directions} />
      </ChartCard>
      <ChartCard
        title='Cifrado según el puerto'
        help='red_cifrado'
        look='Cada cuadro es el 1 % de los bytes (redondeado): cuánto fue por puertos de servicios que suelen ir cifrados.'
        notProve='Es una estimación por el número de puerto: no se revisó si el contenido iba cifrado. Un puerto «cifrado» puede llevar texto sin cifrar, y al revés.'
        empty={empty(encryption)}
        table={shareTable(encryption)}
      >
        <Waffle shares={encryption} />
      </ChartCard>
    </div>
  )
}
