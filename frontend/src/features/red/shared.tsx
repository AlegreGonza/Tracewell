// Piezas comunes de los dibujos de «Ver la red».
import { type ReactNode } from 'react'
import { seriesColor } from './svg'

// Trama de cada serie sobre su color, para no depender solo del color.
const TEXTURES = [
  null,
  'M0 8L8 0',
  'M4 4h.01',
  'M0 4h8',
  'M4 0v8',
  'M0 0l8 8M0 8L8 0',
]

/** `<pattern>` de cada serie: `fill={`url(#${id}-${i})`}`. */
export function Patterns({ id, names }: { id: string; names: string[] }) {
  return (
    <defs>
      {names.map((name, i) => (
        <pattern
          key={name}
          id={`${id}-${i}`}
          width='8'
          height='8'
          patternUnits='userSpaceOnUse'
        >
          <rect width='8' height='8' fill={seriesColor(name, i)} />
          {TEXTURES[i % TEXTURES.length] && (
            <path
              d={TEXTURES[i % TEXTURES.length]!}
              stroke='var(--card)'
              strokeWidth={2}
              strokeLinecap='round'
            />
          )}
        </pattern>
      ))}
    </defs>
  )
}

/** Muestra de la trama para las leyendas (va junto al nombre escrito). */
export function Swatch({ id, index }: { id: string; index: number }) {
  return (
    <svg aria-hidden='true' className='size-3.5 shrink-0 rounded-sm'>
      <rect width='100%' height='100%' fill={`url(#${id}-${index})`} />
    </svg>
  )
}

/** En pantallas angostas el dibujo se desplaza acá adentro, sin achicar las letras. */
export function Scroll({
  label,
  children,
}: {
  label: string
  children: ReactNode
}) {
  return (
    <div
      role='region'
      aria-label={`${label}, desplazable`}
      tabIndex={0}
      className='overflow-x-auto rounded-md border focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-hidden'
    >
      {children}
    </div>
  )
}
