import { useState } from 'react'
import { Link } from '@tanstack/react-router'
import { moveBetweenLinks } from './roving'

type Bin = {
  /** Nombre accesible del enlace. */
  label: string
  /** Filtros de Sesiones para ese tramo. */
  search: { ip?: string; from: number; to?: number }
}

/** Con más tramos que esto la cifra no entra en la celda. */
const MAX_NUMBERED = 16

type StripProps = {
  /** Celdas de alto completo: el valor va en la intensidad. */
  cells?: boolean
  /** Un valor por tramo de tiempo, en orden. */
  values: number[]
  /** Escala común a todas las filas. */
  max: number
  label: string
  titleAt: (i: number) => string
  bin: (i: number) => Bin
  className: string
}

/** Fila de marcas en el tiempo: altura e intensidad según el valor. Cada marca es un enlace. */
export function Strip({
  values,
  max,
  label,
  titleAt,
  bin,
  className,
  cells = false,
}: StripProps) {
  const slot = 100 / values.length
  const used = values.flatMap((v, i) => (v > 0 ? [i] : []))
  const [active, setActive] = useState<number>()
  // Una sola parada de Tab por fila: son hasta 48 tramos y 12 filas.
  const tabStop =
    active !== undefined && used.includes(active) ? active : used[0]

  return (
    <div className='relative' onKeyDown={moveBetweenLinks}>
      {/* En % y sin viewBox: no se deforma ni desborda en pantallas angostas. */}
      <svg
        role='img'
        aria-label={label}
        className='block h-8 w-full overflow-hidden rounded border bg-muted/30'
      >
        {used.map((i) => {
          const ratio = Math.min(values[i] / max, 1)
          const height = cells ? 100 : Math.max(ratio * 100, 15)
          return (
            <g key={i}>
              <rect
                x={`${i * slot}%`}
                y={`${100 - height}%`}
                width={`${slot * 0.92}%`}
                height={`${height}%`}
                rx={cells ? 6 : undefined}
                fillOpacity={cells ? 0.16 + 0.5 * ratio : 0.45 + 0.55 * ratio}
                className={className}
              />
              {cells && values.length <= MAX_NUMBERED && (
                <text
                  x={`${(i + 0.46) * slot}%`}
                  y='50%'
                  dominantBaseline='central'
                  textAnchor='middle'
                  className='fill-foreground text-[11px] font-semibold'
                >
                  {values[i]}
                </text>
              )}
            </g>
          )
        })}
      </svg>
      {used.map((i) => (
        // Toda la altura de la fila es clicable, por baja que sea la marca.
        <Link
          key={i}
          to='/capturas/sesiones'
          search={{ ...bin(i).search, page: 1, size: 50 }}
          aria-label={bin(i).label}
          title={titleAt(i)}
          tabIndex={i === tabStop ? 0 : -1}
          onFocus={() => setActive(i)}
          className='absolute inset-y-0 rounded-xs hover:bg-foreground/15 focus-visible:z-10 focus-visible:ring-2 focus-visible:ring-foreground focus-visible:outline-hidden'
          style={{ left: `${i * slot}%`, width: `${slot}%` }}
        />
      ))}
    </div>
  )
}
