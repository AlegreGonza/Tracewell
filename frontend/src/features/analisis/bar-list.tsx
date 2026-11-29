import { type ReactNode } from 'react'

type Bar = {
  /** Texto visible con el nombre de la serie y el valor. */
  text: string
  value: number
  /** Segunda serie: rayada, para no depender del color. */
  striped?: boolean
}

type BarItem = { key: string; label: ReactNode; detail?: string; bars: Bar[] }

const STRIPES =
  'repeating-linear-gradient(45deg, var(--chart-3) 0 4px, transparent 4px 6px)'

/** Barras horizontales en una misma escala; cada valor también va escrito. */
export function BarList({ items }: { items: BarItem[] }) {
  const max = Math.max(...items.flatMap((i) => i.bars.map((b) => b.value)), 1)
  return (
    <ul className='space-y-3'>
      {items.map((item) => (
        <li key={item.key} className='text-sm'>
          <div className='flex flex-wrap justify-between gap-x-2'>
            <span className='min-w-0 font-medium break-all'>{item.label}</span>
            {item.detail && (
              <span className='min-w-0 break-words text-muted-foreground'>
                {item.detail}
              </span>
            )}
          </div>
          {item.bars.map((bar, i) => (
            <div key={i} className='mt-1'>
              <span className='text-xs text-muted-foreground'>{bar.text}</span>
              <div className='h-2 rounded bg-muted' aria-hidden='true'>
                <div
                  className='h-2 rounded'
                  style={{
                    // Un valor chico junto a uno enorme igual se ve; el 0, no.
                    width:
                      bar.value > 0
                        ? `${Math.max((bar.value / max) * 100, 1)}%`
                        : 0,
                    background: bar.striped ? STRIPES : 'var(--chart-1)',
                  }}
                />
              </div>
            </div>
          ))}
        </li>
      ))}
    </ul>
  )
}
