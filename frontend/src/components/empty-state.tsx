import { type ReactNode } from 'react'

/** Lupa sobre un registro punteado con un «?»: no hay datos, no «todo en orden». */
function Art() {
  return (
    <svg
      viewBox='0 0 120 80'
      className='h-20 w-30 text-muted-foreground'
      fill='none'
      stroke='currentColor'
      strokeWidth={2}
      strokeLinecap='round'
      aria-hidden='true'
    >
      <rect x={14} y={8} width={62} height={64} rx={6} strokeDasharray='5 5' />
      <path d='M24 24h30M24 36h22M24 48h26' strokeDasharray='2 6' />
      <circle cx={76} cy={42} r={21} className='fill-background' />
      <path d='M91 58l16 15' strokeWidth={5} />
      <path d='M69 36a7 7 0 1 1 10 7c-2 1-3 2-3 5M76 54v.5' />
    </svg>
  )
}

/** Estado vacío ilustrado: dice qué falta y, en `children`, cómo no leerlo. */
export function EmptyState({
  title,
  children,
}: {
  title?: string
  children: ReactNode
}) {
  return (
    <div className='flex flex-col items-center gap-2 rounded-lg border border-dashed p-6 text-center'>
      <Art />
      {title && <p className='font-medium'>{title}</p>}
      <p className='max-w-md text-sm text-muted-foreground'>{children}</p>
    </div>
  )
}
