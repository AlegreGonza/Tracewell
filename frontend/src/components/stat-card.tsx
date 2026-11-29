import { useId } from 'react'
import { cn } from '@/lib/utils'

/** Una cifra grande con su rótulo. */
export function StatCard({
  label,
  value,
  className,
}: {
  label: string
  value: string
  className?: string
}) {
  const id = useId()
  return (
    <div role='group' aria-labelledby={id} className='tw-panel px-4 py-3'>
      <span id={id} className='block text-xs text-muted-foreground'>
        {label}
      </span>
      <strong
        className={cn('block text-2xl break-words tabular-nums', className)}
      >
        {value}
      </strong>
    </div>
  )
}
