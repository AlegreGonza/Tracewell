import { type z } from 'zod'
import { type iocStatusSchema } from '@/lib/api/schemas'
import { Badge } from '@/components/ui/badge'
import { EmptyState } from '@/components/empty-state'

type Status = z.infer<typeof iocStatusSchema>

const fmt = (n: number) => n.toLocaleString('es-AR')

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div className='rounded-lg border p-3'>
      <dt className='text-xs text-muted-foreground'>{label}</dt>
      <dd className='text-2xl font-semibold tabular-nums'>{fmt(value)}</dd>
    </div>
  )
}

/** Resumen de la lista cargada y de las sesiones que coinciden; o el estado vacío. */
export function IocStatus({ status }: { status: Status }) {
  if (!status.loaded) {
    return (
      <EmptyState title='Sin lista cargada'>
        Cargá un archivo de indicadores para marcar los equipos, las alertas y
        las sesiones de la captura que coinciden con ellos.
      </EmptyState>
    )
  }
  return (
    <div className='space-y-3' data-testid='ioc-status'>
      <p className='text-sm'>
        Lista cargada:{' '}
        <Badge variant='secondary' className='font-mono'>
          {status.source}
        </Badge>
      </p>
      <dl className='grid grid-cols-2 gap-3 md:grid-cols-4'>
        <Stat label='IP' value={status.ips} />
        <Stat label='Redes' value={status.networks} />
        <Stat label='Dominios' value={status.domains} />
        <Stat label='Sesiones que coinciden' value={status.sessions} />
      </dl>
      <p role='status' className='text-sm text-muted-foreground'>
        {status.sessions > 0
          ? `${fmt(status.sessions)} sesión(es) de la captura coinciden con la lista; las verás marcadas en Equipos, Alertas y Sesiones.`
          : 'Ninguna sesión de la captura coincide con la lista.'}
      </p>
    </div>
  )
}
