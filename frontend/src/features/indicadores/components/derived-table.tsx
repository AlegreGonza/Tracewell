import { useMemo } from 'react'
import { useAlerts } from '@/lib/api/queries'
import { type Alert } from '@/lib/api/schemas'
import { useCapture } from '@/context/capture-provider'
import { EmptyState } from '@/components/empty-state'
import { Notice } from '@/components/notice'
import { QueryBoundary } from '@/components/query-boundary'
import { ReadingNotes } from '@/components/reading-notes'
import { CopyFilterButton } from '@/features/alertas/components/copy-filter-button'
import { num } from '@/features/analisis/format'
import { deriveIndicators } from '../derived'

const MAX_ROWS = 100
const MAX_NAMES = 4

function Rows({ alerts }: { alerts: Alert[] }) {
  const { items, rejected } = useMemo(() => deriveIndicators(alerts), [alerts])
  const left = items.length - MAX_ROWS
  return (
    <div className='space-y-3'>
      {rejected > 0 && (
        <Notice>
          Se omitieron {num(rejected)} valores porque no tienen una forma válida
          para su tipo. Se pueden ver como texto en la evidencia de cada alerta.
        </Notice>
      )}
      {items.length === 0 ? (
        <EmptyState title='No hay indicadores para listar.'>
          Salen solo de las alertas. Que no haya ninguno no significa que la
          captura esté limpia.
        </EmptyState>
      ) : (
        <div
          role='region'
          aria-label='Tabla de indicadores (se desplaza horizontalmente)'
          tabIndex={0}
          className='overflow-x-auto rounded-md border focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-hidden'
        >
          <table
            aria-label='Indicadores de las alertas'
            className='w-full min-w-xl text-sm'
          >
            <thead>
              <tr className='border-b text-start'>
                {[
                  'Tipo',
                  'Valor',
                  'Visto como',
                  'Visto en',
                  'Alertas',
                  'Copiar',
                ].map((h) => (
                  <th key={h} scope='col' className='p-2 text-start'>
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {items.slice(0, MAX_ROWS).map((item) => (
                <tr
                  key={`${item.type} ${item.value}`}
                  className='border-b align-top last:border-0'
                >
                  <td className='p-2'>{item.type}</td>
                  <th
                    scope='row'
                    className='max-w-64 min-w-36 p-2 text-start font-mono text-xs wrap-anywhere'
                  >
                    {item.value}
                  </th>
                  <td className='p-2'>{item.seen.join(', ')}</td>
                  <td className='min-w-44 p-2 font-mono text-xs'>
                    {item.where.map((w) => (
                      <span key={w} className='block wrap-break-word'>
                        {w}
                      </span>
                    ))}
                  </td>
                  <td className='p-2'>
                    {item.alerts.slice(0, MAX_NAMES).join(', ')}
                    {item.alerts.length > MAX_NAMES &&
                      ` y ${num(item.alerts.length - MAX_NAMES)} más`}
                  </td>
                  <td className='p-2'>
                    <div className='flex max-w-80 items-start gap-1.5'>
                      <CopyFilterButton
                        filter={item.value}
                        label='Valor'
                        name={`Copiar valor ${item.value}`}
                      />
                      {item.filter ? (
                        <CopyFilterButton
                          filter={item.filter}
                          label='Filtro'
                          name={`Copiar filtro de Wireshark de ${item.value}`}
                        />
                      ) : (
                        <p className='text-xs text-muted-foreground'>
                          Sin filtro de Wireshark
                        </p>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {left > 0 && (
        <p className='text-sm text-muted-foreground'>
          Se muestran {num(MAX_ROWS)} indicadores y quedan {num(left)} fuera.
        </p>
      )}
    </div>
  )
}

function FromAlerts() {
  const query = useAlerts()
  return (
    <QueryBoundary query={query}>
      {(alerts) => <Rows alerts={alerts} />}
    </QueryBoundary>
  )
}

/** Indicadores sacados de las alertas, para buscarlos en otras herramientas. */
export function DerivedIndicators() {
  const { hasCapture } = useCapture()
  return (
    <div className='space-y-3'>
      <ReadingNotes
        look='¿Qué direcciones, nombres y huellas conviene buscar en otras herramientas? Fijate en «Visto como» para saber qué papel tuvo cada valor.'
        notProve='Que un valor figure acá no significa que sea malicioso: puede ser tu propio equipo, la víctima o un servidor legítimo. Solo salen de las alertas (y de las muestras que traen), no de toda la captura.'
      />
      {hasCapture ? (
        <FromAlerts />
      ) : (
        <p className='text-sm text-muted-foreground'>
          Abrí una captura para ver los indicadores de sus alertas.
        </p>
      )}
    </div>
  )
}
