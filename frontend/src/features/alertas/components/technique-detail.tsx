import { ExternalLink } from 'lucide-react'
import { type Alert } from '@/lib/api/schemas'
import { formatEndpoint, formatTime } from '@/lib/format'
import { Button } from '@/components/ui/button'
import { num } from '@/features/analisis/format'
import { LINK } from '@/features/analisis/styles'
import {
  NO_TACTIC,
  NO_TECHNIQUE,
  techniqueUrl,
  type TacticColumn,
  type TechniqueGroup,
} from '../attack'
import { evidenceFacts } from '../evidence'

const MAX_ALERTS = 5

type TechniqueDetailProps = {
  column: TacticColumn
  technique: TechniqueGroup
  alerts: readonly Alert[]
  onOpen: (id: number) => void
}

/** La técnica elegida en la matriz: reglas, evidencia, enlace oficial y límites. */
export function TechniqueDetail({
  column,
  technique,
  alerts,
  onOpen,
}: TechniqueDetailProps) {
  const hits = alerts.filter(
    (a) =>
      (a.mitre_tactic ?? NO_TACTIC) === column.key &&
      (a.mitre_technique ?? NO_TECHNIQUE) === technique.id
  )
  const rest = hits.length - MAX_ALERTS
  return (
    <section
      aria-label='Detalle de la técnica'
      className='grid gap-3 text-sm break-words lg:grid-cols-3'
    >
      <div className='tw-panel min-w-0 space-y-2 p-4'>
        <div>
          <h3 className='font-semibold'>
            {technique.id === NO_TECHNIQUE ? 'Sin técnica' : technique.id} ·{' '}
            {technique.name}
          </h3>
          <p className='text-muted-foreground'>Táctica: {column.label}</p>
        </div>
        {technique.id !== NO_TECHNIQUE && (
          <a
            href={techniqueUrl(technique.id)}
            target='_blank'
            rel='noopener noreferrer'
            className={`inline-flex items-center gap-1 ${LINK}`}
          >
            Ver {technique.id} en attack.mitre.org (pestaña nueva)
            <ExternalLink className='size-3' aria-hidden='true' />
          </a>
        )}
        <p>
          <strong>Reglas de Tracewell:</strong> {technique.rules.join(', ')}
        </p>
      </div>
      <div className='tw-panel min-w-0 space-y-1.5 p-4'>
        <h4 className='font-semibold'>Evidencia en esta captura</h4>
        {hits.length === 0 ? (
          <p className='text-muted-foreground'>
            Ninguna alerta de esta técnica en lo que se está mostrando.
          </p>
        ) : (
          <ul className='space-y-2'>
            {hits.slice(0, MAX_ALERTS).map((a) => (
              <li
                key={a.id}
                className='space-y-1 rounded-md border bg-card p-2'
              >
                <p className='font-medium'>{a.name}</p>
                <p className='font-mono text-xs break-all'>
                  {formatEndpoint(a.src_ip)} → {formatEndpoint(a.dst_ip)} ·{' '}
                  {formatTime(a.first_ts)}
                </p>
                <p className='text-xs text-muted-foreground'>
                  {evidenceFacts(a.evidence).slice(0, 3).join(' · ')}
                </p>
                <Button
                  type='button'
                  variant='outline'
                  size='sm'
                  onClick={() => onOpen(a.id)}
                >
                  Ver la alerta
                  <span className='sr-only'>
                    {' '}
                    {a.name} de {a.src_ip}
                  </span>
                </Button>
              </li>
            ))}
          </ul>
        )}
        {rest > 0 && (
          <p className='text-muted-foreground'>
            Quedan {num(rest)} alertas fuera de esta lista; están en la tabla.
          </p>
        )}
      </div>
      <p className='tw-panel min-w-0 p-4 text-muted-foreground'>
        <strong className='text-foreground'>Qué no prueba:</strong> es la
        técnica que la regla tiene asignada. No confirma que alguien la haya
        usado ni que las etapas estén conectadas. Que no haya alertas no
        significa que no haya ocurrido.
      </p>
    </section>
  )
}
