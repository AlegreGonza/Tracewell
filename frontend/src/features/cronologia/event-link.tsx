import { type z } from 'zod'
import { Link } from '@tanstack/react-router'
import { type caseTimelineSchema } from '@/lib/api/schemas'
import { cn } from '@/lib/utils'
import { LINK } from '@/features/analisis/styles'

type CaseEvent = z.infer<typeof caseTimelineSchema>['items'][number]

/** La alerta o la sesión exacta del hecho; nada si el hecho no trae identificador. */
export function EventLink({
  event,
  className,
}: {
  event: CaseEvent
  className?: string
}) {
  if (event.id != null) {
    return (
      <Link
        to='/capturas/alertas'
        search={{ alerta: event.id }}
        aria-label={`Ver la alerta: ${event.title}`}
        className={cn(LINK, className)}
      >
        Ver la alerta
      </Link>
    )
  }
  if (event.session_id == null) return null
  return (
    <Link
      to='/capturas/sesiones'
      search={{ sesion: event.session_id, page: 1, size: 50 }}
      aria-label={`Ver la sesión ${event.session_id}: ${event.title}`}
      className={cn(LINK, className)}
    >
      Ver la sesión {event.session_id}
    </Link>
  )
}
