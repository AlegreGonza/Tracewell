import { useSessions } from '@/lib/api/queries'
import { type Alert } from '@/lib/api/schemas'
import { type Related } from '../story'

/** Sesiones de la IP de origen que también tocan el destino de la alerta. */
export function useRelatedSessions(alert: Alert) {
  const src = alert.src_ip
  const query = useSessions(
    { ip: src ?? undefined, limit: 200 },
    { enabled: !!src }
  )
  const related: Related | undefined = query.data && {
    items: query.data.items.filter(
      (s) =>
        !alert.dst_ip || s.src_ip === alert.dst_ip || s.dst_ip === alert.dst_ip
    ),
    unchecked: Math.max(query.data.total - query.data.items.length, 0),
  }
  return { related, isError: query.isError }
}
