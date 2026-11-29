// «Beaconing» e «Historia de una alerta» a pantalla completa, con selector.
import { type Alert } from '@/lib/api/schemas'
import { formatEndpoint } from '@/lib/format'
import { EmptyState } from '@/components/empty-state'
import { num } from '@/features/analisis/format'
import { NativeSelect } from '@/features/equipos/components/native-select'
import { findAlert } from '../attack'
import { AlertStory } from './alert-story'
import { isBeacon } from './beacon-format'
import { BeaconSection } from './beacon-section'

const MAX_OPTIONS = 200

export function AlertFocus({
  view,
  alerts,
  chosen,
  onChoose,
}: {
  view: 'beaconing' | 'historia'
  alerts: Alert[]
  chosen?: number | string
  onChoose: (id: number) => void
}) {
  const usable = view === 'beaconing' ? alerts.filter(isBeacon) : alerts
  if (usable.length === 0) {
    return (
      <EmptyState title='Ninguna alerta de ritmo en esta captura.'>
        Eso no significa que no haya conexiones periódicas: la regla pide un
        mínimo de datos y de regularidad.
      </EmptyState>
    )
  }
  const found = findAlert(usable, chosen)
  const alert = found ?? usable[0]
  const listed = usable.slice(0, MAX_OPTIONS)
  if (!listed.includes(alert)) listed.push(alert)
  return (
    <div className='space-y-4'>
      <NativeSelect
        label='Alerta'
        className='max-w-[min(32rem,70vw)] min-w-0'
        value={alert.id}
        onChange={(e) => onChoose(Number(e.target.value))}
      >
        {listed.map((a) => (
          <option key={a.id} value={a.id}>
            {a.name}: {formatEndpoint(a.src_ip)} → {formatEndpoint(a.dst_ip)}
          </option>
        ))}
      </NativeSelect>
      {usable.length > MAX_OPTIONS && (
        <p className='text-xs text-muted-foreground'>
          El selector lista {num(MAX_OPTIONS)} de {num(usable.length)} alertas;
          las demás se abren desde la tabla.
        </p>
      )}
      <div className='tw-panel min-w-0 p-4'>
        {view === 'beaconing' ? (
          <BeaconSection key={alert.id} alert={alert} defaultOpen />
        ) : (
          <AlertStory key={alert.id} alert={alert} />
        )}
      </div>
    </div>
  )
}
