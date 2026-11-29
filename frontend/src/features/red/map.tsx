import { useEffect, useState } from 'react'
import { Pause, Play } from 'lucide-react'
import { type Network } from '@/lib/api/schemas'
import { formatBytes, formatTime } from '@/lib/format'
import { useMotion } from '@/hooks/use-motion'
import { Button } from '@/components/ui/button'
import { Notice } from '@/components/notice'
import { StatCard } from '@/components/stat-card'
import { ChartCard } from '@/features/analisis/chart-card'
import { num, plural } from '@/features/analisis/format'
import { SessionsLink } from '@/features/analisis/sessions-link'
import {
  activeFlows,
  figures,
  hasAlert,
  hostTotals,
  mapLayout,
  type Flow,
} from './data'
import { flowTable } from './flow-table'
import { MapDrawing } from './map-drawing'
import { READOUT } from './svg'

const STEP_MS = 800

const flowCount = (n: number) =>
  plural(n, 'flujo detallado', 'flujos detallados')

function summary(flows: Flow[], ip: string | null) {
  const who = ip ?? 'Toda la red'
  const mine = ip
    ? flows.filter((f) => f.client === ip || f.server === ip)
    : flows
  if (mine.length === 0) {
    return {
      who,
      text: 'sin flujos detallados en este tramo.',
      warning: '',
      flagged: false,
    }
  }
  let bytes: string
  if (ip) {
    const host = hostTotals(mine).find((h) => h.ip === ip)!
    const peers = [
      ...new Set(mine.map((f) => (f.client === ip ? f.server : f.client))),
    ]
    const more = peers.length > 5 ? ` y ${num(peers.length - 5)} más` : ''
    bytes = `envió ${formatBytes(host.sent)} y recibió ${formatBytes(host.received)}. Habló con ${peers.slice(0, 5).join(', ')}${more}`
  } else {
    const sum = (k: 'sent' | 'received') => mine.reduce((a, f) => a + f[k], 0)
    bytes = `quienes iniciaron enviaron ${formatBytes(sum('sent'))} y recibieron ${formatBytes(sum('received'))}`
  }
  const alerts = [...new Set(mine.flatMap((f) => f.alerts))]
  const flagged = mine.filter(hasAlert).length
  const warning = flagged
    ? `! ${plural(flagged, 'flujo con alerta', 'flujos con alerta')}${alerts.length ? `: ${alerts.slice(0, 5).join('; ')}` : ''}.`
    : 'Sin alertas en estos flujos, lo que no garantiza que sean seguros.'
  return {
    who,
    text: `${flowCount(mine.length)}; ${bytes}.`,
    warning,
    flagged: flagged > 0,
  }
}

function Legend({ lights }: { lights: boolean }) {
  const items = [
    {
      text: 'Puerto de un servicio cifrado (línea continua)',
      color: 'var(--chart-1)',
    },
    {
      text: 'Sin cifrar u otro puerto (guiones)',
      color: 'var(--flow-plain)',
      dash: '6 4',
    },
    {
      text: '! Con alerta (línea y marca)',
      color: 'var(--sev-high)',
    },
  ]
  return (
    <ul
      aria-label='Referencias del mapa'
      className='flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground'
    >
      {items.map((it) => (
        <li key={it.text} className='flex items-center gap-1.5'>
          <svg aria-hidden='true' width='28' height='8'>
            <path
              d='M0 4H28'
              stroke={it.color}
              strokeWidth={3}
              strokeDasharray={it.dash}
            />
          </svg>
          {it.text}
        </li>
      ))}
      {lights && (
        <>
          <li>● Luz redonda: bytes de quien inició.</li>
          <li>◇ Rombo hueco: respuesta.</li>
          <li>Las luces indican el sentido, no paquetes ni su velocidad.</li>
        </>
      )}
    </ul>
  )
}

export function LiveMap({ data }: { data: Network }) {
  const [selected, setSelected] = useState<string | null>(null)
  // null = toda la captura.
  const [bin, setBin] = useState<number | null>(null)
  const [playing, setPlaying] = useState(false)
  const { ref: motionRef, ...motion } = useMotion()
  const { start, bin_seconds, outbound } = data.series
  const last = outbound.length - 1
  const canPlay = start !== null && last > 0
  const running = playing && bin !== null && bin < last

  useEffect(() => {
    if (!running) return
    const timer = setTimeout(() => setBin(bin! + 1), STEP_MS)
    return () => clearTimeout(timer)
  }, [running, bin])

  const visible = bin === null ? data.flows : activeFlows(data, bin)
  // Sale de toda la captura: los nodos no saltan al reproducir.
  const layout = mapLayout(data.flows)
  const { hiddenNodes, hiddenFlows } = layout
  const read = summary(visible, selected)
  const counted = figures(
    selected
      ? visible.filter((f) => f.client === selected || f.server === selected)
      : visible
  )
  const when =
    bin === null || start === null
      ? 'Toda la captura'
      : `Tramo ${bin + 1} de ${last + 1}, desde las ${formatTime(start + bin * bin_seconds)}`

  function toggle() {
    if (running) return setPlaying(false)
    if (bin === null || bin >= last) setBin(0)
    setPlaying(true)
  }

  return (
    <ChartCard
      title='Mapa vivo: quién habló con quién'
      help='red_mapa'
      look='¿Qué equipos concentran el tráfico y cuáles tienen alertas? Más grueso es más bytes. Elegí un equipo (clic, o Tab y Enter) para ver su resumen. Al reproducir se ve qué conversaciones estaban abiertas en cada tramo.'
      notProve='El punto central no es un router detectado: la captura no muestra por dónde pasó cada paquete ni qué tipo de equipo es cada IP. «Interno» sale de la dirección IP; «no interno» incluye Internet y multicast (difusión a un grupo). Una línea entre el primer y el último paquete no significa que hubiera tráfico todo ese tiempo, y su grosor es el total de la captura, no el del tramo. El cifrado se estima por el puerto.'
      empty={
        data.flows.length === 0 ? 'No hay conversaciones para dibujar.' : null
      }
      table={flowTable(data)}
    >
      {(hiddenNodes > 0 || hiddenFlows > 0) && (
        <Notice>
          Para que se pueda leer, el mapa deja sin dibujar {num(hiddenNodes)}{' '}
          equipos y {num(hiddenFlows)} flujos de los detallados (prioriza los
          que tienen alerta y los de más tráfico). Están en la tabla.
        </Notice>
      )}
      <div className='space-y-1'>
        <div className='grid grid-cols-2 gap-3 lg:grid-cols-4'>
          <StatCard label='Conexiones' value={num(counted.sessions)} />
          <StatCard label='Salió de la red' value={formatBytes(counted.out)} />
          <StatCard
            label='Entró a la red'
            value={formatBytes(counted.into)}
            className='text-flow-plain'
          />
          <StatCard
            label='Flujos con alerta'
            value={num(counted.alerted)}
            className='text-sev-high'
          />
        </div>
        <p className='text-xs text-muted-foreground'>
          Cifras de los flujos detallados que se miran (selección y tramo). Lo
          interno entre sí no cuenta como salida ni entrada. En un tramo suman
          el total de cada flujo abierto en él, no solo lo de ese momento.
        </p>
      </div>
      <div className='flex flex-wrap items-center justify-between gap-2'>
        <Legend lights={motion.allowed} />
        {motion.allowed && (
          <Button size='sm' variant='outline' onClick={motion.toggle}>
            {motion.running ? 'Frenar las luces' : 'Mover las luces'}
          </Button>
        )}
      </div>
      <MapDrawing
        layout={layout}
        flows={data.flows}
        visible={visible}
        bin={bin}
        selected={selected}
        onSelect={setSelected}
        svgRef={motionRef}
        lights={motion.allowed}
        moving={motion.running}
      />
      <div className='tw-panel flex flex-wrap items-center gap-2 p-3'>
        <Button size='sm' onClick={toggle} disabled={!canPlay}>
          {running ? <Pause /> : <Play />}
          {running ? 'Pausar' : 'Reproducir'}
        </Button>
        <input
          type='range'
          aria-label='Tramo de la captura'
          aria-valuetext={when}
          min={0}
          max={Math.max(last, 0)}
          value={bin ?? 0}
          disabled={!canPlay}
          onChange={(event) => {
            setPlaying(false)
            setBin(Number(event.target.value))
          }}
          className='min-w-40 flex-1 accent-primary'
        />
        <Button
          size='sm'
          variant='outline'
          onClick={() => {
            setPlaying(false)
            setBin(null)
            setSelected(null)
          }}
        >
          Ver todo
        </Button>
        <span className='w-full text-xs text-muted-foreground'>
          {canPlay
            ? when
            : 'Sin datos de tiempo suficientes para reproducir la captura.'}
        </span>
      </div>
      {/* Mientras reproduce no se anuncia cada paso al lector de pantalla. */}
      <p
        role='status'
        aria-live={running ? 'off' : 'polite'}
        className={READOUT}
      >
        <strong>{read.who}:</strong> {read.text}{' '}
        <span className={read.flagged ? 'text-sev-high' : undefined}>
          {read.warning}
        </span>
      </p>
      {selected && (
        <p className='text-sm'>
          <SessionsLink
            name={`Ver sesiones de ${selected}`}
            label={`Ver sesiones de ${selected}`}
            ip={selected}
          />
        </p>
      )}
    </ChartCard>
  )
}
