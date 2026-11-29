import { useEffect, useRef, useState } from 'react'
import { X } from 'lucide-react'
import { formatBytes, formatDuration, percent } from '@/lib/format'
import { cn } from '@/lib/utils'
import {
  useAnalyzeJob,
  type AnalyzePhase,
} from '@/context/analyze-job-provider'
import { Button } from '@/components/ui/button'

const fmt = new Intl.NumberFormat('es-AR')

function messageFor(phase: AnalyzePhase) {
  const intact = 'Lo que ya estaba cargado no cambió.'
  if (phase.name === 'cancelled') return `Análisis cancelado. ${intact}`
  if (phase.name === 'superseded') {
    return 'Este análisis se descartó: otra carga o un cierre posterior lo reemplazó. Se muestra lo que está vigente ahora.'
  }
  if (phase.name === 'error') {
    return `No se pudo analizar el archivo: ${phase.message} ${intact}`
  }
  return 'Analizando el archivo…'
}

/** Panel de avance del análisis de un archivo; visible en cualquier sección. */
export function AnalyzeProgress() {
  const { phase, ...job } = useAnalyzeJob()
  const panel = useRef<HTMLElement>(null)
  if (phase.name === 'idle') return null

  const running = phase.name === 'running'
  return (
    <section
      ref={panel}
      tabIndex={-1}
      aria-label='Análisis de archivo'
      className='m-4 mb-0 space-y-2 rounded-lg border bg-card p-3 text-sm text-card-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring'
    >
      <div className='flex items-start justify-between gap-2'>
        <p
          role='status'
          className={cn(
            'min-w-0 font-medium wrap-anywhere',
            phase.name === 'error' && 'text-destructive'
          )}
        >
          {messageFor(phase)}
        </p>
        {!running && (
          <Button
            variant='ghost'
            size='icon'
            className='size-6 shrink-0'
            aria-label='Cerrar aviso'
            onClick={job.dismiss}
          >
            <X />
          </Button>
        )}
      </div>
      {running && (
        <>
          <ProgressBar
            read={job.progress?.bytes_read ?? 0}
            total={job.progress?.total_bytes ?? 0}
          />
          <p className='flex flex-wrap gap-x-4 text-muted-foreground'>
            {job.progress && (
              <span>{fmt.format(job.progress.packets)} paquetes leídos</span>
            )}
            {job.startedAt !== null && <Elapsed since={job.startedAt} />}
          </p>
          <p className='text-xs text-muted-foreground'>
            El porcentaje es la parte del archivo ya leída, no el tiempo que
            falta: al llegar al 100 % todavía puede estar analizando. Lo que ya
            estaba cargado no cambia hasta que esto termine.
          </p>
          {job.pollError && (
            <div role='alert' className='space-y-2'>
              <p className='wrap-anywhere text-destructive'>
                No se pudo consultar el avance: {job.pollError} El análisis
                puede seguir en curso.
              </p>
              <Button variant='outline' size='sm' onClick={job.retry}>
                Volver a consultar
              </Button>
            </div>
          )}
          <Button
            variant='outline'
            size='sm'
            disabled={!job.canCancel}
            onClick={() => {
              panel.current?.focus() // el botón desaparece: el foco queda en el panel
              job.cancel()
            }}
          >
            Cancelar análisis
          </Button>
        </>
      )}
    </section>
  )
}

function ProgressBar({ read, total }: { read: number; total: number }) {
  // Sin tamaño total no hay porcentaje: la barra queda indeterminada
  const value =
    total > 0 ? Math.min(100, Math.floor(percent(read, total))) : undefined
  const text =
    value === undefined
      ? 'Preparando la lectura…'
      : `${value} % leído (${formatBytes(Math.min(read, total))} de ${formatBytes(total)})`

  return (
    <div className='space-y-1'>
      <div
        role='progressbar'
        aria-label='Lectura del archivo'
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={value}
        aria-valuetext={text}
        className='h-2 overflow-hidden rounded-full border bg-muted'
      >
        <div
          className={cn(
            'h-full bg-primary',
            value === undefined &&
              'animate-pulse opacity-40 motion-reduce:animate-none'
          )}
          style={{ width: `${value ?? 100}%` }}
        />
      </div>
      <p>{text}</p>
    </div>
  )
}

function Elapsed({ since }: { since: number }) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [])
  const seconds = Math.max(0, Math.floor((now - since) / 1000))
  return (
    <span>
      Tiempo transcurrido:{' '}
      {seconds < 60 ? `${seconds} s` : formatDuration(seconds)}
    </span>
  )
}
