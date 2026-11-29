// La escena de la historia: dos extremos y lo que la alerta dice del tráfico.
import { type Alert } from '@/lib/api/schemas'
import { formatBytes, formatEndpoint } from '@/lib/format'
import { useMotion } from '@/hooks/use-motion'
import { Button } from '@/components/ui/button'
import { NodeIcon } from '@/components/node-icon'
import { short } from '@/features/red/svg'

const PACKETS = 6
const SECONDS = 3.2
const BAR = 170

const bytes = (v: unknown) =>
  typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : null

function End({ x, label, ip }: { x: number; label: string; ip: string }) {
  return (
    <g>
      <circle cx={x} cy={80} r={52} className='fill-card stroke-border' />
      <NodeIcon kind='equipo' x={x} y={80} size={56} />
      <text
        x={x}
        y={154}
        textAnchor='middle'
        className='fill-foreground text-[15px] font-semibold'
      >
        {label}
      </text>
      <text
        x={x}
        y={174}
        textAnchor='middle'
        className='fill-muted-foreground font-mono text-[13px]'
      >
        {short(ip, 23)}
        <title>{ip}</title>
      </text>
    </g>
  )
}

/** Cambia con trazo, símbolo y luces según el paso; el texto dice lo mismo. */
export function StoryScene({
  alert,
  step,
  title,
}: {
  alert: Alert
  step: number
  title: string
}) {
  const { ref: motionRef, ...motion } = useMotion()
  const sent = bytes(alert.evidence.bytes_sent)
  const received = bytes(alert.evidence.bytes_received)
  const volumes = [
    { name: 'Enviado', value: sent, className: 'fill-sev-high' },
    { name: 'Recibido', value: received, className: 'fill-flow-plain' },
  ].flatMap((v) => (v.value === null ? [] : [{ ...v, value: v.value }]))
  const max = Math.max(1, ...volumes.map((v) => v.value))
  const mark = step === 3 ? '?' : null
  const flowing = step === 1 || step === 2
  return (
    <div className='space-y-2'>
      <div className='overflow-x-auto'>
        <svg
          ref={motionRef}
          viewBox={`0 0 460 ${step === 1 && volumes.length ? 250 : 190}`}
          className='mx-auto block h-auto w-full max-w-2xl text-foreground'
          role='img'
          aria-label={`Dibujo del paso ${step + 1}: ${title}`}
        >
          <End x={80} label='Origen' ip={formatEndpoint(alert.src_ip)} />
          <End x={380} label='Destino' ip={formatEndpoint(alert.dst_ip)} />
          <g className='stroke-sev-high' fill='none'>
            <path
              d='M142 80H300'
              strokeWidth={3 + (flowing ? 5 : 0)}
              strokeDasharray={step === 0 ? '12 9' : undefined}
              opacity={flowing ? 0.65 : 1}
            />
          </g>
          <path d='M298 62l28 18-28 18z' className='fill-sev-high' />
          {flowing &&
            motion.allowed &&
            Array.from({ length: PACKETS }, (_, i) => (
              <g key={i} aria-hidden='true' data-packet>
                <circle r={11} className='fill-foreground/20' />
                <circle r={5} className='fill-foreground' />
                <animateMotion
                  dur={`${SECONDS}s`}
                  begin={`-${(i * SECONDS) / PACKETS}s`}
                  repeatCount='indefinite'
                  path='M148 80H296'
                />
              </g>
            ))}
          {mark && (
            <g aria-hidden='true'>
              <circle
                cx={228}
                cy={80}
                r={30}
                strokeWidth={6}
                className='fill-card stroke-foreground'
              />
              <path
                d='M250 102l22 24'
                strokeWidth={10}
                strokeLinecap='round'
                className='stroke-foreground'
              />
              <text
                x={228}
                y={91}
                textAnchor='middle'
                className='fill-foreground text-3xl font-bold'
              >
                {mark}
              </text>
            </g>
          )}
          {step === 1 &&
            volumes.map((v, i) => {
              const width = Math.max((v.value / max) * BAR, 3)
              const y = 194 + i * 26
              return (
                <g key={v.name}>
                  <rect
                    x={60}
                    y={y}
                    width={width}
                    height={16}
                    rx={5}
                    className={v.className}
                  />
                  <text
                    x={70 + width}
                    y={y + 13}
                    className='fill-foreground text-[13px]'
                  >
                    {v.name} {formatBytes(v.value)}
                  </text>
                </g>
              )
            })}
        </svg>
      </div>
      {flowing && motion.allowed && (
        <div className='flex flex-wrap items-center gap-2'>
          <Button
            type='button'
            variant='outline'
            size='sm'
            onClick={motion.toggle}
          >
            {motion.running ? 'Frenar las luces' : 'Mover las luces'}
          </Button>
          <span className='text-xs text-muted-foreground'>
            Las luces solo marcan el sentido de origen a destino: no son
            paquetes ni muestran su ritmo.
          </span>
        </div>
      )}
    </div>
  )
}
