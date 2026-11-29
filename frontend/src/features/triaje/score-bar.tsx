import { type Triage } from '@/lib/api/schemas'
import { cn } from '@/lib/utils'

// Color por tipo de señal; el número (y el nombre) la identifican sin él.
const COLORS: Readonly<Record<string, string>> = {
  alert_critical: 'border-sev-critical bg-sev-critical/40',
  alert_high: 'border-sev-high bg-sev-high/40',
  alert_medium: 'border-sev-medium bg-sev-medium/40',
  alert_low: 'border-sev-low bg-sev-low/40',
  ioc: 'border-chart-5 bg-chart-5/40',
  external_upload: 'border-chart-4 bg-chart-4/40',
  remote_access_external: 'border-flow-plain bg-flow-plain/40',
}

const color = (key: string) => COLORS[key] ?? 'border-border bg-muted'
const mark = (signal: number) => (signal < 0 ? '?' : String(signal + 1))

const BOX =
  'flex h-5 items-center justify-center overflow-hidden rounded-sm border-2 font-mono text-[0.65rem] font-semibold text-foreground'

export function Swatch({ signal, kind }: { signal: number; kind: string }) {
  return (
    <span aria-hidden='true' className={cn(BOX, 'w-5 shrink-0', color(kind))}>
      {mark(signal)}
    </span>
  )
}

type ScoreBarProps = {
  parts: Triage['items'][number]['parts']
  signal: (key: string) => number
  top: number
}

/** De dónde sale cada punto; el largo total se compara con `top`. */
export function ScoreBar({ parts, signal, top }: ScoreBarProps) {
  return (
    <div
      role='img'
      aria-label={`De dónde salen los puntos: ${parts.map((p) => `${p.label} +${p.points}`).join(', ')}`}
      className='flex gap-0.5'
    >
      {parts.map((part, i) => (
        <span
          key={i}
          data-part
          title={`${part.label}: +${part.points}`}
          className={cn(BOX, 'min-w-3', color(part.key))}
          style={{ width: `${(part.points / Math.max(top, 1)) * 100}%` }}
        >
          {mark(signal(part.key))}
        </span>
      ))}
    </div>
  )
}
