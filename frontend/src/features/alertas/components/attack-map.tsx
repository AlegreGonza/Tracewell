import { useState } from 'react'
import { useRules } from '@/lib/api/queries'
import { type Alert, type Severity } from '@/lib/api/schemas'
import { SEVERITY_LABEL } from '@/lib/severity'
import { cn } from '@/lib/utils'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { HelpTip } from '@/components/help-tip'
import { SeverityBadge } from '@/components/severity-badge'
import { num, plural } from '@/features/analisis/format'
import {
  buildAttackColumns,
  NO_TACTIC,
  NO_TECHNIQUE,
  RULE_TECHNIQUES,
  type TacticColumn,
  type TechniqueGroup,
} from '../attack'
import { TechniqueDetail } from './technique-detail'

const MAX_UNMAPPED = 5
const MAX_TILE_RULES = 2
const FOCUS =
  'focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-hidden'

const tileKey = (column: TacticColumn, t: TechniqueGroup) =>
  `${column.key}|${t.id}`

type TileProps = {
  technique: TechniqueGroup
  pressed: boolean
  onClick: () => void
}

/** Activa e inactiva se distinguen por texto, signo y borde; el color solo acompaña. */
function Tile({ technique: t, pressed, onClick }: TileProps) {
  const id = t.id === NO_TECHNIQUE ? 'Sin técnica' : t.id
  const status = t.severity
    ? `activa, ${plural(t.count, 'alerta', 'alertas')}, severidad ${SEVERITY_LABEL[t.severity].toLowerCase()}`
    : 'sin alertas en esta captura'
  return (
    <button
      type='button'
      aria-pressed={pressed}
      aria-label={`${id} ${t.name}: ${status}`}
      onClick={onClick}
      className={cn(
        'block w-full rounded-xl border p-2 text-start text-xs hover:bg-accent',
        t.severity
          ? 'tw-glow-alert border-2 border-sev-high bg-sev-high/10'
          : 'border-dashed text-muted-foreground',
        pressed && 'ring-2 ring-ring',
        FOCUS
      )}
    >
      <span className='block font-mono font-bold'>{id}</span>
      {t.rules.slice(0, MAX_TILE_RULES).map((rule) => (
        <span key={rule} className='block font-medium'>
          {rule}
        </span>
      ))}
      {t.rules.length > MAX_TILE_RULES && (
        <span className='block'>
          y {num(t.rules.length - MAX_TILE_RULES)} más
        </span>
      )}
      <span className='block text-[0.7rem] text-muted-foreground'>
        {t.name}
      </span>
      {t.severity ? (
        <span className='mt-1 flex flex-wrap items-center gap-1 font-semibold'>
          <span>! Activa ×{num(t.count)}</span>
          <SeverityBadge
            severity={t.severity}
            className='px-1.5 py-0 text-[0.65rem]'
          />
        </span>
      ) : (
        <span className='mt-1 block'>Sin alertas</span>
      )}
    </button>
  )
}

type AttackMapProps = {
  alerts: readonly Alert[]
  /** Filtro de severidad activo: «sin alertas» vale solo para esa severidad. */
  severity?: Severity
  tactic?: string
  technique?: string
  /** Clic en una táctica o técnica: filtra la tabla de alertas (null = quitar el filtro). */
  onSelect: (filter: { tactic?: string; technique?: string } | null) => void
  onOpen: (id: number) => void
}

/** Matriz MITRE ATT&CK: técnicas de las reglas cargadas, con las que dieron alertas. */
export function AttackMap({
  alerts,
  severity,
  tactic,
  technique,
  onSelect,
  onOpen,
}: AttackMapProps) {
  const rules = useRules()
  const loaded = rules.data?.items ?? []
  const columns = buildAttackColumns(alerts, loaded)
  const active = columns.filter((c) => c.alerts > 0).length
  const unmapped = loaded.filter(
    (r) =>
      (r.custom || !RULE_TECHNIQUES[r.id]) &&
      !alerts.some((a) => a.rule_id === r.id)
  )
  // Una técnica sin alertas no filtra la tabla: su elección vive solo acá.
  const [idle, setIdle] = useState<string | null>(null)
  const tiles = columns.flatMap((column) =>
    column.techniques.map((t) => ({ column, t, key: tileKey(column, t) }))
  )
  const selected =
    tiles.find((x) => x.key === idle) ??
    tiles.find(
      (x) =>
        x.t.count > 0 &&
        technique === x.t.id &&
        (tactic === undefined || tactic === x.column.key)
    )

  const detail = selected ?? tiles.find((x) => x.t.count > 0)

  const pick = (column: TacticColumn, t: TechniqueGroup) => {
    const key = tileKey(column, t)
    if (t.count === 0) {
      setIdle(idle === key ? null : key)
      return
    }
    setIdle(null)
    if (selected?.key === key) onSelect(null)
    else if (t.id !== NO_TECHNIQUE) onSelect({ technique: t.id })
    else onSelect({ tactic: column.key, technique: NO_TECHNIQUE })
  }

  return (
    <Card aria-labelledby='attack-title'>
      <CardHeader className='flex-row items-center justify-between gap-2'>
        <CardTitle id='attack-title' className='flex items-center gap-1.5'>
          Mapa MITRE ATT&amp;CK
          <HelpTip topic='attack' />
        </CardTitle>
      </CardHeader>
      <CardContent className='space-y-3'>
        <p className='text-sm text-muted-foreground'>
          ¿Qué etapa de un ataque sugiere cada alerta? Con «! Activa» y borde
          grueso, las técnicas que dieron alertas; con borde punteado, las que
          tienen una regla cargada pero sin alertas. Elegí una para ver el
          detalle. No es el catálogo completo de ATT&amp;CK.
          {severity &&
            ` Con el filtro de severidad ${SEVERITY_LABEL[severity].toLowerCase()}, «sin alertas» vale solo para esa severidad.`}
        </p>
        {rules.isError && (
          <div
            role='alert'
            className='flex flex-wrap items-center gap-2 text-sm'
          >
            No se pudo cargar la lista de reglas: solo se muestran las técnicas
            con alertas.
            <Button
              variant='outline'
              size='sm'
              onClick={() => void rules.refetch()}
            >
              Reintentar
            </Button>
          </div>
        )}
        <div
          role='region'
          aria-label='Tácticas y técnicas MITRE ATT&CK (se desplaza horizontalmente)'
          tabIndex={0}
          className={cn('-mx-1 overflow-x-auto px-1 pb-2', FOCUS)}
        >
          <ol className='grid auto-cols-[minmax(7rem,1fr)] grid-flow-col gap-1.5'>
            {columns.map((c) => {
              const selectedTactic =
                !!tactic && tactic === c.key && technique === undefined
              return (
                <li
                  key={c.key || 'sin-tactica'}
                  data-hit={c.alerts > 0 || undefined}
                  className={cn(
                    'flex flex-col gap-2 rounded-2xl border p-1.5 wrap-break-word',
                    c.alerts > 0 ? 'bg-muted/50' : 'border-dashed',
                    selectedTactic && 'ring-2 ring-ring'
                  )}
                >
                  <div>
                    {c.key !== NO_TACTIC && c.alerts > 0 ? (
                      <button
                        type='button'
                        aria-pressed={selectedTactic}
                        onClick={() => {
                          setIdle(null)
                          onSelect(selectedTactic ? null : { tactic: c.key })
                        }}
                        className={cn(
                          'text-start text-[0.8rem] leading-tight font-semibold underline underline-offset-4',
                          FOCUS
                        )}
                      >
                        {c.label}
                      </button>
                    ) : (
                      <span className='block text-[0.8rem] leading-tight font-semibold'>
                        {c.label}
                      </span>
                    )}
                    <p className='text-xs text-muted-foreground'>
                      {c.known ? c.key : 'Fuera del catálogo'}
                    </p>
                    <p className='mt-1 text-xs text-muted-foreground'>
                      {c.gloss}
                    </p>
                  </div>
                  {c.techniques.length === 0 ? (
                    <p className='text-xs text-muted-foreground'>
                      Sin reglas en esta columna
                    </p>
                  ) : (
                    <ul className='flex flex-col gap-1.5'>
                      {c.techniques.map((t) => (
                        <li key={t.id || 'sin-tecnica'}>
                          <Tile
                            technique={t}
                            pressed={selected?.key === tileKey(c, t)}
                            onClick={() => pick(c, t)}
                          />
                        </li>
                      ))}
                    </ul>
                  )}
                </li>
              )
            })}
          </ol>
        </div>
        <div aria-live='polite'>
          {detail && (
            <TechniqueDetail
              column={detail.column}
              technique={detail.t}
              alerts={alerts}
              onOpen={onOpen}
            />
          )}
        </div>
        {unmapped.length > 0 && (
          <p className='text-xs break-words text-muted-foreground'>
            Reglas cargadas sin técnica conocida (aparecen en la matriz si dan
            alertas):{' '}
            {unmapped
              .slice(0, MAX_UNMAPPED)
              .map((r) => r.name)
              .join(', ')}
            {unmapped.length > MAX_UNMAPPED &&
              ` y ${num(unmapped.length - MAX_UNMAPPED)} más`}
            .
          </p>
        )}
        <p className='text-xs text-muted-foreground'>
          {alerts.length === 0
            ? 'Sin alertas: ninguna táctica tiene actividad. '
            : `${num(active)} táctica(s) con actividad. `}
          Una columna vacía o sin alertas no significa que no haya ocurrido:
          solo que ninguna regla lo vio.
        </p>
      </CardContent>
    </Card>
  )
}
