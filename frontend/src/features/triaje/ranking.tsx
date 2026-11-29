import { useState } from 'react'
import { useAlerts, useTriage } from '@/lib/api/queries'
import { type Triage } from '@/lib/api/schemas'
import { formatBytes, formatEndpoint, formatTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import { useCapture } from '@/context/capture-provider'
import { Button } from '@/components/ui/button'
import { EmptyState } from '@/components/empty-state'
import { HelpTip } from '@/components/help-tip'
import { Notice } from '@/components/notice'
import { QueryBoundary } from '@/components/query-boundary'
import { ReadingNotes } from '@/components/reading-notes'
import { CopyFilterButton } from '@/features/alertas/components/copy-filter-button'
import { num, plural } from '@/features/analisis/format'
import { conversationFilter, nextSteps, notProven } from './guide'
import { ScoreBar, Swatch } from './score-bar'
import { SessionLink } from './session-link'

const PAGE = 10

const points = (n: number) => plural(n, 'punto', 'puntos')

type Item = Triage['items'][number]
type Signal = (key: string) => number

function Weights({ weights }: { weights: Triage['weights'] }) {
  return (
    <div className='tw-panel space-y-2 p-3 text-sm'>
      <p>
        El puntaje es la suma de estas señales, sin tope. Cada regla de alerta
        suma una sola vez por conversación.
      </p>
      <ul aria-label='Cuánto suma cada señal' className='flex flex-wrap gap-2'>
        {weights.map((w, i) => (
          <li
            key={w.key}
            className='flex items-center gap-1.5 rounded-md bg-muted px-2 py-1 text-xs'
          >
            <Swatch signal={i} kind={w.key} />
            <span>
              {w.label}: +{w.points}
            </span>
          </li>
        ))}
      </ul>
    </div>
  )
}

type ConversationProps = {
  item: Item
  position: number
  signal: Signal
  /** Puntaje más alto de la lista: escala de las barras. */
  top: number
  selected: boolean
  onSelect: () => void
}

/** Fila compacta: elegirla muestra el detalle debajo de la lista. */
function Conversation({
  item,
  position,
  signal,
  top,
  selected,
  onSelect,
}: ConversationProps) {
  return (
    <li aria-label={`Sesión ${item.session_id}`}>
      <button
        type='button'
        aria-pressed={selected}
        onClick={onSelect}
        className={cn(
          'tw-panel grid w-full grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-2 px-4 py-3 text-start text-sm hover:bg-accent md:grid-cols-[19rem_minmax(0,1fr)_5.5rem]',
          'focus-visible:ring-[3px] focus-visible:ring-ring focus-visible:outline-hidden',
          selected && 'border-primary bg-primary/10 ring-1 ring-primary'
        )}
      >
        <span className='min-w-0'>
          <span className='block font-mono text-[0.8rem] font-semibold break-all'>
            {position}. {item.src_ip} → {item.dst_ip}
          </span>
          <span className='block text-xs text-muted-foreground'>
            {item.protocol}
            {item.dst_port != null && ` ${item.dst_port}`} · sesión #
            {item.session_id} · {formatBytes(item.bytes)}
          </span>
        </span>
        <span className='col-span-2 row-start-2 block md:col-span-1 md:row-start-auto'>
          <ScoreBar parts={item.parts} signal={signal} top={top} />
        </span>
        <span className='col-start-2 row-start-1 text-end md:col-start-3 md:row-start-auto'>
          <strong className='text-2xl tabular-nums'>{item.score}</strong>
          <span className='sr-only'>
            {item.score === 1 ? ' punto' : ' puntos'}
          </span>
        </span>
      </button>
    </li>
  )
}

function Panel({
  title,
  children,
}: {
  title: string
  children: React.ReactNode
}) {
  return (
    <div className='tw-panel min-w-0 space-y-2 p-4 text-sm'>
      <h3 className='font-semibold'>{title}</h3>
      {children}
    </div>
  )
}

/** Pasos para marcar: lo marcado no se guarda. */
function Checklist({ item }: { item: Item }) {
  const alerts = useAlerts()
  return (
    <ul className='space-y-1.5'>
      {nextSteps(item, alerts.data ?? []).map((step) => (
        <li key={step}>
          <label className='flex items-start gap-2 text-muted-foreground has-checked:line-through'>
            <input type='checkbox' className='mt-1 size-4 accent-primary' />
            <span className='min-w-0 break-words'>{step}</span>
          </label>
        </li>
      ))}
    </ul>
  )
}

function Detail({ item, signal }: { item: Item; signal: Signal }) {
  const filter = conversationFilter(item)
  return (
    <section
      aria-label='Detalle de la conversación'
      aria-live='polite'
      className='grid gap-3 lg:grid-cols-3'
    >
      <Panel title='Por qué está en este lugar'>
        <p className='font-mono text-xs break-all text-muted-foreground'>
          {formatEndpoint(item.src_ip, item.src_port)} →{' '}
          {formatEndpoint(item.dst_ip, item.dst_port)} · empezó a las{' '}
          {formatTime(item.first_ts)} · {points(item.score)}
        </p>
        <ul aria-label='Qué suma' className='space-y-2'>
          {item.parts.map((part, i) => (
            // `key` del backend puede repetirse: la lista no se reordena.
            <li key={i} className='flex gap-2'>
              <Swatch signal={signal(part.key)} kind={part.key} />
              <span className='min-w-0 break-words'>
                <span className='block font-medium'>
                  {part.label} <strong>+{part.points}</strong>
                </span>
                <span className='block text-muted-foreground'>
                  {part.detail}
                </span>
              </span>
            </li>
          ))}
        </ul>
        <SessionLink
          id={item.session_id}
          label={`Abrir la sesión ${item.session_id}`}
        >
          Abrir la sesión #{item.session_id}
        </SessionLink>
      </Panel>
      <Panel title='Qué hacer ahora'>
        <Checklist key={item.session_id} item={item} />
        {filter ? (
          <CopyFilterButton
            key={filter}
            filter={filter}
            label='Copiar filtro de Wireshark'
            visible
          />
        ) : (
          <p className='text-xs text-muted-foreground'>
            Sin filtro de Wireshark: alguna dirección no tiene forma válida.
          </p>
        )}
      </Panel>
      <Panel title='Qué no prueba'>
        <ul className='space-y-2 text-muted-foreground'>
          {notProven(item).map((text) => (
            <li key={text}>{text}</li>
          ))}
        </ul>
      </Panel>
    </section>
  )
}

/** De a `PAGE` filas: la lista del backend puede traer 200. */
function Conversations({ data }: { data: Triage }) {
  const [page, setPage] = useState(0)
  const [chosen, setChosen] = useState<number>()
  const signal: Signal = (key) => data.weights.findIndex((w) => w.key === key)
  const pages = Math.ceil(data.items.length / PAGE)
  const current = Math.min(page, pages - 1)
  const shown = data.items.slice(current * PAGE, (current + 1) * PAGE)
  const selected = shown.find((i) => i.session_id === chosen) ?? shown[0]
  return (
    <>
      <ol
        aria-label='Conversaciones ordenadas por puntaje'
        className='space-y-2'
      >
        {shown.map((item, i) => (
          <Conversation
            key={item.session_id}
            item={item}
            position={current * PAGE + i + 1}
            signal={signal}
            top={data.items[0].score}
            selected={item === selected}
            onSelect={() => setChosen(item.session_id)}
          />
        ))}
      </ol>
      {pages > 1 && (
        <div className='flex flex-wrap items-center gap-2 text-sm'>
          <Button
            variant='outline'
            size='sm'
            disabled={current === 0}
            onClick={() => setPage(current - 1)}
          >
            Página anterior
          </Button>
          <span role='status'>
            Página {current + 1} de {pages} ({num(data.items.length)}{' '}
            conversaciones)
          </span>
          <Button
            variant='outline'
            size='sm'
            disabled={current === pages - 1}
            onClick={() => setPage(current + 1)}
          >
            Página siguiente
          </Button>
        </div>
      )}
      <Detail item={selected} signal={signal} />
    </>
  )
}

const SESSION_CAP =
  'el análisis llegó al tope de sesiones; puede haber conversaciones que no se puntuaron.'

/** `truncated` del triaje mezcla dos topes: el de sesiones lo dice la captura. */
function truncatedText({ items, scored }: Triage, sessionCap: boolean) {
  if (scored <= items.length) return `Datos recortados: ${SESSION_CAP}`
  const shown = `Datos recortados: se muestran ${num(items.length)} de ${num(scored)} conversaciones con puntaje, las de puntaje más alto.`
  return sessionCap ? `${shown} Además, ${SESSION_CAP}` : shown
}

function Results({ data }: { data: Triage }) {
  const sessionCap = useCapture().capture?.stats.truncated === true
  return (
    <div className='space-y-3'>
      <Weights weights={data.weights} />
      {data.truncated && <Notice>{truncatedText(data, sessionCap)}</Notice>}
      {data.items.length === 0 ? (
        <EmptyState>
          Ninguna conversación sumó puntos. Eso no significa que la captura esté
          limpia: solo cuentan las señales de arriba.
        </EmptyState>
      ) : (
        <Conversations data={data} />
      )}
    </div>
  )
}

export function Ranking() {
  const query = useTriage()
  return (
    <section aria-labelledby='triaje-ranking' className='space-y-3'>
      <div className='flex items-center gap-1'>
        <h2 id='triaje-ranking' className='text-lg font-semibold'>
          Conversaciones para mirar primero
        </h2>
        <HelpTip topic='triaje_puntaje' />
      </div>
      <ReadingNotes
        look='¿Por qué conversación conviene empezar? Están ordenadas de mayor a menor puntaje. El largo de la barra se compara con el puntaje más alto de la lista y cada tramo lleva el número de su señal. Elegí una fila: abajo se ve qué sumó, qué revisar y qué no prueba.'
        notProve='El puntaje no es una probabilidad de ataque: solo ordena la revisión. Que una conversación no figure o tenga puntaje 0 no significa que sea segura.'
      />
      <QueryBoundary query={query}>
        {(data) => <Results data={data} />}
      </QueryBoundary>
    </section>
  )
}
