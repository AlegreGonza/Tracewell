import { useState } from 'react'
import { type Alert } from '@/lib/api/schemas'
import { formatEndpoint } from '@/lib/format'
import { Button } from '@/components/ui/button'
import { buildStory, type StoryStep } from '../story'
import { useRelatedSessions } from './related'
import { StoryScene } from './story-scene'

function Parts({ step }: { step: StoryStep }) {
  const cards = [
    { title: 'Qué pasó', mark: '', body: step.happened },
    {
      title: step.seenTitle,
      mark: '✔ ',
      body:
        step.seen.length === 0 ? (
          'No hay datos para resumir en este paso.'
        ) : (
          <ul className='ms-5 list-disc'>
            {step.seen.map((fact, i) => (
              <li key={i}>{fact}</li>
            ))}
          </ul>
        ),
    },
    { title: 'Qué no prueba', mark: '✖ ', body: step.notProve },
  ]
  return (
    <dl className='grid gap-3 text-sm break-words @2xl:grid-cols-3'>
      {cards.map((card) => (
        <div key={card.title} className='min-w-0 rounded-2xl border p-3'>
          <dt className='font-semibold'>
            <span aria-hidden='true'>{card.mark}</span>
            {card.title}
          </dt>
          <dd className='text-muted-foreground'>{card.body}</dd>
        </div>
      ))}
    </dl>
  )
}

/** La alerta contada en pasos, con la lista completa en texto. */
export function AlertStory({ alert }: { alert: Alert }) {
  const [index, setIndex] = useState(0)
  const { related, isError } = useRelatedSessions(alert)
  const steps = buildStory(alert, isError ? 'error' : related)
  const step = steps[index]
  return (
    <section
      aria-labelledby='story-title'
      className='@container space-y-3 rounded-2xl border p-3'
    >
      <h3 id='story-title' className='text-sm font-semibold'>
        Historia de la alerta
      </h3>
      <div role='group' aria-label='Pasos' className='flex flex-wrap gap-1.5'>
        {steps.map((s, i) => (
          <Button
            key={s.title}
            type='button'
            size='sm'
            variant='outline'
            className='tw-pill h-auto rounded-full py-1.5 whitespace-normal'
            aria-pressed={i === index}
            onClick={() => setIndex(i)}
          >
            {i + 1}. {s.title}
          </Button>
        ))}
      </div>
      <StoryScene alert={alert} step={index} title={step.title} />
      <p className='text-center font-mono text-xs break-all'>
        {formatEndpoint(alert.src_ip)} → {formatEndpoint(alert.dst_ip)}
      </p>
      <div data-testid='story-step' aria-live='polite'>
        <Parts step={step} />
      </div>
      <details className='text-sm'>
        <summary className='cursor-pointer rounded focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-hidden'>
          Ver todos los pasos en texto
        </summary>
        <ol aria-label='Todos los pasos en texto' className='mt-2 space-y-3'>
          {steps.map((s, i) => (
            <li key={s.title} className='space-y-1 border-t pt-2'>
              <p className='font-medium'>
                {i + 1}. {s.title}
              </p>
              <Parts step={s} />
            </li>
          ))}
        </ol>
      </details>
    </section>
  )
}
