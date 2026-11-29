// Lo que se puede decir del tráfico cifrado: saludo QUIC e indicios de DNS sobre HTTPS.
import { useId } from 'react'
import { type Doh, type Quic } from '@/lib/api/schemas'
import { HelpTip } from '@/components/help-tip'
import { ReadingNotes } from '@/components/reading-notes'

const DOH_LABEL: Record<Doh['level'], string> = {
  observado: 'DNS sobre HTTPS observado',
  posible: 'Posible DNS sobre HTTPS (sin confirmar)',
}

// eslint-disable-next-line react-refresh/only-export-components
export const dohLabel = (doh: Doh) => DOH_LABEL[doh.level]

export function DohHint({ doh }: { doh: Doh }) {
  return (
    <div
      className={`max-w-80 min-w-56 rounded-md border p-2 text-sm whitespace-normal ${doh.level === 'posible' ? 'border-dashed' : ''}`}
    >
      <p className='flex items-center gap-1 font-medium'>
        {dohLabel(doh)}
        <HelpTip topic='doh' />
      </p>
      <p className='break-words text-muted-foreground'>{doh.reason}</p>
    </div>
  )
}

export function QuicDetail({ quic }: { quic: Quic }) {
  const titleId = useId()
  const rows = [
    ['Sitio pedido (SNI)', quic.sni],
    ['Protocolo de aplicación (ALPN)', quic.alpn],
    ['Huella JA4', quic.ja4],
  ] as const
  return (
    <section aria-labelledby={titleId} className='space-y-2'>
      <h3 id={titleId} className='flex items-center gap-1 font-semibold'>
        QUIC versión {quic.version}
        <HelpTip topic='quic' />
      </h3>
      {quic.status === 'ok' ? (
        <dl className='space-y-2 text-sm'>
          {rows.map(([label, value]) => (
            <div key={label}>
              <dt className='text-xs text-muted-foreground'>{label}</dt>
              <dd className={value ? 'font-mono break-all' : ''}>
                {value ?? 'no informado'}
              </dd>
            </div>
          ))}
        </dl>
      ) : (
        <p className='text-sm'>
          Se reconoce que es QUIC, pero no se pudo abrir el saludo: a esta
          instalación le falta el componente de criptografía. Por eso no se sabe
          el sitio ni la huella.
        </p>
      )}
      <ReadingNotes
        look='Qué sitio pidió el programa al abrir la conexión y con qué protocolo.'
        notProve='El nombre lo declara el cliente: no prueba quién respondió ni qué se transfirió. El contenido posterior va cifrado.'
      />
    </section>
  )
}
