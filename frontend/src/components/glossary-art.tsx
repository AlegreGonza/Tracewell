import { type ReactNode } from 'react'

const box = (x: number, label: string) => (
  <>
    <rect x={x} y={8} width={44} height={28} rx={4} />
    <text x={x + 22} y={26} textAnchor='middle' stroke='none'>
      {label}
    </text>
  </>
)
const arrow = (y: number, back = false) => (
  <path d={back ? `M144 ${y}H56m7-4l-7 4 7 4` : `M56 ${y}h88m-7-4l7 4-7 4`} />
)
const label = (y: number, text: string) => (
  <text x={100} y={y} textAnchor='middle' stroke='none'>
    {text}
  </text>
)
const ends = (a: string, b: string, children: ReactNode) => (
  <>
    {box(8, a)}
    {box(148, b)}
    {children}
  </>
)

// Dibujos propios de los conceptos que se entienden mejor viéndolos.
const ART: Readonly<Record<string, ReactNode>> = {
  Paquete: (
    <>
      <path d='M60 8h80v34H60zM60 8l40 20 40-20' />
      <path d='M10 25h38m-7-5l7 5-7 5M152 25h38m-7-5l7 5-7 5' />
    </>
  ),
  'Sesión (flujo)': ends(
    'A',
    'B',
    <>
      {arrow(16)}
      {arrow(32, true)}
    </>
  ),
  Puerto: (
    <>
      <rect x={20} y={6} width={160} height={38} rx={4} />
      {[22, 53, 443].map((port, i) => (
        <g key={port}>
          <path d={`M${40 + i * 48} 44V16h28v28`} />
          <text x={54 + i * 48} y={34} textAnchor='middle' stroke='none'>
            {port}
          </text>
        </g>
      ))}
    </>
  ),
  'Handshake (saludo de 3 pasos)': ends(
    'A',
    'B',
    <>
      {arrow(10)}
      {arrow(24, true)}
      {arrow(40)}
      {label(7, 'SYN')}
      {label(21, 'SYN+ACK')}
      {label(37, 'ACK')}
    </>
  ),
  DNS: ends(
    'PC',
    'DNS',
    <>
      {arrow(18)}
      {arrow(34, true)}
      {label(13, '¿nombre?')}
      {label(47, 'IP')}
    </>
  ),
  TLS: ends(
    'A',
    'B',
    <>
      <path d='M52 14h96M52 30h96' />
      <rect x={92} y={18} width={16} height={12} />
      <path d='M95 18v-3a5 5 0 0 1 10 0v3' />
      {label(45, 'contenido cifrado')}
    </>
  ),
  Beaconing: (
    <>
      <path d='M10 36h180' />
      {[20, 60, 100, 140, 180].map((x) => (
        <path key={x} d={`M${x} 36V14m-4 5l4-5 4 5`} />
      ))}
      {label(48, 'mismo intervalo')}
    </>
  ),
}

/** El dibujo del término, si lo tiene; decorativo porque la definición ya lo dice. */
export function GlossaryArt({ term }: { term: string }) {
  if (!ART[term]) return null
  return (
    <svg
      data-art
      viewBox='0 0 200 50'
      className='mt-1.5 w-full max-w-60 text-foreground'
      fill='none'
      stroke='currentColor'
      strokeWidth={1.5}
      fontSize={9}
      aria-hidden='true'
    >
      <g className='[&_text]:fill-current'>{ART[term]}</g>
    </svg>
  )
}
