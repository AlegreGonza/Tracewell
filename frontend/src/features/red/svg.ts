// Ayudas de los dibujos SVG de «Ver la red».
import { type KeyboardEvent } from 'react'
import { REST } from './data'

/** Se corta al medio: las IPv6 de una red suelen compartir el comienzo. */
export const short = (text: string, max = 19) => {
  const half = Math.floor((max - 1) / 2)
  return text.length > max
    ? `${text.slice(0, half)}…${text.slice(-half)}`
    : text
}

const COLORS = [1, 2, 3, 4, 5].map((i) => `var(--chart-${i})`)

/** Color de la serie `i`; el resto sin desglose va en gris. */
export const seriesColor = (name: string, i: number) =>
  name === REST ? 'var(--muted-foreground)' : COLORS[i % COLORS.length]

/** Recuadro de texto que acompaña a un dibujo. */
export const READOUT = 'rounded-md bg-muted p-3 text-sm break-words'

export const SVG_CLASS =
  'mx-auto block h-auto w-full max-w-4xl min-w-[42rem] text-foreground'

/** Atributos de una figura SVG que funciona como botón (clic, Enter y Espacio). */
export function pressable(label: string, pressed: boolean, press: () => void) {
  return {
    role: 'button',
    tabIndex: 0,
    'aria-label': label,
    'aria-pressed': pressed,
    onClick: press,
    onKeyDown: (event: KeyboardEvent) => {
      if (event.key !== 'Enter' && event.key !== ' ') return
      event.preventDefault()
      press()
    },
    className:
      'cursor-pointer outline-hidden [&:focus-visible>.halo]:stroke-ring [&:focus-visible>.halo]:stroke-[4px]',
  }
}
