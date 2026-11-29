import { type KeyboardEvent } from 'react'

const KEY_STEP: Record<string, (at: number, last: number) => number> = {
  ArrowLeft: (at) => Math.max(at - 1, 0),
  ArrowRight: (at, last) => Math.min(at + 1, last),
  Home: () => 0,
  End: (_, last) => last,
}

/** Flechas, Inicio y Fin entre los enlaces del contenedor (una sola parada de Tab). */
export function moveBetweenLinks(event: KeyboardEvent<Element>) {
  const links = [...event.currentTarget.querySelectorAll<SVGElement>('a')]
  const at = links.indexOf(event.target as SVGElement)
  if (at < 0 || !Object.hasOwn(KEY_STEP, event.key)) return
  event.preventDefault()
  links[KEY_STEP[event.key](at, links.length - 1)].focus()
}
