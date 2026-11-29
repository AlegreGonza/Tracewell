// Íconos propios de nodos: solo según el servicio visto, genérico si no se sabe.
import { iconPath, type IconKind } from './node-icon-data'

/** Dibujo centrado en (x, y), para usar dentro de un `<svg>`. */
export function NodeIcon({
  kind,
  x,
  y,
  size = 24,
}: {
  kind: IconKind
  x: number
  y: number
  size?: number
}) {
  return (
    <path
      aria-hidden='true'
      data-icon={kind}
      d={iconPath(kind)}
      transform={`translate(${x - size / 2} ${y - size / 2}) scale(${size / 24})`}
      fill='none'
      stroke='currentColor'
      strokeWidth={1.6}
      strokeLinecap='round'
      strokeLinejoin='round'
    />
  )
}
