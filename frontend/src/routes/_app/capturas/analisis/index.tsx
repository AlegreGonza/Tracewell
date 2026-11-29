import { createFileRoute } from '@tanstack/react-router'
import { Analisis } from '@/features/analisis'

export const Route = createFileRoute('/_app/capturas/analisis/')({
  component: Analisis,
})
