import { createFileRoute } from '@tanstack/react-router'
import { Triaje } from '@/features/triaje'
import { triajeSearchSchema } from '@/features/triaje/search'

export const Route = createFileRoute('/_app/capturas/triaje/')({
  validateSearch: triajeSearchSchema,
  component: Triaje,
})
