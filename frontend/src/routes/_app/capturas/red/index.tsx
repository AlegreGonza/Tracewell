import { createFileRoute } from '@tanstack/react-router'
import { Red } from '@/features/red'
import { redSearchSchema } from '@/features/red/search'

export const Route = createFileRoute('/_app/capturas/red/')({
  validateSearch: redSearchSchema,
  component: Red,
})
