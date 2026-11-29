import { createFileRoute } from '@tanstack/react-router'
import { Archivos } from '@/features/archivos'

export const Route = createFileRoute('/_app/capturas/archivos/')({
  component: Archivos,
})
