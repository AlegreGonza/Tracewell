import { type ReactNode } from 'react'
import { Alert, AlertDescription } from '@/components/ui/alert'

/** Aviso sobre el alcance de los datos (recortados, escasos). */
export function Notice({ children }: { children: ReactNode }) {
  return (
    <Alert role='note'>
      <AlertDescription>{children}</AlertDescription>
    </Alert>
  )
}
