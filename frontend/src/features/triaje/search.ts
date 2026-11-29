import { z } from 'zod'

export const triajeSearchSchema = z.object({
  vista: z.enum(['lateral']).optional().catch(undefined),
})
