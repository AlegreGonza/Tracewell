import { getRouteApi } from '@tanstack/react-router'
import { RequireCapture } from '@/components/empty-capture'
import { Page } from '@/components/page'
import { SectionNav } from '@/components/section-nav'
import { LateralView } from './lateral'
import { Ranking } from './ranking'

const route = getRouteApi('/_app/capturas/triaje/')

export function Triaje() {
  const { vista } = route.useSearch()
  return (
    <Page
      title='Triaje'
      description='Por dónde empezar a revisar. Son pistas para investigar, no conclusiones.'
    >
      <SectionNav />
      <RequireCapture>
        {vista === 'lateral' ? <LateralView /> : <Ranking />}
      </RequireCapture>
    </Page>
  )
}
