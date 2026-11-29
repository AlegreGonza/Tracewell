import { useMemo } from 'react'
import { getRouteApi } from '@tanstack/react-router'
import { useAlerts } from '@/lib/api/queries'
import { SEVERITY_LABEL } from '@/lib/severity'
import { Button } from '@/components/ui/button'
import { RequireCapture } from '@/components/empty-capture'
import { EmptyState } from '@/components/empty-state'
import { Page } from '@/components/page'
import { QueryBoundary } from '@/components/query-boundary'
import { SectionNav } from '@/components/section-nav'
import { findAlert } from './attack'
import { AlertDetail } from './components/alert-detail'
import { AlertFocus } from './components/alert-focus'
import { AlertsTable } from './components/alerts-table'
import { AttackMap } from './components/attack-map'

const route = getRouteApi('/_app/capturas/alertas/')

function AlertasContent() {
  const { severity, tactic, technique, alerta, vista } = route.useSearch()
  const navigate = route.useNavigate()
  const query = useAlerts(severity)

  const rows = useMemo(
    () =>
      (query.data ?? []).filter(
        (alert) =>
          (tactic === undefined || (alert.mitre_tactic ?? '') === tactic) &&
          (technique === undefined ||
            (alert.mitre_technique ?? '') === technique)
      ),
    [query.data, tactic, technique]
  )
  // Se busca en todas: los #n de los enlaces viejos no dependen del filtro de táctica
  const selected = findAlert(query.data ?? [], alerta)
  const open = selected && rows.includes(selected) ? selected : null

  const set = (
    patch: Partial<{ tactic: string; technique: string; alerta: number }>
  ) =>
    void navigate({ search: (prev) => ({ ...prev, ...patch }), replace: true })
  const filtered = tactic !== undefined || technique !== undefined

  return (
    <QueryBoundary
      query={query}
      isEmpty={(d) => d.length === 0}
      empty={
        <div className='space-y-4'>
          <EmptyState
            title={
              severity
                ? `No hay alertas de severidad ${SEVERITY_LABEL[severity].toLowerCase()}.`
                : 'Ninguna regla se disparó con esta captura.'
            }
          >
            Eso no significa que esté limpia: solo se buscan los patrones de las
            reglas cargadas, en el tráfico que la captura alcanzó a ver.
          </EmptyState>
          <AttackMap
            alerts={[]}
            severity={severity}
            onSelect={() => {}}
            onOpen={() => {}}
          />
        </div>
      }
    >
      {(all) =>
        vista ? (
          <AlertFocus
            view={vista}
            alerts={all}
            chosen={alerta}
            onChoose={(id) => set({ alerta: id })}
          />
        ) : (
          <div className='space-y-4'>
            <AttackMap
              alerts={all}
              severity={severity}
              tactic={tactic}
              technique={technique}
              onSelect={(f) =>
                set({ tactic: f?.tactic, technique: f?.technique })
              }
              onOpen={(id) => set({ alerta: id })}
            />
            <div className='flex items-center justify-between text-sm text-muted-foreground'>
              <span>
                {rows.length} de {all.length} alertas
              </span>
              {filtered && (
                <Button
                  variant='ghost'
                  size='sm'
                  onClick={() =>
                    set({ tactic: undefined, technique: undefined })
                  }
                >
                  Quitar filtro
                </Button>
              )}
            </div>
            <AlertsTable
              rows={rows}
              selectedId={open?.id}
              onOpen={(id) => set({ alerta: id })}
            />
            <AlertDetail
              alert={open}
              onClose={() => set({ alerta: undefined })}
            />
          </div>
        )
      }
    </QueryBoundary>
  )
}

export function Alertas() {
  return (
    <Page
      title='Alertas y ATT&CK'
      description='Alertas detectadas por las reglas, con su técnica MITRE ATT&CK.'
    >
      <SectionNav />
      <RequireCapture>
        <AlertasContent />
      </RequireCapture>
    </Page>
  )
}
