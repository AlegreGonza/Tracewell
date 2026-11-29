import { Outlet } from '@tanstack/react-router'
import { getCookie } from '@/lib/cookies'
import { cn } from '@/lib/utils'
import { AnalyzeJobProvider } from '@/context/analyze-job-provider'
import { LayoutProvider } from '@/context/layout-provider'
import { SearchProvider } from '@/context/search-provider'
import { SidebarInset, SidebarProvider } from '@/components/ui/sidebar'
import { AnalyzeProgress } from '@/components/analyze-progress'
import { AppSidebar } from '@/components/layout/app-sidebar'
import { SkipToMain } from '@/components/skip-to-main'

/** Marco de la aplicación: barra lateral, menú Ctrl+K y el contenido de cada pantalla. */
export function AppLayout({ children }: { children?: React.ReactNode }) {
  const defaultOpen = getCookie('sidebar_state') !== 'false'
  return (
    <SearchProvider>
      <LayoutProvider>
        <SidebarProvider defaultOpen={defaultOpen}>
          <SkipToMain />
          <AppSidebar />
          <SidebarInset
            className={cn(
              // Contenedor para container queries
              '@container/content',
              // Con layout fijo, alto = 100svh para no desbordar
              'has-data-[layout=fixed]:h-svh',
              'peer-data-[variant=inset]:has-data-[layout=fixed]:h-[calc(100svh-(var(--spacing)*4))]'
            )}
          >
            <AnalyzeJobProvider>
              <AnalyzeProgress />
              {children ?? <Outlet />}
            </AnalyzeJobProvider>
          </SidebarInset>
        </SidebarProvider>
      </LayoutProvider>
    </SearchProvider>
  )
}
