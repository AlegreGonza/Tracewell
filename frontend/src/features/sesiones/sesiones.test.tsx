import { fixtures } from '@/test/fixtures'
import { renderRoute } from '@/test/render'
import { server } from '@/test/server'
import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'

const URL_TRAMO = '/capturas/sesiones?from=1700000000&to=1700000060'
const REMOVE = { name: 'Quitar filtro de tiempo' }

/** Registra los parámetros de cada pedido y simula varias páginas. */
function spySessions() {
  const asked: Record<string, string>[] = []
  server.use(
    http.get('/api/sessions', ({ request }) => {
      asked.push(Object.fromEntries(new URL(request.url).searchParams))
      return HttpResponse.json({ ...fixtures.sessions, total: 500 })
    })
  )
  return () => asked.at(-1)
}

describe('Sesiones con filtro de tiempo', () => {
  it('pide el tramo a la API y lo muestra con fecha y horas legibles', async () => {
    const last = spySessions()
    await renderRoute(URL_TRAMO, { capture: true })

    const note = await screen.findByTestId('time-filter')

    expect(note).toHaveTextContent('desde 2023-11-14 22:13:20.000 UTC')
    expect(note).toHaveTextContent('hasta antes de 2023-11-14 22:14:20.000 UTC')
    await waitFor(() =>
      expect(last()).toMatchObject({ from: '1700000000', to: '1700000060' })
    )
  })

  it('con solo from dice que llega hasta el final de la captura', async () => {
    await renderRoute('/capturas/sesiones?from=1700000000', { capture: true })

    expect(await screen.findByTestId('time-filter')).toHaveTextContent(
      'hasta el final de la captura'
    )
  })

  it('sin from ni to no muestra el filtro de tiempo', async () => {
    await renderRoute('/capturas/sesiones', { capture: true })
    await screen.findByRole('button', { name: 'Siguiente' })

    expect(screen.queryByTestId('time-filter')).toBeNull()
  })

  it('se mantiene al paginar y al filtrar por IP', async () => {
    const user = userEvent.setup()
    const last = spySessions()
    const { router } = await renderRoute(URL_TRAMO, { capture: true })

    await user.click(await screen.findByRole('button', { name: 'Siguiente' }))
    await waitFor(() => expect(last()).toMatchObject({ offset: '50' }))
    expect(last()).toMatchObject({ from: '1700000000', to: '1700000060' })
    await user.type(screen.getByLabelText('Filtrar por IP'), '10.0.0.1{Enter}')

    await waitFor(() => expect(last()).toMatchObject({ ip: '10.0.0.1' }))
    expect(router.state.location.search).toMatchObject({
      from: 1700000000,
      to: 1700000060,
      page: 1,
    })
  })

  it('el botón quita el tramo, vuelve a la página 1 y deja los demás filtros', async () => {
    const user = userEvent.setup()
    const { router } = await renderRoute(`${URL_TRAMO}&ip=10.0.0.1&page=2`, {
      capture: true,
    })

    await user.click(await screen.findByRole('button', REMOVE))

    await waitFor(() =>
      expect(router.state.location.search).toEqual({
        ip: '10.0.0.1',
        page: 1,
        size: 50,
      })
    )
    expect(screen.queryByTestId('time-filter')).toBeNull()
  })

  it('si la API rechaza el tramo, muestra el error y deja quitarlo', async () => {
    server.use(
      http.get('/api/sessions', () =>
        HttpResponse.json(
          { detail: 'from debe ser menor que to' },
          { status: 422 }
        )
      )
    )
    await renderRoute('/capturas/sesiones?from=20&to=10', { capture: true })

    expect(await screen.findByText('No se pudo cargar')).toBeInTheDocument()
    expect(screen.getByRole('button', REMOVE)).toBeInTheDocument()
  })
})
