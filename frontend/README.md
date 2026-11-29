# Tracewell · interfaz (frontend)

Interfaz nueva de Tracewell sobre la plantilla MIT [satnaing/shadcn-admin](https://github.com/satnaing/shadcn-admin)
(licencia en `LICENSE-shadcn-admin`). React 19 + Vite 8 + TypeScript + Tailwind 4 + shadcn/ui, TanStack Router /
Query / Table, zod 4, sonner, y cmdk. Gestor de paquetes: pnpm (`corepack pnpm ...` si no está en el PATH).

## Comandos

```powershell
corepack pnpm install
corepack pnpm dev        # http://localhost:5173, /api se reenvía a 127.0.0.1:8000 (TRACEWELL_API para otro destino)
corepack pnpm build      # tsc -b + vite build -> dist/ (lo sirve FastAPI en "/")
corepack pnpm test       # vitest + jsdom + MSW (sin navegador)
corepack pnpm lint       # eslint
corepack pnpm exec tsc -b
corepack pnpm knip       # archivos, exports y dependencias sin uso
corepack pnpm test:e2e   # Playwright: levanta su propio backend (ver e2e/README.md)
```

Desarrollo con el backend real: `.venv\Scripts\python.exe main.py --serve-only --port 8000` imprime
`http://127.0.0.1:8000/#token=...`. Abrí `http://localhost:5173/#token=<ese token>`: el token se lee del hash, se
guarda en `sessionStorage` y se limpia de la barra de direcciones.

## Estructura

```
src/
  main.tsx            lee el token ANTES de crear el router y monta <App/>
  app.tsx             providers: Query, tema, fuente, dirección, captura, router
  router.tsx          createAppRouter(queryClient, history?)
  routes/             TanStack Router (file-based). Cada ruta solo delega en features/
    _app/route.tsx    marco: barra lateral + Ctrl+K
    _app/index.tsx    Inicio (abrir archivo / demo / captura en vivo)
    _app/capturas/<seccion>/index.tsx     panorama alertas equipos trafico remoto cronologia red sesiones indicadores reglas
    _app/soporte/{sistema,red}/$seccion/index.tsx
  features/<nombre>/  UNA carpeta por pantalla (index.tsx)
    sesiones/search.ts, alertas/search.ts   validateSearch (zod) de los filtros en la URL
  context/            capture-provider (captura cargada), theme, layout, direction, font, search (Ctrl+K)
  lib/api/            token.ts, client.ts (request + api.*), schemas.ts (zod), queries.ts, mutations.ts, errors.ts
  lib/query-client.ts QueryClient: errores de queries y mutations -> toast
  components/         ui/ (shadcn), layout/ (sidebar, header, main), page.tsx, severity-badge.tsx,
                      skeletons.tsx, query-boundary.tsx, empty-capture.tsx, command-menu.tsx, ...
  hooks/              use-shortcuts, use-dialog-state, use-mobile
  config/             support-sections.ts (secciones de Soporte de red)
  test/               setup.ts, render.tsx, handlers.ts (MSW), fixtures*.ts, server.ts
e2e/                  Playwright (aparte de vitest)
```

## Cómo se trabaja

**Captura cargada.** `useCapture()` (`context/capture-provider.tsx`) guarda el resultado de analizar un archivo, la
demo o la captura en vivo. Todas las queries de captura llevan `generation` en su clave y solo corren con una captura
cargada; al abrir o cerrar otra cambia y los datos viejos dejan de usarse (no hay `refreshKey`).
Envolvé el contenido de una pantalla en `<RequireCapture>` para mostrar "Sin captura cargada" si no hay ninguna.

**Agregar una pantalla.** Creá `features/<nombre>/index.tsx` y una ruta en `routes/_app/...` que la use (el árbol de rutas se
regenera solo con `pnpm dev` o `pnpm build`). Usá `<Page title=... description=... actions=...>` como marco y `QueryBoundary` para cargar datos.

**Agregar un endpoint.**

1. Esquema zod tolerante (`z.looseObject`, campos opcionales con `.nullish()`) en `lib/api/schemas.ts`.
2. Función en `api` de `lib/api/client.ts` (URL, método, esquema). Una respuesta que no calza lanza `ApiSchemaError`
   con un mensaje claro en vez de dejar la pantalla en blanco.
3. Hook en `queries.ts` (lectura; las de captura usan `useCaptureQuery`) o `mutations.ts` (acciones y pruebas).
4. Handler en `test/handlers.ts` + dato en `test/fixtures*.ts` y una línea en `lib/api/schemas.test.ts`.

**Errores.** `createQueryClient()` muestra un `toast.error()` por cada error de query o mutation (el `detail` del
backend va tal cual, también el 403 de carpetas permitidas). `meta: { silent: true }` lo evita si la pantalla
muestra su propio error.

**Abrir un archivo.** Usa un trabajo en segundo plano (`POST`, `GET` y `DELETE` de `/api/analyze/jobs`).
`context/analyze-job-provider.tsx` vive en `AppLayout`: sondea cada 500 ms sin solaparse y guarda el id en `sessionStorage`
para retomarlo al recargar. `components/analyze-progress.tsx` muestra el avance y «Cancelar análisis» en cualquier sección.
El porcentaje es lo leído del archivo, no el tiempo restante. La captura solo se reemplaza con `state: done`; si el usuario
ya está en otra sección, se le avisa en vez de navegar.

**Filtros en la URL.** `validateSearch` con un esquema zod por ruta (`.catch()` descarta valores inválidos).

**Alertas y beaconing.** Cada alerta trae un `id` estable durante el análisis: identifica la fila y viaja en la URL
(`?alerta=3`). Los enlaces viejos (`?alerta=regla` o `regla#n`) se resuelven con `findAlert()`; el `#n` cuenta sobre la
lista que devuelve el servidor con el filtro de severidad. Si la evidencia tiene la forma de beaconing (`jitter`,
`mean_interval_seconds`, `destination_port`, `protocol`), el detalle ofrece «¿Por qué parece un beacon?»
(`features/alertas/components/beacon-section.tsx`), que recién al abrirse pide `GET /api/alerts/{id}/beacon`. El veredicto
sale solo de `regular` (`null` = pocos datos, no se afirma nada): la interfaz no recalcula estadísticas. Los gráficos
(`beacon-charts.tsx`) son SVG en porcentajes, sin `viewBox`; con más de 60 esperas se dibuja el histograma del backend,
y la tabla alternativa muestra hasta 100 filas.

**Análisis de datos** (`features/analisis/`). Pinta los agregados de `GET /api/analytics` sin recalcularlos. Cada gráfico
usa `ChartCard`: qué mirar, qué no prueba, estado vacío propio y tabla plegada. No hay librería de gráficos: barras en
HTML (`BarList`; la segunda serie va rayada) y tiras SVG en porcentajes (`Strip`) para el mapa de calor y las alertas
(una fila por severidad, para no depender del color). Solo se enlaza con filtros que el destino admite: Sesiones por
IP, protocolo, puerto y tiempo (no por dominio) y Alertas por severidad.
Cada tramo con datos de esas tiras es un enlace superpuesto, de toda la altura de la fila: cada fila es una sola parada
de Tab y las flechas (Inicio, Fin) cambian de tramo. Como a 375 px quedan angostos, la tabla repite cada enlace.
El último tramo manda solo `from` para incluir el instante final. El filtro de Sesiones es por solapamiento y el mapa
de calor cuenta por inicio, así que el destino puede mostrar más; el texto del gráfico lo dice. Sesiones admite
`?from=&to=` (epoch en segundos), los muestra como filtro activo y deja quitarlos.

**Navegación agrupada** (`components/section-nav.tsx`). Dos filas de enlaces, «Investigar» y «Ver la red», en las
pantallas de la maqueta. La vista activa sale de la ruta y de `?vista=`. «Beaconing» e «Historia de una alerta» son
`capturas/alertas?vista=` con un selector de alerta (`alertas/components/alert-focus.tsx`).

**Estilo y movimiento.** `styles/index.css` define `tw-pills`, `tw-panel`, `tw-dots` y los brillos; los colores salen
de `theme.css` (claro y oscuro). Las animaciones son SMIL (`hooks/use-motion.ts`): el navegador las mueve sin
renders por cuadro, no se dibujan con `prefers-reduced-motion` y se frenan con un botón. Los íconos
(`components/node-icon-data.ts`) salen solo del servicio visto (por puerto); sin servicio, o uno desconocido, es genérico.

**Triaje** (`features/triaje/`). Dos vistas (`?vista=lateral`): `GET /api/triage` (filas compactas de a 10; la elegida
muestra por qué está ahí, pasos para marcar, filtro y qué no prueba. `guide.ts` toma los pasos de la guía de la alerta,
unida por el nombre de la regla, y arma el filtro solo con IP y puertos válidos; `parts[].key` se repite, no sirve de
clave) y `GET /api/lateral` (grafo SVG dirigido y tabla equivalente con `DataGrid`). El grafo
dibuja como mucho 24 equipos y 40 flechas (una por par y sentido), en orden de primera observación; si queda algo
afuera lo avisa y la tabla lista todo lo recibido. A pantallas angostas se desplaza dentro de su propio recuadro.
Las IP largas se cortan al medio (19 letras) para que dos IPv6 del mismo prefijo se distingan. El `truncated` de
`/api/triage` mezcla el tope de la lista y el de sesiones: el segundo se lee de `capture.stats.truncated`.

**Ver la red** (`features/red/`, ruta `capturas/red?vista=mapa|flujos|tendencias|patrones|rankings|radiografia`).
Todo sale de `GET /api/network` (el mapa de calor de Patrones reutiliza el de Análisis, con `/api/analytics`).
`data.ts` hace las cuentas y la geometría (con pruebas propias) y cada vista usa `ChartCard`; SVG propio.

- **El top no es el total.** `others` va como camino «Resto no detallado» en Sankey, mapa de árbol, donas, cuadros y
  tabla de flujos; mapa, cuerdas y rankings no pueden ubicarlo y se avisa arriba (y en cuerdas, en la tarjeta).
  `series` cubre todas las sesiones con horario; `points` se anuncia cuando no son todas.
- **Topes de dibujo:** mapa 10 nodos por lado y 40 líneas (alertas primero); Sankey 8/6/8 y cuerdas 8/5, más «Otros»;
  mapa de árbol 7 equipos y 6 destinos; rankings 15; tabla de dispersión 100 filas.
- **No inventar:** el centro del mapa solo ordena el dibujo (no es un router) y no hay tipos de aparato.
  Las cifras del mapa suman los flujos visibles completos (no hay bytes por flujo y tramo). Las luces (hasta 80,
  `particles.ts`) marcan sentido: redonda = quien inició, rombo hueco = respuesta; sin bytes no hay luz.
  «No interno» incluye multicast. El cifrado es según puerto. El grosor del mapa es el total de la captura aun al
  reproducir. Las series reparten los bytes por igual en la duración. Sin geo ni radar (requieren datos externos).
- **Accesibilidad:** el color va siempre con texto, trama, guiones o forma. Nodos y arcos son botones (Enter y
  Espacio), la dispersión es una sola parada de Tab con flechas (`analisis/roving.ts`, compartido con `Strip`),
  el tiempo se lee con un `range` y cada gráfico trae tabla. Solo hay transiciones con `motion-safe`; la
  reproducción arranca a pedido y avanza por pasos.

**Matriz MITRE ATT&CK** (`features/alertas/`: `components/attack-map.tsx`, `technique-detail.tsx`, `attack.ts`).
Nueve tácticas visibles en red, más una columna si llega otra o ninguna. Combina las alertas con las reglas de
`/api/rules`; como esa ruta no trae MITRE, `RULE_TECHNIQUES` copia `rules/*.yaml` y un test los compara. «! Activa»
con borde grueso = dio alertas; punteado = regla cargada sin alertas. Una técnica activa filtra la tabla; el detalle
muestra reglas, hasta 5 alertas con evidencia, enlace oficial y qué no prueba. `findAlert` y la URL no cambian.

**Historia de la alerta** (`alertas/story.ts`, `components/alert-story.tsx`, dentro del detalle). Cuatro pasos
armados solo con la alerta y las sesiones del origen que tocan el destino (consulta de hasta 200; avisa cuántas
quedaron sin revisar). `evidence.ts` valida los tipos de la evidencia. Cada paso dice qué no prueba; las luces de la escena se pueden frenar y
todos están también en texto.

**Carriles de la cronología** (`features/cronologia/lanes.tsx`). Un carril por tipo (y «Otros» para uno nuevo), cada
uno con su forma; una sola parada de Tab y flechas, Inicio y Fin. Dibuja hasta 500 hechos y avisa el resto.
`event-link.tsx` enlaza a la alerta (`id`) o a la sesión (`session_id`) exacta, en la lista y en el panel; sin
identificador (DNS) queda el enlace por IP.

**Indicadores derivados** (`features/indicadores/derived.ts`, `components/derived-table.tsx`). IP, dominios, JA4,
SHA-256 y User-Agent sacados solo de las alertas. La captura es hostil: entra lo que tiene forma válida (se cuenta lo
omitido) y los filtros de Wireshark se arman solo con eso. Hasta 100 filas, con aviso.

**Barra de puntaje** (`features/triaje/score-bar.tsx`). Un tramo por señal, con su número (el color solo acompaña) y
el desglose como nombre accesible; el largo se compara con el puntaje más alto de la lista.

**Estados vacíos** (`components/empty-state.tsx`). Ilustración decorativa, qué falta y cómo no leerlo: nunca se
presenta como «todo bien». Lo usan Alertas, Cronología, Indicadores y Triaje.

**Glosario ilustrado** (`components/glossary.tsx`, `glossary-art.tsx`). Algunos términos suman un dibujo SVG propio,
oculto para el lector de pantalla porque la definición ya lo dice. La clave del dibujo es el término de `GLOSSARY`.
Se abre con Ctrl+K y «Glosario».

**Archivos transferidos** (`features/archivos/`, ruta `capturas/archivos`). `GET /api/artifacts` y la descarga
`/api/artifacts/{id}/body` con ticket de un solo uso (`DownloadButton`). Sin `complete` no hay hash ni descarga.
`name` va solo como texto; para guardar se sugiere `safe_name`. Confirmación siempre, más fuerte si `risky`.
Los textos de `issues` y `unsupported` están en `issues.ts`; un código nuevo se muestra tal cual.

**ASN y país** (`components/geo.tsx`). La base se carga en Indicadores (`/api/ip-database`). Todo dato `geo` va
junto a `<GeoNotes />`, que muestra la atribución con su enlace cuando la base la exige (CC BY).

**QUIC y DoH** (`components/encrypted.tsx`). `quic` se detalla en la sesión; `doh` en la sesión y en HTTP. Con nivel
`posible` el texto siempre dice «sin confirmar».

**Carga reemplazada.** Un 409 cuyo detalle empieza con «resultado descartado» (`ApiError.isSuperseded`) es un aviso,
no un error: `useSyncCapture` vuelve a leer el análisis vigente. Un trabajo `cancelled` que no se pidió cancelar se
trata igual.

**Barra de progreso.** `NavigationProgress` se mueve al cambiar de pantalla y mientras corre cualquier mutation.

**Atajos.** Ctrl+K abre el menú de secciones; `useShortcuts({ '/': enfocarFiltro, Escape: cerrarPanel })` en cada
pantalla.

## Tema

`src/styles/theme.css` (oklch). Oscuro por defecto, claro opcional, primario cian. Severidades:
`--sev-low` (sky), `--sev-medium` (amber), `--sev-high` (orange), `--sev-critical` (rose), utilidades `text-sev-*`,
`bg-sev-*/10` y el componente `<SeverityBadge severity='high' />`. Contraste AA (>= 4.5:1) verificado por cálculo
(luminancia relativa WCAG sobre `oklch`): texto y fondo 17:1, texto atenuado 5.3 a 7.3, primario 6.0 (claro) y
10.8 (oscuro), severidades 4.9 a 6.4 sobre su fondo tintado al 10% en ambos modos. No hay fuentes externas (la CSP
del backend solo permite `'self'`): se usa la pila del sistema.

## Pruebas

`src/test/render.tsx` ofrece `renderRoute(path, { capture })` (la app completa con router en memoria),
`renderWithProviders(ui, { capture })` y `renderHookWithProviders(hook, { capture })`. MSW (`test/server.ts`) responde
todos los endpoints con datos de `samples/demo.pcap`; un pedido sin handler falla la prueba. Con `capture: true` el
backend simulado ya tiene una captura cargada. Para un caso puntual: `server.use(http.get('/api/...', ...))`.

## Código propio y código de la plantilla

La licencia MIT de shadcn-admin (`LICENSE-shadcn-admin`) cubre lo que viene de la plantilla; el resto es de Tracewell.

- **De la plantilla (adaptado):** `src/components/ui/`, `src/components/layout/`, `config-drawer`, `theme-switch`,
  `search`, `command-menu`, `skip-to-main`, `navigation-progress`, `confirm-dialog`, `src/context/` (salvo
  `capture-provider`), `src/hooks/use-dialog-state`, `use-mobile`, `use-table-url-state`, `src/lib/utils.ts`,
  `src/lib/cookies.ts` y `src/styles/`.
- **Propio de Tracewell:** `src/features/`, `src/lib/api/` (cliente y esquemas zod), `src/config/support-sections.ts`,
  `src/context/capture-provider.tsx`, `src/components/` (`page`, `query-boundary`, `glossary`, `help-tip`,
  `severity-badge`, `skeletons`, `empty-capture`), `src/lib/` (`format`, `help`, `severity`, `query-client`) y `src/test/`.
- La lista sale de la estructura de la plantilla, no de una comparación línea por línea: si dudás de un archivo,
  tratalo como de la plantilla y conservá el aviso de licencia.
