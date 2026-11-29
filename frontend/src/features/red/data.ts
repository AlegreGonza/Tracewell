// Cuentas y geometría de «Ver la red» sobre lo que ya agregó /api/network (sin React).
import { type Network } from '@/lib/api/schemas'

export type Flow = Network['flows'][number]
export type Share = { name: string; value: number }

/** Lo que quedó fuera de la lista de flujos (`others`): se dibuja, no se esconde. */
export const REST = 'Resto no detallado'

export const volume = (x: { sent: number; received: number }) =>
  x.sent + x.received

export const sumValues = (xs: { value: number }[]) =>
  xs.reduce((a, x) => a + x.value, 0)

function totals(entries: Iterable<readonly [string, number]>) {
  const sums = new Map<string, number>()
  for (const [key, value] of entries) {
    sums.set(key, (sums.get(key) ?? 0) + value)
  }
  return [...sums].sort((a, b) => b[1] - a[1])
}

/** Deja las `n` claves de más peso y junta las demás en «Otros …». */
export function topGroups(
  entries: Iterable<readonly [string, number]>,
  n: number,
  plural: string
) {
  const sorted = totals(entries)
  const kept = new Set(sorted.slice(0, n).map(([key]) => key))
  const other = `Otros ${plural} (${sorted.length - kept.size})`
  return (key: string) => (kept.has(key) ? key : other)
}

/** Suma por nombre y ordena de mayor a menor, con «Resto» siempre al final. */
function ordered(entries: Iterable<readonly [string, number]>): Share[] {
  return totals(entries)
    .sort((a, b) => Number(a[0] === REST) - Number(b[0] === REST))
    .map(([name, value]) => ({ name, value }))
}

const withRest = (shares: Share[], data: Pick<Network, 'others'>) =>
  [...shares, { name: REST, value: volume(data.others) }].filter(
    (s) => s.value > 0
  )

/* ----------------------------------- repartos ---------------------------------- */

export function serviceShares(data: Network, n = 5) {
  const group = topGroups(
    data.flows.map((f) => [f.service, volume(f)] as const),
    n,
    'servicios'
  )
  return withRest(
    ordered(data.flows.map((f) => [group(f.service), volume(f)])),
    data
  )
}

/** Sentido respecto de la red interna, según qué extremo es interno. */
export function directionShares(data: Pick<Network, 'flows' | 'others'>) {
  let out = 0
  let into = 0
  let inside = 0
  let outside = 0
  for (const f of data.flows) {
    if (f.client_internal && f.server_internal) inside += volume(f)
    else if (!f.client_internal && !f.server_internal) outside += volume(f)
    else {
      out += f.client_internal ? f.sent : f.received
      into += f.client_internal ? f.received : f.sent
    }
  }
  return withRest(
    [
      { name: 'Salió de la red', value: out },
      { name: 'Entró a la red', value: into },
      { name: 'Entre equipos internos', value: inside },
      { name: 'Entre extremos no internos', value: outside },
    ],
    data
  )
}

export function encryptionShares(data: Network) {
  const bytes = (encrypted: boolean) =>
    data.flows
      .filter((f) => f.encrypted_by_port === encrypted)
      .reduce((a, f) => a + volume(f), 0)
  return withRest(
    [
      { name: 'Puerto de un servicio cifrado', value: bytes(true) },
      { name: 'Sin cifrar u otro puerto', value: bytes(false) },
    ],
    data
  )
}

/** Porcentajes enteros que suman 100 (resto mayor), o todos 0 sin datos. */
export function percents(values: number[]) {
  const total = values.reduce((a, b) => a + b, 0)
  if (total <= 0) return values.map(() => 0)
  const exact = values.map((v) => (v * 100) / total)
  const result = exact.map(Math.floor)
  const missing = 100 - result.reduce((a, b) => a + b, 0)
  exact
    .map((v, i) => [v - result[i], i] as const)
    .sort((a, b) => b[0] - a[0] || a[1] - b[1])
    .slice(0, missing)
    .forEach(([, i]) => result[i]++)
  return result
}

export function percentText(part: number, total: number) {
  const p = total > 0 ? (part * 100) / total : 0
  if (p > 0 && p < 1) return '<1 %'
  if (p > 99 && p < 100) return '>99 %'
  return `${Math.round(p)} %`
}

/* ------------------------------------ equipos ---------------------------------- */

export type Host = {
  ip: string
  internal: boolean
  /** Visto desde este equipo. */
  sent: number
  received: number
  flows: number
  alert: boolean
}

/** Cada extremo de los flujos con su tráfico, de mayor a menor. */
export function hostTotals(flows: Flow[]) {
  const hosts = new Map<string, Host>()
  for (const f of flows) {
    const ends = [
      [f.client, f.client_internal, f.sent, f.received],
      [f.server, f.server_internal, f.received, f.sent],
    ] as const
    // Un equipo que habla consigo mismo se cuenta una sola vez.
    for (const [ip, internal, sent, received] of ends.slice(
      0,
      f.client === f.server ? 1 : 2
    )) {
      const host = hosts.get(ip) ?? {
        ip,
        internal,
        sent: 0,
        received: 0,
        flows: 0,
        alert: false,
      }
      host.sent += sent
      host.received += received
      host.flows++
      host.alert ||= f.alerts.length > 0 || f.severity !== null
      hosts.set(ip, host)
    }
  }
  return [...hosts.values()].sort((a, b) => volume(b) - volume(a))
}

export const hasAlert = (f: Flow) => f.severity !== null || f.alerts.length > 0

/** Las cifras del mapa: de los flujos que se están mirando. */
export function figures(flows: Flow[]) {
  const shares = directionShares({
    flows,
    others: { flows: 0, sessions: 0, sent: 0, received: 0 },
  })
  const share = (name: string) =>
    shares.find((s) => s.name === name)?.value ?? 0
  return {
    sessions: flows.reduce((a, f) => a + f.sessions, 0),
    out: share('Salió de la red'),
    into: share('Entró a la red'),
    alerted: flows.filter(hasAlert).length,
  }
}

/** Servicios por los que se le conectaron a una IP. */
export const servedBy = (flows: Flow[], ip: string) => [
  ...new Set(flows.filter((f) => f.server === ip).map((f) => f.service)),
]

/* -------------------------------------- mapa ----------------------------------- */

// Más que esto no se lee; lo que queda afuera se avisa y está en la tabla.
const MAP_SIDE = 10
const MAP_EDGES = 40

export type Edge = {
  key: string
  a: string
  b: string
  bytes: number
  /** De `a` (quien inició) hacia `b`, y la vuelta. */
  sent: number
  received: number
  alert: boolean
  encrypted: boolean
}

/** Nodos y líneas que se dibujan: primero lo que tiene alerta, después el volumen. */
export function mapLayout(flows: Flow[]) {
  const hosts = hostTotals(flows).sort(
    (a, b) => Number(b.alert) - Number(a.alert)
  )
  const nodes = [true, false].flatMap((internal) =>
    hosts.filter((h) => h.internal === internal).slice(0, MAP_SIDE)
  )
  const shown = new Set(nodes.map((n) => n.ip))
  const pairs = new Map<string, Edge & { flows: number }>()
  for (const f of flows) {
    if (!shown.has(f.client) || !shown.has(f.server)) continue
    const key = JSON.stringify([f.client, f.server])
    const edge = pairs.get(key) ?? {
      key,
      a: f.client,
      b: f.server,
      bytes: 0,
      sent: 0,
      received: 0,
      alert: false,
      encrypted: true,
      flows: 0,
    }
    edge.bytes += volume(f)
    edge.sent += f.sent
    edge.received += f.received
    edge.flows++
    edge.alert ||= hasAlert(f)
    edge.encrypted &&= f.encrypted_by_port
    pairs.set(key, edge)
  }
  const edges = [...pairs.values()]
    .sort((a, b) => Number(b.alert) - Number(a.alert) || b.bytes - a.bytes)
    .slice(0, MAP_EDGES)
  return {
    nodes,
    edges,
    hiddenNodes: hosts.length - nodes.length,
    hiddenFlows: flows.length - edges.reduce((a, e) => a + e.flows, 0),
  }
}

/** Flujos activos en un tramo de la serie. Sin horario no se pueden ubicar. */
export function activeFlows({ flows, series }: Network, bin: number) {
  if (series.start === null) return []
  const from = series.start + bin * series.bin_seconds
  const to =
    bin >= series.outbound.length - 1 ? Infinity : from + series.bin_seconds
  return flows.filter(
    (f) =>
      f.first_ts !== null &&
      f.last_ts !== null &&
      f.first_ts < to &&
      f.last_ts >= from
  )
}

/* ------------------------------------- Sankey ---------------------------------- */

const SANKEY_TOP = [8, 6, 8]
const SANKEY_PLURAL = ['orígenes', 'servicios', 'destinos']

type SankeyNode = Share & {
  id: string
  column: number
  y: number
  height: number
}
export type SankeyLink = {
  from: SankeyNode
  to: SankeyNode
  value: number
  width: number
  y1: number
  y2: number
}

/** Quién inició → servicio → destino; `others` va como un camino propio. */
export function sankeyLayout(data: Network, height = 440, gap = 12) {
  const keys = [
    (f: Flow) => f.client,
    (f: Flow) => f.service,
    (f: Flow) => f.server,
  ]
  const groups = keys.map((key, i) =>
    topGroups(
      data.flows.map((f) => [key(f), volume(f)] as const),
      SANKEY_TOP[i],
      SANKEY_PLURAL[i]
    )
  )
  const paths = data.flows
    .map((f) => ({
      names: keys.map((key, i) => groups[i](key(f))),
      value: volume(f),
    }))
    .concat({ names: [REST, REST, REST], value: volume(data.others) })
    .filter((p) => p.value > 0)
  const columns = [0, 1, 2].map((i) =>
    ordered(paths.map((p) => [p.names[i], p.value]))
  )
  const scale = Math.min(
    ...columns.map(
      (c) => (height - gap * (c.length - 1)) / Math.max(sumValues(c), 1)
    )
  )
  const nodes: SankeyNode[] = columns.flatMap((column, i) => {
    let y = 0
    return column.map((share) => {
      const node = {
        ...share,
        id: `${i}:${share.name}`,
        column: i,
        y,
        height: share.value * scale,
      }
      y += node.height + gap
      return node
    })
  })
  const index = new Map(nodes.map((n, i) => [n.id, i]))
  const links: SankeyLink[] = []
  for (const column of [0, 1]) {
    const merged = totals(
      paths.map((p) => [
        JSON.stringify([
          index.get(`${column}:${p.names[column]}`),
          index.get(`${column + 1}:${p.names[column + 1]}`),
        ]),
        p.value,
      ])
    )
      .map(([key, value]) => {
        const [from, to] = JSON.parse(key) as [number, number]
        return { from, to, value }
      })
      .sort((a, b) => a.from - b.from || a.to - b.to)
    const used = new Map<number, number>()
    // Cada banda ocupa el siguiente lugar libre en sus dos nodos.
    const take = (i: number, w: number) => {
      const offset = used.get(i) ?? 0
      used.set(i, offset + w)
      return nodes[i].y + offset + w / 2
    }
    for (const { from, to, value } of merged) {
      const width = value * scale
      links.push({
        from: nodes[from],
        to: nodes[to],
        value,
        width,
        y1: take(from, width),
        y2: take(to, width),
      })
    }
  }
  return { nodes, links }
}

/* ------------------------------------- cuerdas --------------------------------- */

const CHORD_HOSTS = 8
const CHORD_SERVICES = 5
const CHORD_GAP = 0.05

export type Arc = Share & { host: boolean; from: number; to: number }
type Ribbon = {
  host: Arc
  service: Arc
  value: number
  /** Ángulos que ocupa la cinta en cada extremo. */
  a: [number, number]
  b: [number, number]
}

/** Equipo que inició ↔ servicio. `others` no tiene ni uno ni otro: no entra. */
export function chordLayout({ flows }: Network) {
  const weights = flows.filter((f) => volume(f) > 0)
  const hostOf = topGroups(
    weights.map((f) => [f.client, volume(f)] as const),
    CHORD_HOSTS,
    'equipos'
  )
  const serviceOf = topGroups(
    weights.map((f) => [f.service, volume(f)] as const),
    CHORD_SERVICES,
    'servicios'
  )
  const pairs = totals(
    weights.map((f) => [
      JSON.stringify([hostOf(f.client), serviceOf(f.service)]),
      volume(f),
    ])
  ).map(([key, value]) => {
    const [host, service] = JSON.parse(key) as [string, string]
    return { host, service, value }
  })
  const sides = (['host', 'service'] as const).map((side) =>
    ordered(pairs.map((p) => [p[side], p.value]))
  )
  const count = sides[0].length + sides[1].length
  const total = sumValues(sides[0])
  const scale = (Math.PI * 2 - CHORD_GAP * count) / Math.max(total * 2, 1)
  let angle = -Math.PI / 2
  const [hosts, services] = sides.map((side, i) =>
    side.map((share) => {
      const arc = {
        ...share,
        host: i === 0,
        from: angle,
        to: angle + share.value * scale,
      }
      angle = arc.to + CHORD_GAP
      return arc
    })
  )
  const next = new Map<Arc, number>()
  const take = (arc: Arc, size: number): [number, number] => {
    const from = next.get(arc) ?? arc.from
    next.set(arc, from + size)
    return [from, from + size]
  }
  const ribbons: Ribbon[] = pairs.map((p) => {
    const host = hosts.find((h) => h.name === p.host)!
    const service = services.find((s) => s.name === p.service)!
    const size = p.value * scale
    return {
      host,
      service,
      value: p.value,
      a: take(host, size),
      b: take(service, size),
    }
  })
  return { arcs: [...hosts, ...services], ribbons }
}

/* --------------------------------- mapa de árbol ------------------------------- */

const TREE_HOSTS = 7
const TREE_DESTINATIONS = 6

/** Columnas por quien inició y, dentro, un bloque por destino. */
export function treeColumns(data: Network) {
  const hostOf = topGroups(
    data.flows.map((f) => [f.client, volume(f)] as const),
    TREE_HOSTS,
    'equipos'
  )
  const columns = ordered(
    data.flows.map((f) => [hostOf(f.client), volume(f)])
  ).map((column) => {
    const mine = data.flows.filter((f) => hostOf(f.client) === column.name)
    const destinationOf = topGroups(
      mine.map((f) => [f.server, volume(f)] as const),
      TREE_DESTINATIONS,
      'destinos'
    )
    return {
      ...column,
      cells: ordered(mine.map((f) => [destinationOf(f.server), volume(f)])).map(
        (cell) => {
          const inside = mine.filter(
            (f) => destinationOf(f.server) === cell.name
          )
          const services = [...new Set(inside.map((f) => f.service))]
          return {
            ...cell,
            alert: inside.some(hasAlert),
            service:
              services.length === 1
                ? services[0]
                : `${services.length} servicios`,
          }
        }
      ),
    }
  })
  const rest = volume(data.others)
  if (rest > 0) {
    columns.push({
      name: REST,
      value: rest,
      cells: [{ name: REST, value: rest, alert: false, service: '' }],
    })
  }
  return columns.filter((c) => c.value > 0)
}
