package compiler

import "math"

// dijkstra runs from the destination outward. dist[n] is the cost from n to the
// destination, and via[n] is the link n should send over as its first hop.
//
// The graph is a handful of nodes, so the plain O(n^2) form is used: it has no
// heap to get wrong, and ties break on link ID so that two controllers given the
// same inputs always produce byte-identical tables.
func dijkstra(dst string, nodes []Node, adj map[string][]edge) (dist map[string]float64, via map[string]string) {
	dist = make(map[string]float64, len(nodes))
	via = make(map[string]string, len(nodes))
	visited := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		dist[n.ID] = math.Inf(1)
	}
	dist[dst] = 0

	for range nodes {
		// Pick the closest unvisited node, breaking ties by ID.
		cur, best := "", math.Inf(1)
		for _, n := range nodes {
			if visited[n.ID] {
				continue
			}
			if d := dist[n.ID]; d < best || (d == best && cur != "" && n.ID < cur) {
				cur, best = n.ID, d
			}
		}
		if cur == "" || math.IsInf(best, 1) {
			break // everything else is unreachable
		}
		visited[cur] = true

		for _, e := range adj[cur] {
			if visited[e.to] {
				continue
			}
			cand := best + e.weight
			// e is the edge from cur to e.to, so from e.to's point of view it is
			// the fiber to leave over on the way to dst.
			if cand < dist[e.to] || (cand == dist[e.to] && e.link < via[e.to]) {
				dist[e.to] = cand
				via[e.to] = e.link
			}
		}
	}
	for id, d := range dist {
		if math.IsInf(d, 1) {
			delete(via, id)
		}
	}
	delete(via, dst)
	return dist, via
}
