export function addEdge(adjacency: Map<string, Set<string>>, from: string, to: string): void {
  if (!adjacency.has(from)) adjacency.set(from, new Set());
  adjacency.get(from)!.add(to);
}
