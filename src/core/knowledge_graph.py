from typing import Any, Dict, List, Optional, Set
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Node:
    id: str
    type: str
    properties: dict = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())

    def __hash__(self):
        return hash(self.id)

    def __eq__(self, other):
        return isinstance(other, Node) and self.id == other.id


@dataclass
class Edge:
    source: str
    target: str
    relation: str
    properties: dict = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())


class KnowledgeGraph:
    def __init__(self):
        self.nodes: Dict[str, Node] = {}
        self.edges: List[Edge] = []

    def add_node(self, node_id: str, node_type: str, **props) -> Node:
        if node_id not in self.nodes:
            self.nodes[node_id] = Node(id=node_id, type=node_type, properties=props)
        else:
            self.nodes[node_id].properties.update(props)
        return self.nodes[node_id]

    def add_edge(self, source: str, target: str, relation: str, **props):
        self.edges.append(Edge(source=source, target=target, relation=relation, properties=props))

    def get_node(self, node_id: str) -> Optional[Node]:
        return self.nodes.get(node_id)

    def get_nodes_by_type(self, node_type: str) -> List[Node]:
        return [n for n in self.nodes.values() if n.type == node_type]

    def get_neighbors(self, node_id: str, relation: str = None) -> List[Node]:
        neighbor_ids = set()
        for e in self.edges:
            if e.source == node_id:
                if relation is None or e.relation == relation:
                    neighbor_ids.add(e.target)
            elif e.target == node_id:
                if relation is None or e.relation == relation:
                    neighbor_ids.add(e.source)
        return [self.nodes[nid] for nid in neighbor_ids if nid in self.nodes]

    def get_edges(self, source: str = None, target: str = None, relation: str = None) -> List[Edge]:
        results = self.edges
        if source:
            results = [e for e in results if e.source == source]
        if target:
            results = [e for e in results if e.target == target]
        if relation:
            results = [e for e in results if e.relation == relation]
        return results

    def get_attack_paths(self, start_type: str = "domain", end_type: str = "credential") -> List[List[Node]]:
        paths = []
        for start in self.get_nodes_by_type(start_type):
            for end in self.get_nodes_by_type(end_type):
                path = self._bfs_path(start.id, end.id)
                if path:
                    paths.append([self.nodes[nid] for nid in path])
        return paths

    def _bfs_path(self, start_id: str, end_id: str) -> Optional[List[str]]:
        from collections import deque
        visited = {start_id}
        queue = deque([[start_id]])
        while queue:
            path = queue.popleft()
            last = path[-1]
            for e in self.edges:
                neighbor = None
                if e.source == last:
                    neighbor = e.target
                elif e.target == last:
                    neighbor = e.source
                if neighbor and neighbor not in visited:
                    new_path = path + [neighbor]
                    if neighbor == end_id:
                        return new_path
                    visited.add(neighbor)
                    queue.append(new_path)
        return None

    def to_dict(self) -> dict:
        return {
            "nodes": {nid: {"type": n.type, "properties": n.properties, "created_at": n.created_at}
                      for nid, n in self.nodes.items()},
            "edges": [{"source": e.source, "target": e.target, "relation": e.relation,
                       "properties": e.properties} for e in self.edges],
        }

    def summary(self) -> str:
        lines = [f"Knowledge Graph: {len(self.nodes)} nodes, {len(self.edges)} edges"]
        for ntype in sorted(set(n.type for n in self.nodes.values())):
            count = len([n for n in self.nodes.values() if n.type == ntype])
            lines.append(f"  [{ntype}] {count}")
        return "\n".join(lines)
