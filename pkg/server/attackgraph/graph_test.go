package attackgraph

import "testing"

func TestGraph_ComputesPathsChokepointsAndSimulation(t *testing.T) {
	g := NewGraph()
	g.UpsertNode(Node{ID: "inet", Kind: NodeInternet, Label: "Internet", IsEntryPoint: true})
	g.UpsertNode(Node{ID: "web-01", Kind: NodeService, Label: "Web App (CVE-2024-4577)"})
	g.UpsertNode(Node{ID: "svc-id", Kind: NodeIdentity, Label: "svc-web"})
	g.UpsertNode(Node{ID: "secret-db", Kind: NodeSecret, Label: ".env DB Creds"})
	g.UpsertNode(Node{ID: "db-prod", Kind: NodeCrownJewel, Label: "Prod Database", IsCrownJewel: true})

	g.AddEdge(Edge{From: "inet", To: "web-01", Relation: "exposes", Cost: 1.0})
	g.AddEdge(Edge{From: "web-01", To: "svc-id", Relation: "runs_as", Cost: 0.5})
	g.AddEdge(Edge{From: "svc-id", To: "secret-db", Relation: "reads_secret", Cost: 0.5})
	g.AddEdge(Edge{From: "secret-db", To: "db-prod", Relation: "accesses", Cost: 1.0})

	paths := g.ComputePaths(nil)
	if len(paths) != 1 {
		t.Fatalf("expected 1 attack path, got %d", len(paths))
	}
	if paths[0].RiskScore < 50 {
		t.Fatalf("expected high risk score, got %.2f", paths[0].RiskScore)
	}
	chokes := g.RankChokepoints(paths)
	if len(chokes) == 0 {
		t.Fatal("expected chokepoints")
	}
	sim := g.SimulateMitigation("web-01")
	if sim.PathsBroken != 1 || sim.PathsAfter != 0 {
		t.Fatalf("expected mitigating web-01 to break path: %+v", sim)
	}
}
