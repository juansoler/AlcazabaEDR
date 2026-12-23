// Package validation implements an isolated, in-memory efficacy benchmark for
// the detection pipeline (Precision, Recall, F1-score, FPR, latency, memory).
// All telemetry fixtures are synthetic and execute zero host commands.
package validation

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	pb "sentinel/pkg/common"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/enrichment"
	"sentinel/pkg/server/ingest"
	"sentinel/pkg/server/pipeline"
	"sentinel/pkg/server/response"
)

// Scenario represents one labeled defensive validation test case.
type Scenario struct {
	ID          string
	Name        string
	Tactic      string
	Technique   string
	AgentOS     string
	Malicious   bool
	Setup       func(rm *response.ResponseManager)
	Warmup      []*pb.Event
	Events      []*pb.Event
	Description string
}

// ScenarioOutcome records the alerts and latency observed for one Scenario.
type ScenarioOutcome struct {
	Scenario       Scenario
	Alerts         []detection.Alert
	TriggeredRules []string
	Detected       bool
	Duration       time.Duration
}

// TacticMetrics aggregates recall/detection counts per MITRE ATT&CK tactic.
type TacticMetrics struct {
	Tactic   string
	Total    int
	Detected int
	Recall   float64
}

// LabReport summarizes efficacy and performance metrics across the corpus.
type LabReport struct {
	TotalScenarios     int
	MaliciousScenarios int
	BenignScenarios    int
	TotalEvents        int

	TP int
	FP int
	TN int
	FN int

	BenignAlertVolume int

	Precision float64
	Recall    float64
	F1        float64
	FPR       float64

	MeanLatency      time.Duration
	P95Latency       time.Duration
	MaxLatency       time.Duration
	EventsPerSecond  float64
	HeapAllocDeltaMB float64
	SigmaRulesLoaded int

	ByTactic []TacticMetrics
	Outcomes []ScenarioOutcome
}

type memorySink struct {
	mu     sync.Mutex
	alerts []detection.Alert
	events int
}

func (m *memorySink) PersistAlert(_ context.Context, a *detection.Alert) error {
	m.mu.Lock()
	if a != nil {
		m.alerts = append(m.alerts, *a)
	}
	m.mu.Unlock()
	return nil
}

func (m *memorySink) StoreEvent(_ context.Context, _ *pb.Event) error {
	m.mu.Lock()
	m.events++
	m.mu.Unlock()
	return nil
}

func (m *memorySink) BroadcastAlert(_ interface{}) {}

func findRepoSigmaDir() string {
	if env := strings.TrimSpace(os.Getenv("SIGMA_RULES_PATH")); env != "" {
		return env
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "rules/sigma"
	}
	dir := cwd
	for i := 0; i < 6; i++ {
		candidate := filepath.Join(dir, "rules", "sigma")
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "rules/sigma"
}

// RunCorpus executes scenarios in isolated per-scenario pipeline instances
// sharing the compiled MasterEngine so scenarios cannot pollute one another.
func RunCorpus(scenarios []Scenario) (*LabReport, error) {
	sigmaDir := findRepoSigmaDir()
	prevEnv, hadEnv := os.LookupEnv("SIGMA_RULES_PATH")
	_ = os.Setenv("SIGMA_RULES_PATH", sigmaDir)
	defer func() {
		if hadEnv {
			_ = os.Setenv("SIGMA_RULES_PATH", prevEnv)
		} else {
			_ = os.Unsetenv("SIGMA_RULES_PATH")
		}
	}()

	runtime.GC()
	var memBefore runtime.MemStats
	runtime.ReadMemStats(&memBefore)

	master := detection.NewMasterEngine()
	if err := master.Initialize(); err != nil {
		return nil, fmt.Errorf("init master engine: %w", err)
	}

	tmpBase, err := os.MkdirTemp("", "sentinel-validation-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpBase)

	report := &LabReport{
		TotalScenarios:   len(scenarios),
		SigmaRulesLoaded: master.SigmaRuleCount(),
		Outcomes:         make([]ScenarioOutcome, 0, len(scenarios)),
	}

	tacticTotals := make(map[string]int)
	tacticHits := make(map[string]int)
	durations := make([]time.Duration, 0, len(scenarios))
	var totalDuration time.Duration

	for idx, sc := range scenarios {
		scDir := filepath.Join(tmpBase, fmt.Sprintf("sc_%02d", idx))
		_ = os.MkdirAll(scDir, 0o755)

		rm := response.NewResponseManager(scDir)
		if sc.Setup != nil {
			sc.Setup(rm)
		}

		urlFeeds := enrichment.NewURLFeedManager(enrichment.URLFeedConfig{Enabled: true, DataDir: scDir}, nil)
		urlRep := enrichment.NewURLReputationEngine(urlFeeds, enrichment.URLOnlineConfig{}, nil)
		urlRep.SetAllowlistCheck(func(req enrichment.URLRiskRequest, domain, rawURL string) bool {
			allowCtx := response.AllowContext{
				ProcessName: req.ProcessName,
				ProcessPath: req.ProcessPath,
				SHA256:      req.SHA256,
				CommandLine: req.CommandLine,
				HostID:      req.HostID,
				RawURL:      rawURL,
			}
			if domain != "" {
				if ok, _ := rm.IsAllowedCtx("domain", domain, allowCtx); ok {
					return true
				}
			}
			if rawURL != "" {
				if ok, _ := rm.IsAllowedCtx("url", rawURL, allowCtx); ok {
					return true
				}
			}
			return false
		})
		master.SetURLMatcher(urlFeeds)
		master.SetURLReputationEngine(urlRep)

		sink := &memorySink{}
		alertSvc := detection.NewAlertService(sink, sink, detection.DefaultAlertServiceOptions())
		pipe := pipeline.NewPipeline(pipeline.DefaultConfig())
		seq := pipeline.NewSequenceCorrelator()
		ueba := pipeline.NewUEBAEngine(pipeline.DefaultUEBAConfig(), scDir, nil)

		agentOS := sc.AgentOS
		if agentOS == "" {
			agentOS = "windows"
		}

		opts := buildIngestOptions(pipe, seq, ueba, rm, agentOS)
		svc, err := ingest.New(pipe, master, alertSvc, sink, opts)
		if err != nil {
			return nil, err
		}

		ctx := context.Background()
		for _, w := range sc.Warmup {
			_ = svc.Process(ctx, w)
		}

		start := time.Now()
		var scAlerts []detection.Alert
		for _, ev := range sc.Events {
			res := svc.Process(ctx, ev)
			scAlerts = append(scAlerts, res.Alerts...)
		}
		elapsed := time.Since(start)

		durations = append(durations, elapsed)
		totalDuration += elapsed
		report.TotalEvents += len(sc.Events)

		ruleSet := make(map[string]bool)
		var rules []string
		for _, a := range scAlerts {
			if !ruleSet[a.RuleID] {
				ruleSet[a.RuleID] = true
				rules = append(rules, a.RuleID)
			}
		}
		sort.Strings(rules)

		detected := len(scAlerts) > 0
		if sc.Malicious {
			report.MaliciousScenarios++
			tacticTotals[sc.Tactic]++
			if detected {
				report.TP++
				tacticHits[sc.Tactic]++
			} else {
				report.FN++
			}
		} else {
			report.BenignScenarios++
			report.BenignAlertVolume += len(scAlerts)
			if detected {
				report.FP++
			} else {
				report.TN++
			}
		}

		report.Outcomes = append(report.Outcomes, ScenarioOutcome{
			Scenario:       sc,
			Alerts:         scAlerts,
			TriggeredRules: rules,
			Detected:       detected,
			Duration:       elapsed,
		})
	}

	var memAfter runtime.MemStats
	runtime.ReadMemStats(&memAfter)
	if memAfter.TotalAlloc >= memBefore.TotalAlloc {
		report.HeapAllocDeltaMB = float64(memAfter.TotalAlloc-memBefore.TotalAlloc) / (1024 * 1024)
	}

	if report.TP+report.FP > 0 {
		report.Precision = float64(report.TP) / float64(report.TP+report.FP)
	}
	if report.TP+report.FN > 0 {
		report.Recall = float64(report.TP) / float64(report.TP+report.FN)
	}
	if report.Precision+report.Recall > 0 {
		report.F1 = 2 * report.Precision * report.Recall / (report.Precision + report.Recall)
	}
	if report.FP+report.TN > 0 {
		report.FPR = float64(report.FP) / float64(report.FP+report.TN)
	}

	if len(durations) > 0 {
		report.MeanLatency = totalDuration / time.Duration(len(durations))
		sorted := append([]time.Duration(nil), durations...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
		p95Idx := (len(sorted)*95 - 1) / 100
		if p95Idx < 0 {
			p95Idx = 0
		}
		report.P95Latency = sorted[p95Idx]
		report.MaxLatency = sorted[len(sorted)-1]
	}
	if totalDuration > 0 {
		report.EventsPerSecond = float64(report.TotalEvents) / totalDuration.Seconds()
	}

	tactics := make([]string, 0, len(tacticTotals))
	for t := range tacticTotals {
		tactics = append(tactics, t)
	}
	sort.Strings(tactics)
	for _, t := range tactics {
		tot := tacticTotals[t]
		hit := tacticHits[t]
		rec := 0.0
		if tot > 0 {
			rec = float64(hit) / float64(tot)
		}
		report.ByTactic = append(report.ByTactic, TacticMetrics{
			Tactic:   t,
			Total:    tot,
			Detected: hit,
			Recall:   rec,
		})
	}

	return report, nil
}

// FormatMarkdown renders a human-readable summary table of the validation run.
func (r *LabReport) FormatMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "### Resumen de Eficacia (%d escenarios: %d amenazas, %d actividades legítimas)\n\n",
		r.TotalScenarios, r.MaliciousScenarios, r.BenignScenarios)
	fmt.Fprintf(&b, "| Métrica | Valor |\n|---|---|\n")
	fmt.Fprintf(&b, "| Reglas Sigma cargadas | %d |\n", r.SigmaRulesLoaded)
	fmt.Fprintf(&b, "| True Positives (TP) | %d / %d |\n", r.TP, r.MaliciousScenarios)
	fmt.Fprintf(&b, "| False Negatives (FN) | %d / %d |\n", r.FN, r.MaliciousScenarios)
	fmt.Fprintf(&b, "| True Negatives (TN) | %d / %d |\n", r.TN, r.BenignScenarios)
	fmt.Fprintf(&b, "| False Positives (FP) | %d / %d |\n", r.FP, r.BenignScenarios)
	fmt.Fprintf(&b, "| Volumen total de alertas en benignos | %d |\n", r.BenignAlertVolume)
	fmt.Fprintf(&b, "| **Precision** | **%.2f%%** |\n", r.Precision*100)
	fmt.Fprintf(&b, "| **Recall (TPR)** | **%.2f%%** |\n", r.Recall*100)
	fmt.Fprintf(&b, "| **F1-Score** | **%.2f%%** |\n", r.F1*100)
	fmt.Fprintf(&b, "| **False Positive Rate (FPR)** | **%.2f%%** |\n", r.FPR*100)
	fmt.Fprintf(&b, "| MTTD motor (latencia media / P95 / máx) | %s / %s / %s |\n", r.MeanLatency, r.P95Latency, r.MaxLatency)
	fmt.Fprintf(&b, "| Throughput evaluación | %.0f eventos/s |\n", r.EventsPerSecond)
	fmt.Fprintf(&b, "| Memoria asignada en ejecución (TotalAlloc) | %.2f MiB |\n\n", r.HeapAllocDeltaMB)

	b.WriteString("### Cobertura Validada por Táctica MITRE ATT&CK\n\n")
	b.WriteString("| Táctica | Detectados | Total | Recall |\n|---|---|---|---|\n")
	for _, tm := range r.ByTactic {
		fmt.Fprintf(&b, "| %s | %d | %d | %.0f%% |\n", tm.Tactic, tm.Detected, tm.Total, tm.Recall*100)
	}

	b.WriteString("\n### Detalle por Escenario\n\n")
	b.WriteString("| ID | Tipo | Táctica / Técnica | Escenario | Resultado | Reglas activadas |\n|---|---|---|---|---|---|\n")
	for _, o := range r.Outcomes {
		kind := "BENIGNO"
		verdict := "TN (OK)"
		if o.Scenario.Malicious {
			kind = "AMENAZA"
			if o.Detected {
				verdict = "TP (OK)"
			} else {
				verdict = "FN (FALLO)"
			}
		} else if o.Detected {
			verdict = "FP (FALLO)"
		}
		rules := "-"
		if len(o.TriggeredRules) > 0 {
			rules = strings.Join(o.TriggeredRules, ", ")
		}
		fmt.Fprintf(&b, "| %s | %s | %s (%s) | %s | %s | %s |\n",
			o.Scenario.ID, kind, o.Scenario.Tactic, o.Scenario.Technique, o.Scenario.Name, verdict, rules)
	}
	return b.String()
}
