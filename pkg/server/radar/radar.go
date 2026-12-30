package radar

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"time"

	"sentinel/pkg/server/aiadversary"
	"sentinel/pkg/server/attackgraph"
	"sentinel/pkg/server/deception"
	"sentinel/pkg/server/vuln"
)

// Recommendation is an explainable, evidence-backed predictive priority.
// It avoids uncalibrated probability percentages and separates observed facts
// from inferred next-stage risk.
type Recommendation struct {
	ID                string    `json:"id"`
	HostID            string    `json:"host_id"`
	Priority          string    `json:"priority"` // critical | high | medium
	RiskScore         float64   `json:"risk_score"`
	Title             string    `json:"title"`
	ConfirmedFacts    []string  `json:"confirmed_facts"`
	Inferences        []string  `json:"inferences"`
	Confidence        string    `json:"confidence"` // high | medium | low
	PotentialImpact   string    `json:"potential_impact"`
	CorrectiveAction  string    `json:"corrective_action"`
	RequiresHumanAppr bool      `json:"requires_human_approval"`
	GeneratedAt       time.Time `json:"generated_at"`
}

// Inputs groups the live signals fused by the Predictive Threat Radar.
type Inputs struct {
	Exposures    []vuln.HostExposure
	AttackPaths  []attackgraph.AttackPath
	Adversary    []aiadversary.Finding
	Interactions []deception.Interaction
}

// Evaluate fuses vulnerabilities (CES), attack paths, AI adversary signals,
// and deception triggers into prioritized, evidence-backed recommendations.
func Evaluate(in Inputs) []Recommendation {
	now := time.Now().UTC()
	var recs []Recommendation

	advByHost := make(map[string]aiadversary.Finding)
	for _, f := range in.Adversary {
		advByHost[f.TargetHostID] = f
	}
	decByHost := make(map[string][]deception.Interaction)
	for _, it := range in.Interactions {
		decByHost[it.HostID] = append(decByHost[it.HostID], it)
	}

	// 1. Deception hits are highest-confidence confirmed facts.
	for hostID, its := range decByHost {
		latest := its[0]
		recs = append(recs, makeRec(hostID, "critical", 98,
			"Interacción confirmada con señuelo de engaño",
			[]string{latest.Rationale},
			[]string{"Actividad incompatible con operación legítima; posible reconocimiento interno o acceso a credenciales"},
			"high",
			"Posible compromiso activo o robo de credenciales en el endpoint",
			"Revisar árbol de procesos del PID implicado y aprobar contención o aislamiento si procede",
			true, now))
	}

	// 2. Converging exposure + automated reconnaissance.
	for _, exp := range in.Exposures {
		if exp.Status == "fixed" {
			continue
		}
		facts := []string{
			fmt.Sprintf("Vulnerabilidad %s en %s %s (CES=%.1f)", exp.Advisory.CVEID, exp.Context.PackageName, exp.Context.PackageVersion, exp.CES.Score),
		}
		infs := []string{}
		score := exp.CES.Score
		conf := "medium"
		if adv, ok := advByHost[exp.Context.HostID]; ok {
			facts = append(facts, fmt.Sprintf("Reconocimiento/ataque automatizado observado en %s (fase=%s, fuentes=%d)", exp.Context.HostID, adv.CurrentPhase, adv.DistinctSources))
			infs = append(infs, "Convergencia de exposición explotable y reconocimiento activo: riesgo elevado de intento de explotación")
			score += 20
			conf = "high"
		}
		if len(in.AttackPaths) > 0 {
			for _, ap := range in.AttackPaths {
				for _, nid := range ap.NodeIDs {
					if nid == exp.Context.HostID || nid == exp.Context.PackageName {
						facts = append(facts, fmt.Sprintf("El activo participa en una ruta de ataque abierta hacia %s", ap.TargetID))
						infs = append(infs, "La explotación abriría una ruta hacia un activo crítico")
						score += 12
						break
					}
				}
			}
		}
		if score > 100 {
			score = 100
		}
		if score < 55 {
			continue
		}
		prio := "medium"
		if score >= 85 {
			prio = "critical"
		} else if score >= 68 {
			prio = "high"
		}
		recs = append(recs, makeRec(exp.Context.HostID, prio, score,
			fmt.Sprintf("Exposición prioritaria: %s (%s)", exp.Advisory.CVEID, exp.Context.PackageName),
			facts, infs, conf,
			"Compromiso del servicio expuesto y potencial movimiento lateral",
			exp.CES.RecommendedAction,
			exp.CES.RequiresHumanReview, now))
	}

	sort.Slice(recs, func(i, j int) bool {
		return recs[i].RiskScore > recs[j].RiskScore
	})
	return recs
}

func makeRec(hostID, prio string, score float64, title string, facts, infs []string, conf, impact, action string, human bool, ts time.Time) Recommendation {
	h := sha256.Sum256([]byte(hostID + "|" + title))
	return Recommendation{
		ID:                "rad_" + hex.EncodeToString(h[:6]),
		HostID:            hostID,
		Priority:          prio,
		RiskScore:         score,
		Title:             title,
		ConfirmedFacts:    facts,
		Inferences:        infs,
		Confidence:        conf,
		PotentialImpact:   impact,
		CorrectiveAction:  action,
		RequiresHumanAppr: human,
		GeneratedAt:       ts,
	}
}
