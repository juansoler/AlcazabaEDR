package mlav

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"sort"
	"time"

	"sentinel/pkg/common"
)

// FeatureContribution explains how a feature pushed the ML score up or down.
type FeatureContribution struct {
	Feature string  `json:"feature"`
	Value   float64 `json:"value"`
	Weight  float64 `json:"weight"`
	Impact  float64 `json:"impact"`
}

// Prediction is the output of local offline NGAV inference.
type Prediction struct {
	ModelVersion string                `json:"model_version"`
	Format       FileFormat            `json:"format"`
	Score        float64               `json:"score"`   // 0.0 .. 1.0
	Verdict      string                `json:"verdict"` // benign | suspicious | malicious
	Confidence   float64               `json:"confidence"`
	TopFeatures  []FeatureContribution `json:"top_features,omitempty"`
	LatencyUS    int64                 `json:"latency_us"`
}

// DecisionNode represents a single split or leaf in a lightweight GBDT tree.
type DecisionNode struct {
	Feature   string  `json:"feature,omitempty"`
	Threshold float64 `json:"threshold,omitempty"`
	LeafValue float64 `json:"leaf_value,omitempty"`
	Left      int     `json:"left,omitempty"`  // -1 when leaf
	Right     int     `json:"right,omitempty"` // -1 when leaf
}

// DecisionTree is an additive tree in the local GBDT ensemble.
type DecisionTree struct {
	Weight float64        `json:"weight"`
	Nodes  []DecisionNode `json:"nodes"`
}

// Model holds a serializable, Ed25519-signable local NGAV classifier.
type Model struct {
	Version             string             `json:"version"`
	Bias                float64            `json:"bias"`
	ThresholdSuspicious float64            `json:"threshold_suspicious"`
	ThresholdMalicious  float64            `json:"threshold_malicious"`
	Weights             map[string]float64 `json:"weights"`
	Trees               []DecisionTree     `json:"trees,omitempty"`
	Signature           string             `json:"signature,omitempty"`
}

// Engine wraps a Model for thread-safe offline classification.
type Engine struct {
	model *Model
}

// NewEngine initializes a local ML engine with the built-in calibrated model.
func NewEngine() *Engine {
	return &Engine{model: DefaultModel()}
}

// Version returns the active model version string.
func (e *Engine) Version() string {
	if e == nil || e.model == nil {
		return "none"
	}
	return e.model.Version
}

// DefaultModel returns the calibrated built-in offline NGAV model (zero cloud dependency).
func DefaultModel() *Model {
	return &Model{
		Version:             "sentinel-ngav-ml-v2.0.0",
		Bias:                -2.6,
		ThresholdSuspicious: 0.45,
		ThresholdMalicious:  0.70,
		Weights: map[string]float64{
			"overall_entropy":      0.28,
			"max_section_entropy":  0.34,
			"rwx_sections":         1.35,
			"packed_section_hint":  1.45,
			"malformed_header":     1.20,
			"small_packed_dropper": 1.60,
			"overlay_ratio":        1.10,
			"api_injection":        1.15,
			"api_credential":       1.35,
			"api_evasion":          0.95,
			"api_ransom":           1.40,
			"script_amsi_score":    5.60,
			"temp_or_user_path":    0.45,
			"unsigned":             0.55,
			"signed_valid":         -3.20,
			"stripped":             0.25,
		},
		Trees: []DecisionTree{
			{
				// Interaction tree: high-entropy + RWX section = strong packer/injector boost.
				Weight: 1.4,
				Nodes: []DecisionNode{
					{Feature: "rwx_sections", Threshold: 0.5, Left: 1, Right: 2},
					{LeafValue: 0.0, Left: -1, Right: -1},
					{Feature: "overall_entropy", Threshold: 6.5, Left: 3, Right: 4},
					{LeafValue: 0.35, Left: -1, Right: -1},
					{LeafValue: 1.15, Left: -1, Right: -1},
				},
			},
		},
	}
}

// LoadSignedModel loads a JSON model and verifies its Ed25519 signature when pubKeyHex is non-empty.
func LoadSignedModel(path, pubKeyHex string) (*Model, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Model
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if pubKeyHex != "" {
		sig := m.Signature
		if sig == "" {
			return nil, errors.New("mlav model missing required Ed25519 signature")
		}
		unsigned := m
		unsigned.Signature = ""
		payload, err := json.Marshal(unsigned)
		if err != nil {
			return nil, err
		}
		if !common.VerifyEd25519(pubKeyHex, payload, sig) {
			return nil, errors.New("mlav model Ed25519 signature verification failed")
		}
	}
	return &m, nil
}

// Predict executes sub-10ms offline classification on a FeatureVector.
func (e *Engine) Predict(fv FeatureVector) Prediction {
	start := time.Now()
	m := e.model
	if m == nil {
		m = DefaultModel()
	}

	logit := m.Bias
	var contribs []FeatureContribution
	for feat, weight := range m.Weights {
		val := fv.Values[feat]
		if val == 0 {
			continue
		}
		// Normalize high-entropy features so typical benign code (~5.5-6.2) stays low.
		eff := val
		if feat == "overall_entropy" || feat == "max_section_entropy" {
			eff = math.Max(0, val-5.8)
		}
		if eff == 0 {
			continue
		}
		// Cap repeated API hits to avoid runaway logits.
		if eff > 3 && (feat == "api_injection" || feat == "api_credential" || feat == "api_evasion" || feat == "api_ransom") {
			eff = 3
		}
		impact := eff * weight
		logit += impact
		contribs = append(contribs, FeatureContribution{
			Feature: feat,
			Value:   val,
			Weight:  weight,
			Impact:  impact,
		})
	}

	for _, tree := range m.Trees {
		logit += tree.Weight * evalTree(tree, fv.Values)
	}

	score := 1.0 / (1.0 + math.Exp(-logit))
	verdict := "benign"
	switch {
	case score >= m.ThresholdMalicious:
		verdict = "malicious"
	case score >= m.ThresholdSuspicious:
		verdict = "suspicious"
	}

	sort.Slice(contribs, func(i, j int) bool {
		return math.Abs(contribs[i].Impact) > math.Abs(contribs[j].Impact)
	})
	if len(contribs) > 5 {
		contribs = contribs[:5]
	}

	conf := math.Abs(score-0.5) * 2.0
	return Prediction{
		ModelVersion: m.Version,
		Format:       fv.Format,
		Score:        score,
		Verdict:      verdict,
		Confidence:   conf,
		TopFeatures:  contribs,
		LatencyUS:    time.Since(start).Microseconds(),
	}
}

// ClassifyBytes extracts features and classifies a file buffer in one call.
func (e *Engine) ClassifyBytes(filePath string, data []byte, sig SignatureHint) Prediction {
	return e.Predict(ExtractFeatures(filePath, data, sig))
}

func evalTree(t DecisionTree, vals map[string]float64) float64 {
	if len(t.Nodes) == 0 {
		return 0
	}
	idx := 0
	for step := 0; step < 32 && idx >= 0 && idx < len(t.Nodes); step++ {
		n := t.Nodes[idx]
		if n.Left < 0 || n.Right < 0 {
			return n.LeafValue
		}
		if vals[n.Feature] <= n.Threshold {
			idx = n.Left
		} else {
			idx = n.Right
		}
	}
	return 0
}
