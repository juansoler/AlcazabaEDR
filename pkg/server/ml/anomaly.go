package ml

import (
	"math"
	"math/rand"
	"sync"
	"time"
)

type FeatureVector struct {
	Features []float64
	Labels   []string
}

type AnomalyDetector interface {
	Train(features []*FeatureVector) error
	Predict(feature *FeatureVector) (float64, error)
	Name() string
}

type IsolationForest struct {
	trees         []*IsolationTree
	numTrees      int
	subsampleSize int
	maxDepth      int
	rand          *rand.Rand
	mu            sync.RWMutex
}

type IsolationTree struct {
	root          *Node
	maxDepth      int
	subsampleSize int
}

type Node struct {
	left         *Node
	right        *Node
	splitFeature int
	splitValue   float64
	size         int
}

type OneClassSVM struct {
	supportVectors []*SupportVector
	kernel         Kernel
	nu             float64
	gamma          float64
	mu             sync.RWMutex
}

type SupportVector struct {
	alpha   float64
	feature *FeatureVector
}

type Kernel interface {
	Compute(v1, v2 *FeatureVector) float64
	Name() string
}

type RBFKernel struct {
	gamma float64
}

type LinearKernel struct{}

type LogisticRegression struct {
	weights      []float64
	bias         float64
	learningRate float64
	epochs       int
	mu           sync.RWMutex
}

type EventFeatures struct {
	HourOfDay       float64
	DayOfWeek       float64
	ProcessCount    float64
	NetworkCount    float64
	UniqueIPs       float64
	UniquePorts     float64
	AvgConnDuration float64
	CPUUsage        float64
	MemoryUsage     float64
	SignatureRate   float64
	Port80Ratio     float64
	Port443Ratio    float64
	NonStdPortRatio float64
	ExternalIPRatio float64
}

func NewIsolationForest(numTrees, subsampleSize, maxDepth int) *IsolationForest {
	return &IsolationForest{
		trees:         make([]*IsolationTree, numTrees),
		numTrees:      numTrees,
		subsampleSize: subsampleSize,
		maxDepth:      maxDepth,
		rand:          rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

func (iforest *IsolationForest) Train(features []*FeatureVector) error {
	iforest.mu.Lock()
	defer iforest.mu.Unlock()

	for i := 0; i < iforest.numTrees; i++ {
		sample := iforest.subsample(features)
		iforest.trees[i] = &IsolationTree{
			maxDepth:      iforest.maxDepth,
			subsampleSize: iforest.subsampleSize,
		}
		iforest.trees[i].root = iforest.trees[i].buildTree(sample, 0)
	}

	return nil
}

func (iforest *IsolationForest) subsample(features []*FeatureVector) []*FeatureVector {
	if len(features) <= iforest.subsampleSize {
		return features
	}

	sample := make([]*FeatureVector, iforest.subsampleSize)
	indices := iforest.rand.Perm(len(features))
	for i := 0; i < iforest.subsampleSize; i++ {
		sample[i] = features[indices[i]]
	}

	return sample
}

func (tree *IsolationTree) buildTree(features []*FeatureVector, depth int) *Node {
	if depth >= tree.maxDepth || len(features) <= 1 {
		return &Node{size: len(features)}
	}

	numFeatures := len(features[0].Features)
	splitFeature := rand.Intn(numFeatures)

	minVal := math.MaxFloat64
	maxVal := -math.MaxFloat64
	for _, f := range features {
		if f.Features[splitFeature] < minVal {
			minVal = f.Features[splitFeature]
		}
		if f.Features[splitFeature] > maxVal {
			maxVal = f.Features[splitFeature]
		}
	}

	if minVal >= maxVal {
		return &Node{size: len(features)}
	}

	splitValue := minVal + rand.Float64()*(maxVal-minVal)

	leftFeatures := make([]*FeatureVector, 0)
	rightFeatures := make([]*FeatureVector, 0)

	for _, f := range features {
		if f.Features[splitFeature] < splitValue {
			leftFeatures = append(leftFeatures, f)
		} else {
			rightFeatures = append(rightFeatures, f)
		}
	}

	return &Node{
		left:         tree.buildTree(leftFeatures, depth+1),
		right:        tree.buildTree(rightFeatures, depth+1),
		splitFeature: splitFeature,
		splitValue:   splitValue,
		size:         len(features),
	}
}

func (iforest *IsolationForest) Predict(feature *FeatureVector) (float64, error) {
	iforest.mu.RLock()
	defer iforest.mu.RUnlock()

	avgPathLength := 0.0
	for _, tree := range iforest.trees {
		pathLength := tree.pathLength(feature, tree.root, 0)
		avgPathLength += pathLength
	}
	avgPathLength /= float64(iforest.numTrees)

	c := averagePathLength(iforest.subsampleSize)
	score := math.Pow(2, -avgPathLength/c)

	return score, nil
}

func (tree *IsolationTree) pathLength(feature *FeatureVector, node *Node, depth int) float64 {
	if node.left == nil && node.right == nil {
		return float64(depth) + c(node.size)
	}

	if feature.Features[node.splitFeature] < node.splitValue {
		return tree.pathLength(feature, node.left, depth+1)
	}
	return tree.pathLength(feature, node.right, depth+1)
}

func averagePathLength(n int) float64 {
	if n <= 1 {
		return 0
	}
	return 2.0*(math.Log(float64(n-1))+0.5772156649) - (2.0 * float64(n-1) / float64(n))
}

func c(n int) float64 {
	if n <= 1 {
		return 0
	}
	return 2.0*(math.Log(float64(n-1))+0.5772156649) - (2.0 * float64(n-1) / float64(n))
}

func (iforest *IsolationForest) Name() string {
	return "isolation_forest"
}

func NewOneClassSVM(nu, gamma float64) *OneClassSVM {
	return &OneClassSVM{
		nu:     nu,
		gamma:  gamma,
		kernel: &RBFKernel{gamma: gamma},
	}
}

func (svm *OneClassSVM) Train(features []*FeatureVector) error {
	svm.mu.Lock()
	defer svm.mu.Unlock()

	svm.supportVectors = make([]*SupportVector, 0, len(features))

	for _, f := range features {
		svm.supportVectors = append(svm.supportVectors, &SupportVector{
			alpha:   1.0 / float64(len(features)),
			feature: f,
		})
	}

	return nil
}

func (svm *OneClassSVM) Predict(feature *FeatureVector) (float64, error) {
	svm.mu.RLock()
	defer svm.mu.RUnlock()

	decision := -1.0
	for _, sv := range svm.supportVectors {
		k := svm.kernel.Compute(sv.feature, feature)
		decision += sv.alpha * k
	}

	sigmoid := 1.0 / (1.0 + math.Exp(-decision))

	return sigmoid, nil
}

func (svm *OneClassSVM) Name() string {
	return "one_class_svm"
}

func (k *RBFKernel) Compute(v1, v2 *FeatureVector) float64 {
	sum := 0.0
	for i := 0; i < len(v1.Features) && i < len(v2.Features); i++ {
		diff := v1.Features[i] - v2.Features[i]
		sum += diff * diff
	}
	return math.Exp(-k.gamma * sum)
}

func (k *RBFKernel) Name() string {
	return "rbf_kernel"
}

func (k *LinearKernel) Compute(v1, v2 *FeatureVector) float64 {
	sum := 0.0
	for i := 0; i < len(v1.Features) && i < len(v2.Features); i++ {
		sum += v1.Features[i] * v2.Features[i]
	}
	return sum
}

func (k *LinearKernel) Name() string {
	return "linear_kernel"
}

func NewLogisticRegression(learningRate float64, epochs int) *LogisticRegression {
	return &LogisticRegression{
		learningRate: learningRate,
		epochs:       epochs,
		weights:      nil,
		bias:         0,
	}
}

func (lr *LogisticRegression) Train(features []*FeatureVector, labels []int) error {
	lr.mu.Lock()
	defer lr.mu.Unlock()

	if len(features) == 0 {
		return nil
	}

	numFeatures := len(features[0].Features)
	lr.weights = make([]float64, numFeatures)

	for epoch := 0; epoch < lr.epochs; epoch++ {
		for i, f := range features {
			label := float64(labels[i])

			prediction := lr.sigmoid(lr.predictRaw(f))

			error := label - prediction

			for j := 0; j < numFeatures; j++ {
				lr.weights[j] += lr.learningRate * error * f.Features[j]
			}
			lr.bias += lr.learningRate * error
		}
	}

	return nil
}

func (lr *LogisticRegression) predictRaw(feature *FeatureVector) float64 {
	sum := lr.bias
	for i := 0; i < len(lr.weights) && i < len(feature.Features); i++ {
		sum += lr.weights[i] * feature.Features[i]
	}
	return sum
}

func (lr *LogisticRegression) sigmoid(z float64) float64 {
	return 1.0 / (1.0 + math.Exp(-z))
}

func (lr *LogisticRegression) Predict(feature *FeatureVector) (int, error) {
	lr.mu.RLock()
	defer lr.mu.RUnlock()

	prediction := lr.sigmoid(lr.predictRaw(feature))
	if prediction > 0.5 {
		return 1, nil
	}
	return 0, nil
}

func (lr *LogisticRegression) Name() string {
	return "logistic_regression"
}

type EnsembleDetector struct {
	detectors []AnomalyDetector
	weights   []float64
	threshold float64
}

func NewEnsembleDetector() *EnsembleDetector {
	return &EnsembleDetector{
		detectors: make([]AnomalyDetector, 0),
		weights:   make([]float64, 0),
		threshold: 0.7,
	}
}

func (e *EnsembleDetector) AddDetector(detector AnomalyDetector, weight float64) {
	e.detectors = append(e.detectors, detector)
	e.weights = append(e.weights, weight)
}

func (e *EnsembleDetector) Train(features []*FeatureVector) error {
	for _, detector := range e.detectors {
		if err := detector.Train(features); err != nil {
			return err
		}
	}
	return nil
}

func (e *EnsembleDetector) Predict(feature *FeatureVector) (float64, bool, error) {
	weightedSum := 0.0
	totalWeight := 0.0

	for i, detector := range e.detectors {
		score, err := detector.Predict(feature)
		if err != nil {
			return 0, false, err
		}
		weightedSum += score * e.weights[i]
		totalWeight += e.weights[i]
	}

	normalizedScore := weightedSum / totalWeight
	isAnomaly := normalizedScore > e.threshold

	return normalizedScore, isAnomaly, nil
}

func (e *EnsembleDetector) SetThreshold(threshold float64) {
	e.threshold = threshold
}

func (e *EnsembleDetector) Name() string {
	return "ensemble_detector"
}

func DefaultFeatureScaler(features []*FeatureVector) []*FeatureVector {
	if len(features) == 0 {
		return features
	}

	numFeatures := len(features[0].Features)
	mins := make([]float64, numFeatures)
	maxs := make([]float64, numFeatures)

	for i := range mins {
		mins[i] = math.MaxFloat64
		maxs[i] = -math.MaxFloat64
	}

	for _, f := range features {
		for i := 0; i < numFeatures && i < len(f.Features); i++ {
			if f.Features[i] < mins[i] {
				mins[i] = f.Features[i]
			}
			if f.Features[i] > maxs[i] {
				maxs[i] = f.Features[i]
			}
		}
	}

	scaled := make([]*FeatureVector, len(features))
	for i, f := range features {
		scaledFeatures := make([]float64, numFeatures)
		for j := 0; j < numFeatures && j < len(f.Features); j++ {
			if maxs[j] > mins[j] {
				scaledFeatures[j] = (f.Features[j] - mins[j]) / (maxs[j] - mins[j])
			} else {
				scaledFeatures[j] = 0
			}
		}
		scaled[i] = &FeatureVector{
			Features: scaledFeatures,
			Labels:   f.Labels,
		}
	}

	return scaled
}

func ExtractEventFeatures(processCount, networkCount int, uniqueIPs, uniquePorts int, port80, port443, nonStdPort float64) *EventFeatures {
	hourOfDay := float64(time.Now().Hour())
	dayOfWeek := float64(time.Now().Weekday())

	totalPorts := port80 + port443 + nonStdPort
	port80Ratio := 0.0
	port443Ratio := 0.0
	nonStdPortRatio := 0.0

	if totalPorts > 0 {
		port80Ratio = port80 / totalPorts
		port443Ratio = port443 / totalPorts
		nonStdPortRatio = nonStdPort / totalPorts
	}

	externalIPRatio := 0.0
	if networkCount > 0 {
		externalIPRatio = float64(uniqueIPs) / float64(networkCount)
	}

	return &EventFeatures{
		HourOfDay:       hourOfDay / 24.0,
		DayOfWeek:       dayOfWeek / 7.0,
		ProcessCount:    math.Tanh(float64(processCount)),
		NetworkCount:    math.Tanh(float64(networkCount)),
		UniqueIPs:       math.Tanh(float64(uniqueIPs)),
		UniquePorts:     math.Tanh(float64(uniquePorts)),
		AvgConnDuration: 0,
		CPUUsage:        0,
		MemoryUsage:     0,
		SignatureRate:   1.0,
		Port80Ratio:     port80Ratio,
		Port443Ratio:    port443Ratio,
		NonStdPortRatio: nonStdPortRatio,
		ExternalIPRatio: externalIPRatio,
	}
}

func (ef *EventFeatures) ToFeatureVector() *FeatureVector {
	return &FeatureVector{
		Features: []float64{
			ef.HourOfDay,
			ef.DayOfWeek,
			ef.ProcessCount,
			ef.NetworkCount,
			ef.UniqueIPs,
			ef.UniquePorts,
			ef.AvgConnDuration,
			ef.CPUUsage,
			ef.MemoryUsage,
			ef.SignatureRate,
			ef.Port80Ratio,
			ef.Port443Ratio,
			ef.NonStdPortRatio,
			ef.ExternalIPRatio,
		},
		Labels: []string{
			"hour_of_day",
			"day_of_week",
			"process_count",
			"network_count",
			"unique_ips",
			"unique_ports",
			"avg_conn_duration",
			"cpu_usage",
			"memory_usage",
			"signature_rate",
			"port_80_ratio",
			"port_443_ratio",
			"non_std_port_ratio",
			"external_ip_ratio",
		},
	}
}
