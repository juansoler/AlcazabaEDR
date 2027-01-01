package detection

import (
	"fmt"
	"strconv"
	"strings"
)

// Sigma conditions are a small boolean language:
//
//	selection and not filter
//	selection1 or selection2
//	1 of selection*
//	all of them
//	(selection1 or selection2) and not filter
//
// The parser below implements exactly that grammar. Anything outside it
// (aggregations such as "| count() > 5", "near", "fieldref", ...) is rejected
// so the rule is skipped instead of being evaluated incorrectly.

var errUnsupportedCondition = fmt.Errorf("unsupported condition")

// sigmaNode is a parsed condition.
type sigmaNode interface {
	eval(m *sigmaMatcher) (bool, error)
}

// sigmaTerm references one selector by name.
type sigmaTerm struct {
	name string
}

func (t sigmaTerm) eval(m *sigmaMatcher) (bool, error) {
	selector, ok := m.selectors[t.name]
	if !ok {
		// A condition may reference a selector that does not exist. Sigma
		// treats that as an evaluation error; it is safer to skip the rule
		// than to silently treat the term as false.
		return false, fmt.Errorf("condition references unknown selector %q", t.name)
	}
	return m.matchSelector(selector)
}

// sigmaQuantifier implements "1 of selection*", "all of them" and
// "2 of ($a*, $b*)".
type sigmaQuantifier struct {
	min      int
	all      bool
	patterns []string
	them     bool
}

func (q sigmaQuantifier) eval(m *sigmaMatcher) (bool, error) {
	names := make([]string, 0, len(m.selectors))
	if q.them {
		for name := range m.selectors {
			names = append(names, name)
		}
	} else {
		for name := range m.selectors {
			for _, pattern := range q.patterns {
				if sigmaGlobMatch(pattern, name) {
					names = append(names, name)
					break
				}
			}
		}
	}
	if len(names) == 0 {
		return false, fmt.Errorf("condition matches no selector")
	}

	matched := 0
	for _, name := range names {
		ok, err := m.matchSelector(m.selectors[name])
		if err != nil {
			return false, err
		}
		if ok {
			matched++
		}
	}
	if q.all {
		return matched == len(names), nil
	}
	return matched >= q.min, nil
}

type sigmaAnd struct{ left, right sigmaNode }

func (a sigmaAnd) eval(m *sigmaMatcher) (bool, error) {
	ok, err := a.left.eval(m)
	if err != nil || !ok {
		return false, err
	}
	return a.right.eval(m)
}

type sigmaOr struct{ left, right sigmaNode }

func (o sigmaOr) eval(m *sigmaMatcher) (bool, error) {
	ok, err := o.left.eval(m)
	if err != nil {
		return false, err
	}
	if ok {
		return true, nil
	}
	return o.right.eval(m)
}

type sigmaNot struct{ child sigmaNode }

func (n sigmaNot) eval(m *sigmaMatcher) (bool, error) {
	ok, err := n.child.eval(m)
	if err != nil {
		return false, err
	}
	if ok {
		return false, nil
	}
	// Do not invert a negative filter whose entire selector depends solely on
	// uncollected telemetry fields (e.g. ParentCommandLine/OriginalFileName/CurrentDirectory).
	switch child := n.child.(type) {
	case sigmaTerm:
		if sel, exists := m.selectors[child.name]; exists && m.selectorUsesOnlyUnpopulatedFields(sel) {
			return false, nil
		}
	case sigmaQuantifier:
		names := child.matchingSelectors(m.selectors)
		if len(names) > 0 {
			allUnpopulated := true
			for _, name := range names {
				if !m.selectorUsesOnlyUnpopulatedFields(m.selectors[name]) {
					allUnpopulated = false
					break
				}
			}
			if allUnpopulated {
				return false, nil
			}
		}
	}
	return true, nil
}

func (q sigmaQuantifier) matchingSelectors(selectors map[string]interface{}) []string {
	names := make([]string, 0, len(selectors))
	if q.them {
		for name := range selectors {
			names = append(names, name)
		}
		return names
	}
	for name := range selectors {
		for _, pattern := range q.patterns {
			if sigmaGlobMatch(pattern, name) {
				names = append(names, name)
				break
			}
		}
	}
	return names
}

// --- parser ------------------------------------------------------------------

type sigmaConditionParser struct {
	tokens []string
	pos    int
}

func parseSigmaCondition(condition string) (sigmaNode, error) {
	tokens, err := tokenizeSigmaCondition(condition)
	if err != nil {
		return nil, err
	}
	if len(tokens) == 0 {
		return nil, fmt.Errorf("empty condition")
	}

	p := &sigmaConditionParser{tokens: tokens}
	node, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.tokens) {
		return nil, fmt.Errorf("unexpected %q at the end of the condition", p.tokens[p.pos])
	}
	return node, nil
}

// tokenizeSigmaCondition splits the condition into parentheses, keywords and
// selector names. Aggregations are rejected here.
func tokenizeSigmaCondition(condition string) ([]string, error) {
	if strings.ContainsAny(condition, "|") {
		return nil, fmt.Errorf("%w: aggregation", errUnsupportedCondition)
	}
	lower := strings.ToLower(condition)
	for _, unsupported := range []string{" near ", "fieldref", " count(", " by "} {
		if strings.Contains(lower, unsupported) {
			return nil, fmt.Errorf("%w: %s", errUnsupportedCondition, strings.TrimSpace(unsupported))
		}
	}

	var tokens []string
	current := strings.Builder{}
	flush := func() {
		if current.Len() > 0 {
			tokens = append(tokens, current.String())
			current.Reset()
		}
	}
	for _, r := range condition {
		switch r {
		case '(', ')':
			flush()
			tokens = append(tokens, string(r))
		case ' ', '\t', '\n', '\r':
			flush()
		default:
			current.WriteRune(r)
		}
	}
	flush()
	return tokens, nil
}

func (p *sigmaConditionParser) peek() string {
	if p.pos < len(p.tokens) {
		return p.tokens[p.pos]
	}
	return ""
}

func (p *sigmaConditionParser) next() string {
	token := p.peek()
	p.pos++
	return token
}

func (p *sigmaConditionParser) accept(keyword string) bool {
	if strings.EqualFold(p.peek(), keyword) {
		p.pos++
		return true
	}
	return false
}

func (p *sigmaConditionParser) parseOr() (sigmaNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.accept("or") {
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = sigmaOr{left: left, right: right}
	}
	return left, nil
}

func (p *sigmaConditionParser) parseAnd() (sigmaNode, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for p.accept("and") {
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = sigmaAnd{left: left, right: right}
	}
	return left, nil
}

func (p *sigmaConditionParser) parseNot() (sigmaNode, error) {
	if p.accept("not") {
		child, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return sigmaNot{child: child}, nil
	}
	return p.parsePrimary()
}

func (p *sigmaConditionParser) parsePrimary() (sigmaNode, error) {
	token := p.next()
	switch {
	case token == "":
		return nil, fmt.Errorf("unexpected end of condition")
	case token == "(":
		node, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.next() != ")" {
			return nil, fmt.Errorf("missing closing parenthesis")
		}
		return node, nil
	case token == ")":
		return nil, fmt.Errorf("unexpected closing parenthesis")
	}

	lower := strings.ToLower(token)
	if lower == "all" || lower == "any" || isSigmaNumber(lower) {
		return p.parseQuantifier(lower)
	}
	return sigmaTerm{name: token}, nil
}

func (p *sigmaConditionParser) parseQuantifier(keyword string) (sigmaNode, error) {
	if !p.accept("of") {
		return nil, fmt.Errorf("expected \"of\" after %q", keyword)
	}

	quantifier := sigmaQuantifier{min: 1}
	switch keyword {
	case "all":
		quantifier.all = true
	case "any":
		quantifier.min = 1
	default:
		n, err := strconv.Atoi(keyword)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("invalid quantifier %q", keyword)
		}
		quantifier.min = n
	}

	target := p.next()
	switch strings.ToLower(target) {
	case "them":
		quantifier.them = true
		return quantifier, nil
	case "(":
		for {
			name := p.next()
			if name == "" {
				return nil, fmt.Errorf("unterminated selector list")
			}
			if name == ")" {
				break
			}
			if name == "," {
				continue
			}
			quantifier.patterns = append(quantifier.patterns, name)
		}
		if len(quantifier.patterns) == 0 {
			return nil, fmt.Errorf("empty selector list")
		}
		return quantifier, nil
	case "":
		return nil, fmt.Errorf("missing selector after \"of\"")
	}

	quantifier.patterns = []string{target}
	return quantifier, nil
}

func isSigmaNumber(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// sigmaGlobMatch matches a selector name against a pattern that may contain
// "*". Selector names only use letters, digits, "_" and "*", so a plain
// prefix/suffix match is enough.
func sigmaGlobMatch(pattern, name string) bool {
	if pattern == name {
		return true
	}
	if !strings.Contains(pattern, "*") {
		return false
	}
	return wildcardMatch(pattern, name)
}
