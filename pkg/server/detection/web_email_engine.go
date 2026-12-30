package detection

import (
	"context"
	"fmt"
	"strings"
	"time"

	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/enrichment"
)

// URLMatcher checks URLs and domains against malicious URL threat-intel feeds and custom blocklists.
type URLMatcher interface {
	MatchURL(rawURL string) (enrichment.URLIndicator, bool)
	MatchDomain(domain string) (enrichment.URLIndicator, bool)
}

// URLReputationEvaluator evaluates a URL/domain with full scoring, typosquatting, and process correlation.
type URLReputationEvaluator interface {
	Evaluate(ctx context.Context, req enrichment.URLRiskRequest) enrichment.URLRiskReport
}

func evaluateURLAndDNSEvent(ctx context.Context, event *pb.Event, matcher URLMatcher, repEngine URLReputationEvaluator) []Alert {
	if event == nil {
		return nil
	}
	var alerts []Alert

	switch e := event.EventData.(type) {
	case *pb.Event_Network:
		n := e.Network
		if n == nil {
			return nil
		}
		proto := strings.ToLower(strings.TrimSpace(n.Protocol))
		target := strings.TrimSpace(n.RemoteAddress)
		if target == "" {
			return nil
		}
		switch proto {
		case "dns":
			if repEngine != nil {
				rep := repEngine.Evaluate(ctx, enrichment.URLRiskRequest{
					Domain:      target,
					ProcessName: n.ProcessName,
					HostID:      event.HostId,
					PID:         int(n.Pid),
				})
				if a := buildURLReputationAlert(event, rep, int(n.Pid), n.ProcessName, ""); a != nil {
					alerts = append(alerts, *a)
				}
			} else if matcher != nil {
				if ind, ok := matcher.MatchDomain(target); ok {
					alerts = append(alerts, buildURLAlert(event, "", target, ind, 90, []string{
						fmt.Sprintf("Consulta DNS a dominio malicioso (%s)", ind.Source),
					}, int(n.Pid), n.ProcessName, ""))
				}
			}
		case "url", "http", "https":
			alerts = append(alerts, evaluateURLCandidate(ctx, event, matcher, repEngine, target, int(n.Pid), n.ProcessName, "")...)
		}

	case *pb.Event_Process:
		p := e.Process
		if p == nil || strings.TrimSpace(p.CommandLine) == "" {
			return nil
		}
		urls := common.ExtractURLsFromText(p.CommandLine)
		for _, u := range urls {
			alerts = append(alerts, evaluateProcessURLCandidate(ctx, matcher, repEngine, event, u, p)...)
			if len(alerts) >= 3 {
				break
			}
		}

	case *pb.Event_Hash:
		h := e.Hash
		if h == nil {
			return nil
		}
		if payload, ok := common.DecodeURLPayload(h.ProcessName); ok {
			candidate := payload.URL
			if candidate == "" {
				candidate = payload.Domain
			}
			alerts = append(alerts, evaluateURLCandidate(ctx, event, matcher, repEngine, candidate, int(payload.PID), payload.ProcessName, "")...)
		}
	}

	return alerts
}

// evaluateProcessURLCandidate evalúa una URL extraída de la línea de comandos
// de un proceso, propagando el contexto completo (ruta, hash, línea de
// comandos, host) para que las entradas acotadas de la lista blanca casen.
func evaluateProcessURLCandidate(ctx context.Context, matcher URLMatcher, repEngine URLReputationEvaluator, event *pb.Event, candidate string, p *pb.ProcessEvent) []Alert {
	if repEngine != nil {
		rep := repEngine.Evaluate(ctx, enrichment.URLRiskRequest{
			URL:         candidate,
			ProcessName: p.Name,
			ProcessPath: p.Path,
			SHA256:      p.Hash,
			CommandLine: p.CommandLine,
			HostID:      event.HostId,
			PID:         int(p.Pid),
		})
		if a := buildURLReputationAlert(event, rep, int(p.Pid), p.Name, p.CommandLine); a != nil {
			return []Alert{*a}
		}
		return nil
	}
	// Sin motor de reputación, el camino legacy (feeds + heurística) no
	// dispone de comprobación de allowlist con contexto: se comporta igual
	// que antes, y las entradas acotadas solo aplican vía repEngine.
	return evaluateURLCandidate(ctx, event, matcher, nil, candidate, int(p.Pid), p.Name, p.CommandLine)
}

func evaluateURLCandidate(ctx context.Context, event *pb.Event, matcher URLMatcher, repEngine URLReputationEvaluator, candidate string, pid int, procName, cmdLine string) []Alert {
	if repEngine != nil {
		rep := repEngine.Evaluate(ctx, enrichment.URLRiskRequest{
			HostID:      event.HostId,
			URL:         candidate,
			ProcessName: procName,
			PID:         pid,
			CommandLine: cmdLine,
		})
		if a := buildURLReputationAlert(event, rep, pid, procName, cmdLine); a != nil {
			return []Alert{*a}
		}
		return nil
	}

	normURL, host, ok := common.NormalizeURL(candidate)
	if !ok {
		if matcher != nil {
			if ind, matched := matcher.MatchDomain(candidate); matched {
				return []Alert{buildURLAlert(event, "", common.NormalizeDomain(candidate), ind, 90, []string{
					fmt.Sprintf("Dominio malicioso detectado en %s (%s)", ind.Source, ind.Category),
				}, pid, procName, cmdLine)}
			}
		}
		return nil
	}

	if matcher != nil {
		if ind, matched := matcher.MatchURL(normURL); matched {
			return []Alert{buildURLAlert(event, normURL, host, ind, 95, []string{
				fmt.Sprintf("URL maliciosa confirmada por %s (%s)", ind.Source, ind.Category),
			}, pid, procName, cmdLine)}
		}
	}

	hScore, hReasons := common.EvaluateURLHeuristics(normURL)
	if hScore >= 70 {
		ind := enrichment.URLIndicator{
			URL:      normURL,
			Domain:   host,
			Source:   "url_heuristic",
			Category: "suspicious_url",
		}
		return []Alert{buildURLAlert(event, normURL, host, ind, float64(hScore), hReasons, pid, procName, cmdLine)}
	}
	return nil
}

func buildURLReputationAlert(event *pb.Event, rep enrichment.URLRiskReport, pid int, procName, cmdLine string) *Alert {
	threshold := 50
	if rep.ProcessContext == "high_risk_process" {
		threshold = 40
	}
	if rep.Score < threshold {
		return nil
	}
	primarySource := "url_reputation"
	if len(rep.Sources) > 0 {
		primarySource = rep.Sources[0]
	}
	cat := "suspicious_url"
	if len(rep.MatchedFeeds) > 0 && rep.MatchedFeeds[0].Category != "" {
		cat = rep.MatchedFeeds[0].Category
	}
	sev := "high"
	if rep.Score >= 80 {
		sev = "critical"
	} else if rep.Score < 50 {
		sev = "medium"
	}

	targetDisplay := firstNonEmpty(rep.URL, rep.Domain)
	ruleID := "url_intel/" + primarySource
	if primarySource == "url_heuristic" || primarySource == "typosquatting" {
		ruleID = "url_heuristic/" + primarySource
	}

	iocType := "domain"
	iocVal := rep.Domain
	if rep.URL != "" {
		iocType = "url"
		iocVal = rep.URL
	}

	evData := map[string]interface{}{
		"url":             rep.URL,
		"domain":          rep.Domain,
		"url_hash":        rep.URLHash,
		"remote_address":  firstNonEmpty(rep.Domain, rep.URL),
		"source":          primarySource,
		"sources":         rep.Sources,
		"category":        cat,
		"risk_level":      rep.RiskLevel,
		"confidence":      rep.Confidence,
		"score_breakdown": rep.ScoreBreakdown,
		"process_context": rep.ProcessContext,
		"reasons":         rep.Reasons,
	}
	if rep.Typosquatting != nil {
		evData["typosquatting"] = rep.Typosquatting
	}
	if pid > 0 {
		evData["pid"] = pid
	}
	if procName != "" {
		evData["process_name"] = procName
	}
	if cmdLine != "" {
		evData["command_line"] = cmdLine
	}

	return &Alert{
		ID:              fmt.Sprintf("url_%s_%s_%d", primarySource, event.HostId, time.Now().UnixNano()),
		RuleID:          ruleID,
		RuleTitle:       fmt.Sprintf("URL/Dominio de riesgo %s (%s): %s", strings.ToUpper(rep.RiskLevel), strings.Join(rep.Sources, "+"), targetDisplay),
		Severity:        sev,
		Description:     strings.Join(rep.Reasons, "; "),
		HostID:          event.HostId,
		EventID:         event.EventId,
		Timestamp:       time.Now(),
		EventData:       evData,
		Category:        "network",
		Tags:            []string{"url_intel", primarySource, "attack.initial_access", "attack.t1566.002"},
		Status:          "new",
		Score:           float64(rep.Score),
		DetectionMethod: "url_reputation",
		DetectionType:   "malicious_url",
		Engine:          "url_intel",
		EngineVersion:   "2",
		Source:          primarySource,
		IOCType:         iocType,
		IOCValue:        iocVal,
		Indicators:      rep.Reasons,
	}
}

func buildURLAlert(event *pb.Event, rawURL, domain string, ind enrichment.URLIndicator, score float64, reasons []string, pid int, procName, cmdLine string) Alert {
	method := "url_reputation"
	ruleID := "url_intel/" + ind.Source
	title := fmt.Sprintf("Acceso a URL/Dominio malicioso (%s): %s", ind.Source, firstNonEmpty(rawURL, domain))
	sev := "high"
	if score >= 90 {
		sev = "critical"
	}
	if ind.Source == "url_heuristic" {
		method = "url_heuristic"
		ruleID = "url_heuristic/suspicious_url"
		title = fmt.Sprintf("URL altamente sospechosa detectada: %s", firstNonEmpty(rawURL, domain))
	}

	iocType := "domain"
	iocVal := domain
	if rawURL != "" {
		iocType = "url"
		iocVal = rawURL
	}

	evData := map[string]interface{}{
		"url":            rawURL,
		"domain":         domain,
		"remote_address": firstNonEmpty(domain, rawURL),
		"source":         ind.Source,
		"category":       ind.Category,
		"reasons":        reasons,
	}
	if pid > 0 {
		evData["pid"] = pid
	}
	if procName != "" {
		evData["process_name"] = procName
	}
	if cmdLine != "" {
		evData["command_line"] = cmdLine
	}

	desc := fmt.Sprintf("Acceso detectado a %s (fuente: %s, categoría: %s).", firstNonEmpty(rawURL, domain), ind.Source, ind.Category)
	if len(reasons) > 0 {
		desc += " " + strings.Join(reasons, "; ")
	}

	return Alert{
		ID:              fmt.Sprintf("url_%s_%s_%d", ind.Source, event.HostId, time.Now().UnixNano()),
		RuleID:          ruleID,
		RuleTitle:       title,
		Severity:        sev,
		Description:     desc,
		HostID:          event.HostId,
		EventID:         event.EventId,
		Timestamp:       time.Now(),
		EventData:       evData,
		Category:        "network",
		Tags:            []string{"url_intel", ind.Source, "attack.initial_access", "attack.t1566.002"},
		Status:          "new",
		Score:           score,
		DetectionMethod: method,
		DetectionType:   "malicious_url",
		Engine:          "url_intel",
		EngineVersion:   "1",
		Source:          ind.Source,
		IOCType:         iocType,
		IOCValue:        iocVal,
		Indicators:      reasons,
	}
}

func evaluateAgentEmailEvent(event *pb.Event, urlMatcher URLMatcher, hashMatcher FileIOCMatcher) []Alert {
	if event == nil {
		return nil
	}
	h := event.GetHash()
	if h == nil {
		return nil
	}
	res, ok := common.DecodeEmailPayload(h.ProcessName)
	if !ok || res == nil {
		return nil
	}

	EnrichEmailResult(res, urlMatcher, hashMatcher)
	if res.RiskScore < 40 {
		return nil
	}

	return []Alert{*BuildEmailAlert(event.HostId, event.EventId, res)}
}

// EnrichEmailResult enriches an EmailAnalysisResult against URL feeds and file-hash IOC feeds.
func EnrichEmailResult(res *common.EmailAnalysisResult, urlMatcher URLMatcher, hashMatcher FileIOCMatcher) {
	if res == nil {
		return
	}
	if urlMatcher != nil {
		seenURL := make(map[string]bool)
		for _, m := range res.MaliciousURLs {
			seenURL[m.URL] = true
		}
		for _, rawURL := range res.ExtractedURLs {
			if ind, matched := urlMatcher.MatchURL(rawURL); matched {
				if !seenURL[rawURL] {
					seenURL[rawURL] = true
					_, host, _ := common.NormalizeURL(rawURL)
					res.MaliciousURLs = append(res.MaliciousURLs, common.URLMatchSummary{
						URL:        rawURL,
						Domain:     firstNonEmpty(host, ind.Domain),
						Source:     ind.Source,
						Category:   ind.Category,
						ThreatType: ind.ThreatType,
					})
					res.RiskScore += 75
					res.Reasons = append(res.Reasons, fmt.Sprintf("URL maliciosa en correo (%s): %s", ind.Source, rawURL))
				}
			}
		}
	}

	if hashMatcher != nil {
		for i := range res.Attachments {
			att := &res.Attachments[i]
			if att.SHA256 != "" {
				if ioc, matched := hashMatcher.MatchFileHash(att.SHA256); matched {
					att.RiskScore = 100
					att.Reasons = append(att.Reasons, fmt.Sprintf("Hash de adjunto coincide con IOC ThreatFox (%s)", ioc.IOCID))
					res.RiskScore += 90
					res.Reasons = append(res.Reasons, fmt.Sprintf("Adjunto %s coincide con malware conocido (%s)", att.Filename, ioc.IOCID))
				}
			}
			for _, ih := range att.InnerHashes {
				if ioc, matched := hashMatcher.MatchFileHash(ih); matched {
					att.RiskScore = 100
					att.Reasons = append(att.Reasons, fmt.Sprintf("Archivo interno en adjunto coincide con IOC (%s)", ioc.IOCID))
					res.RiskScore += 90
					res.Reasons = append(res.Reasons, fmt.Sprintf("Archivo interno en %s coincide con malware (%s)", att.Filename, ioc.IOCID))
				}
			}
		}
	}

	common.RecomputeEmailVerdict(res)
}

// BuildEmailAlert constructs a Sentinel Alert from an inspected email result.
func BuildEmailAlert(hostID, eventID string, res *common.EmailAnalysisResult) *Alert {
	ruleID := "email/malicious_email"
	title := "Correo electrónico malicioso detectado"
	malAttName := ""
	for _, att := range res.Attachments {
		if att.RiskScore >= 70 {
			malAttName = att.Filename
			break
		}
	}
	if malAttName != "" {
		ruleID = "email/malicious_attachment"
		title = fmt.Sprintf("Adjunto malicioso en correo: %s", malAttName)
	} else if len(res.MaliciousURLs) > 0 {
		ruleID = "email/phishing_url"
		title = "Correo con URL maliciosa / phishing"
	}
	if res.Subject != "" {
		title = fmt.Sprintf("%s (%s)", title, res.Subject)
	}

	var firstSHA string
	for _, att := range res.Attachments {
		if att.RiskScore >= 40 && att.SHA256 != "" {
			firstSHA = att.SHA256
			break
		}
	}
	var malDomains []string
	domSeen := make(map[string]bool)
	for _, m := range res.MaliciousURLs {
		d := common.NormalizeDomain(m.Domain)
		if d != "" && !common.IsSharedHostingDomain(d) && !domSeen[d] {
			domSeen[d] = true
			malDomains = append(malDomains, d)
		}
	}

	evData := map[string]interface{}{
		"file_path":           res.FilePath,
		"path":                res.FilePath,
		"from":                res.From,
		"reply_to":            res.ReplyTo,
		"subject":             res.Subject,
		"verdict":             res.Verdict,
		"risk_score":          res.RiskScore,
		"spf":                 res.SPFStatus,
		"dkim":                res.DKIMStatus,
		"dmarc":               res.DMARCStatus,
		"spoofing_indicators": res.SpoofingIndicators,
		"phishing_indicators": res.PhishingIndicators,
		"extracted_urls":      res.ExtractedURLs,
		"malicious_urls":      res.MaliciousURLs,
		"malicious_domains":   malDomains,
		"attachments":         res.Attachments,
		"reasons":             res.Reasons,
		"action_taken":        res.ActionTaken,
	}
	if firstSHA != "" {
		evData["sha256"] = firstSHA
	}

	desc := fmt.Sprintf("Correo sospechoso/malicioso (score=%d, veredicto=%s)", res.RiskScore, res.Verdict)
	if res.From != "" {
		desc += fmt.Sprintf(" de %s", res.From)
	}
	if len(res.Reasons) > 0 {
		desc += ": " + strings.Join(res.Reasons[:min(len(res.Reasons), 4)], "; ")
	}

	iocType := "email"
	iocVal := firstNonEmpty(firstSHA, res.From, res.FilePath)
	if firstSHA != "" {
		iocType = "file"
	}

	// The phishing technique says how the mail reached the user: a malicious
	// attachment is a spearphishing attachment, a malicious link a
	// spearphishing link, and any other malicious mail plain phishing.
	phishingTechnique := "attack.t1566"
	switch ruleID {
	case "email/malicious_attachment":
		phishingTechnique = "attack.t1566.001"
	case "email/phishing_url":
		phishingTechnique = "attack.t1566.002"
	}

	return &Alert{
		ID:              fmt.Sprintf("email_%s_%d", hostID, time.Now().UnixNano()),
		RuleID:          ruleID,
		RuleTitle:       title,
		Severity:        res.Severity,
		Description:     desc,
		HostID:          hostID,
		EventID:         eventID,
		Timestamp:       time.Now(),
		EventData:       evData,
		Category:        "email",
		Tags:            []string{"email", "phishing", "attack.initial_access", phishingTechnique},
		Status:          "new",
		Score:           float64(res.RiskScore),
		DetectionMethod: "email_inspection",
		DetectionType:   "malicious_email",
		Engine:          "email_guard",
		EngineVersion:   "1",
		Source:          "email_guard",
		IOCType:         iocType,
		IOCValue:        iocVal,
		Indicators:      res.Reasons,
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
