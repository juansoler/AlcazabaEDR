package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"

	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/actions"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/emailproxy"
	"sentinel/pkg/server/enrichment"
	"sentinel/pkg/server/fleet"
	"sentinel/pkg/server/geoblock"
	"sentinel/pkg/server/ingest"
	"sentinel/pkg/server/maintenance"
	"sentinel/pkg/server/notify"
	"sentinel/pkg/server/pipeline"
	"sentinel/pkg/server/reputation"
	"sentinel/pkg/server/response"
	"sentinel/pkg/server/storage"
	"sentinel/pkg/server/storage/postgres"
	"sentinel/pkg/server/vpatch"
	"sentinel/pkg/server/wazuh"
)

func loadServerTLSConfig(certsDir string) (*tls.Config, error) {
	// Load server certificate
	serverCert, err := tls.LoadX509KeyPair(
		filepath.Join(certsDir, "server.crt"),
		filepath.Join(certsDir, "server.key"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to load server certificate: %w", err)
	}

	// Load CA certificate
	caCert, err := os.ReadFile(filepath.Join(certsDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("failed to read CA certificate: %w", err)
	}

	certPool := x509.NewCertPool()
	if !certPool.AppendCertsFromPEM(caCert) {
		return nil, fmt.Errorf("failed to parse CA certificate")
	}

	return &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    certPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "grpc-exp"},
	}, nil
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// version is injected at build time via -ldflags "-X main.version=x.y.z".
var version = "dev"

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("Invalid configuration: %v", err)
	}
	log.Printf("Starting Sentinel Server %s with Detection Engine and mTLS...", version)

	// Initialize ClickHouse client
	chClient, err := storage.NewClickHouseClient(cfg.ClickHouseDSN)
	if err != nil {
		log.Fatalf("Failed to connect to ClickHouse: %v", err)
	}
	defer chClient.Close()

	log.Println("Connected to ClickHouse successfully")

	// Initialize PostgreSQL, the metadata store. When POSTGRES_DSN is set
	// the database is required: the server refuses to start if it cannot
	// reach or migrate it. When it is empty the server runs in the explicit
	// development mode without metadata persistence, and says so.
	startupCtx, startupCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer startupCancel()

	var pgClient *postgres.Client
	if cfg.PostgresDSN != "" {
		pgClient, err = postgres.NewClient(startupCtx, cfg.PostgresDSN, postgres.Config{
			MaxConns:       cfg.PostgresMaxConns,
			ConnectTimeout: 10 * time.Second,
		})
		if err != nil {
			log.Fatalf("Failed to connect to PostgreSQL: %v", err)
		}
		defer pgClient.Close()
		if err := pgClient.Migrate(startupCtx); err != nil {
			log.Fatalf("Failed to migrate PostgreSQL: %v", err)
		}
		log.Println("Connected to PostgreSQL; migrations applied")
	} else {
		log.Println("WARNING: POSTGRES_DSN is not set - PostgreSQL is disabled (development mode): " +
			"the agent registry will not persist across restarts")
	}

	// Initialize detection engine
	detectionEngine := detection.NewMasterEngine()
	if err := detectionEngine.Initialize(); err != nil {
		log.Fatalf("Failed to initialize detection engine: %v", err)
	}

	// ThreatFox IOC feed: the indicators are matched against the file hashes
	// of the events. The feed is downloaded in the background, so a slow or
	// failing feed never blocks event ingestion.
	var threatFoxClient *enrichment.ThreatFoxClient
	if cfg.ThreatFoxEnabled {
		if cfg.AbuseCHAuthKey == "" {
			log.Println("WARNING: THREATFOX_ENABLED=true but ABUSECH_AUTH_KEY is not set; ThreatFox API v1 requires an Auth-Key")
		}
		threatFoxClient = enrichment.NewThreatFoxClient(nil)
		detectionEngine.SetFileIOCMatcher(threatFoxClient)
		log.Println("ThreatFox IOC feed enabled")
	} else {
		log.Println("ThreatFox IOC feed disabled (set THREATFOX_ENABLED=true to enable)")
	}

	urlFeeds := enrichment.NewURLFeedManager(enrichment.URLFeedConfigFromEnv("data"), nil)
	if threatFoxClient != nil {
		urlFeeds.SetThreatFox(threatFoxClient)
	}
	urlRepEngine := enrichment.NewURLReputationEngine(urlFeeds, enrichment.URLOnlineConfigFromEnv(), nil)
	if pgClient != nil {
		urlRepEngine.SetStore(postgresURLVerdictStore{db: pgClient})
		log.Println("URL reputation verdicts are kept in PostgreSQL")
	}
	if urlFeeds.Config().Enabled {
		detectionEngine.SetURLMatcher(urlFeeds)
		detectionEngine.SetURLReputationEngine(urlRepEngine)
		log.Println("Malicious URL feeds & reputation engine enabled (URLhaus/OpenPhish/PhishTank/Phishunt)")
	} else {
		log.Println("Malicious URL feeds disabled (URL_PROTECTION_ENABLED=false)")
	}

	// Initialize event pipeline
	eventPipeline := pipeline.NewPipeline(pipeline.DefaultConfig())
	log.Println("Event pipeline initialized with layered filtering")

	// Events are written to ClickHouse in batches by a single goroutine.
	writerCtx, stopWriter := context.WithCancel(context.Background())
	defer stopWriter()
	eventWriter := storage.NewEventWriter(chClient)
	go eventWriter.Run(writerCtx)

	// Initialize action manager
	actionManager := actions.NewActionManager()

	// Initialize WebSocket hub
	wsHub := NewWebSocketHub()
	go wsHub.Run()

	// API key for the HTTP/WebSocket API
	apiKey := loadAPIKey()

	// Load mTLS certificates. Secure by default: if certificates are
	// missing, the server refuses to start unless GRPC_INSECURE=true is
	// set explicitly for local development.
	tlsConfig, err := loadServerTLSConfig(cfg.MTLSCertDir)
	tlsEnabled := err == nil
	if err != nil {
		if !cfg.GRPCInsecure {
			log.Fatalf("Failed to load TLS certificates: %v. "+
				"Run 'go run scripts/generate_certs.go' or set GRPC_INSECURE=true for local development only.", err)
		}
		log.Printf("WARNING: GRPC_INSECURE=true - gRPC running WITHOUT mTLS (%v)", err)
		log.Println("This mode is for local development only. Do not use in production.")
	} else {
		log.Println("mTLS certificates loaded successfully")
	}

	// Create gRPC listener
	var lis net.Listener
	grpcAddr := "0.0.0.0:" + cfg.GRPCPort
	if tlsEnabled {
		lis, err = tls.Listen("tcp", grpcAddr, tlsConfig)
	} else {
		lis, err = net.Listen("tcp", grpcAddr)
	}
	if err != nil {
		log.Fatalf("Failed to listen: %v", err)
	}
	log.Printf("gRPC listener ready on %s (TLS: %v)", grpcAddr, tlsEnabled)

	// Threat intel: asynchronous reputation lookups for the addresses behind
	// alerts. Always create the worker so API keys saved from the Admin Panel
	// take effect immediately without restarting the server.
	alertEnrichment := NewAlertEnrichmentStore()
	threatIntelWorker := enrichment.NewThreatIntelWorker(nil)
	var tiSettings *ThreatIntelSettingsManager
	tiSettings = NewThreatIntelSettingsManager(context.Background(), pgClient, func(updatedCfg *enrichment.ThreatIntelConfig) {
		if len(updatedCfg.EnabledSources()) > 0 {
			threatIntelWorker.SetQuerier(enrichment.NewThreatIntelClient(updatedCfg))
			log.Printf("Threat intel enrichment reloaded for: %s", strings.Join(updatedCfg.EnabledSources(), ", "))
		} else {
			threatIntelWorker.SetQuerier(nil)
			log.Println("Threat intel enrichment disabled (no source enabled)")
		}
		if tiSettings != nil {
			urlFeeds.SetURLhausAuthKey(tiSettings.AbuseCHAuthKey())
		}
	})
	urlFeeds.SetURLhausAuthKey(tiSettings.AbuseCHAuthKey())
	threatIntelCfg := tiSettings.BuildEnrichmentConfig()
	if len(threatIntelCfg.EnabledSources()) > 0 {
		threatIntelWorker.SetQuerier(enrichment.NewThreatIntelClient(threatIntelCfg))
		log.Printf("Threat intel enrichment enabled for: %s", strings.Join(threatIntelCfg.EnabledSources(), ", "))
	} else {
		log.Println("Threat intel enrichment waiting for API keys (configure in Admin Panel or env)")
	}

	knownHashes := detection.NewKnownHashStore()
	if knownPath := strings.TrimSpace(os.Getenv("KNOWN_GOOD_HASHES_FILE")); knownPath != "" {
		if loaded, err := knownHashes.LoadFromFile(knownPath); err != nil {
			log.Printf("WARNING: failed to load known-good hashes from %s: %v", knownPath, err)
		} else {
			log.Printf("Known-good hash baseline loaded: %d hashes from %s", loaded, knownPath)
		}
	}

	var hashProviders []reputation.Provider
	if os.Getenv("HASH_REPUTATION_ENABLED") == "true" {
		if os.Getenv("CIRCL_HASHLOOKUP_ENABLED") != "false" {
			hashProviders = append(hashProviders, reputation.NewCIRCLProvider("", nil))
		}
		if cfg.AbuseCHAuthKey != "" {
			hashProviders = append(hashProviders, reputation.NewMalwareBazaarProvider("", cfg.AbuseCHAuthKey, nil))
		}
		if vtKey := strings.TrimSpace(os.Getenv("VIRUSTOTAL_API_KEY")); vtKey != "" {
			hashProviders = append(hashProviders, reputation.NewVirusTotalProvider("", vtKey, 5, nil))
		}
	}

	// Create gRPC server
	grpcServer := grpc.NewServer()
	streamManager := NewAgentStreamManager()
	server := &Server{
		chClient:        chClient,
		eventWriter:     eventWriter,
		detectionEngine: detectionEngine,
		actionManager:   actionManager,
		wsHub:           wsHub,
		streamManager:   streamManager,
		agents:          make(map[string]*AgentInfo),
		eventPipeline:   eventPipeline,
		threatIntel:     threatIntelWorker,
		alertEnrichment: alertEnrichment,
		tiSettings:      tiSettings,
		knownHashes:     knownHashes,
		pg:              pgClient,
	}

	var hashReputation *reputation.Service
	if len(hashProviders) > 0 {
		hashReputation = reputation.NewService(hashProviders, 6*time.Hour, func(req reputation.LookupRequest, v reputation.Verdict) {
			alert := detection.Alert{
				ID:          fmt.Sprintf("rep_%s_%s_%d", v.Source, req.HostID, time.Now().UnixNano()),
				RuleID:      "reputation/" + v.Source,
				RuleTitle:   fmt.Sprintf("Malicious file hash (%s)", v.Source),
				Severity:    "high",
				Description: fmt.Sprintf("File %q (SHA-256 %s) flagged by %s (family=%q, detections=%d).", req.FilePath, req.SHA256, v.Source, v.Family, v.Detections),
				HostID:      req.HostID,
				EventID:     req.EventID,
				Timestamp:   time.Now(),
				EventData: map[string]interface{}{
					"file_path":  req.FilePath,
					"path":       req.FilePath,
					"sha256":     req.SHA256,
					"source":     v.Source,
					"family":     v.Family,
					"detections": v.Detections,
				},
				Category:        "file",
				Tags:            []string{"reputation", v.Source, "attack.execution", "attack.t1204.002"},
				Status:          "new",
				Score:           85,
				DetectionMethod: "file_reputation",
				DetectionType:   "file_hash",
				Engine:          v.Source,
				Source:          v.Source,
				IOCType:         "file",
				IOCValue:        req.SHA256,
			}
			server.publishAlert(context.Background(), &alert)
		})
		server.hashReputation = hashReputation
		if pgClient != nil {
			// Verdicts survive a restart: a hash is not asked to its
			// providers again while its verdict is still valid.
			hashReputation.SetStore(postgresVerdictStore{db: pgClient})
			log.Println("File hash verdicts are kept in PostgreSQL")
		}
		log.Printf("File hash reputation enabled (%d providers)", len(hashProviders))
	}

	var notifier *notify.SMTPNotifier
	if smtpCfg := notify.LoadSMTPConfigFromEnv(); smtpCfg.Enabled() {
		notifier = notify.NewSMTPNotifier(smtpCfg)
		log.Println("SMTP alert notifications enabled")
	}
	var policyEngine *response.PolicyEngine
	if policyPath := strings.TrimSpace(os.Getenv("SENTINEL_POLICY_FILE")); policyPath != "" {
		if pe, err := response.LoadPoliciesFromFile(policyPath); err != nil {
			log.Printf("WARNING: failed to load response policies from %s: %v", policyPath, err)
		} else {
			policyEngine = pe
			log.Printf("Response policy engine loaded from %s", policyPath)
		}
	}

	// Threat response controller (quarantine, allowlist, actions, auto-prevention)
	responseServer := NewResponseServer(chClient, "data", streamManager, actionManager)
	responseServer.knownHashes = knownHashes
	responseServer.wsHub = wsHub
	responseServer.apiKey = apiKey
	responseServer.onAgentMeta = func(hostID, key, value string) {
		server.agentsMu.Lock()
		if agent, ok := server.agents[hostID]; ok {
			if agent.Metadata == nil {
				agent.Metadata = map[string]string{}
			}
			agent.Metadata[key] = value
		}
		server.agentsMu.Unlock()
	}
	server.onActionRes = responseServer.HandleActionResult

	// Alerts are persisted before they are broadcast; every event goes
	// through the single ingest path.
	onAlertFn := func(alert detection.Alert) {
		if server.vpatchServer != nil {
			server.vpatchServer.RecordFromAlert(alert)
		}
		if server.predictiveServer != nil {
			server.predictiveServer.IngestAlert(alert)
		}
		if server.apexServer != nil {
			server.apexServer.ObserveAlert(alert)
		}
		if server.wazuhManager != nil {
			var hostname, hostIP string
			server.agentsMu.RLock()
			if ag, ok := server.agents[alert.HostID]; ok && ag != nil {
				hostname = ag.Hostname
				hostIP = ag.IP
			}
			server.agentsMu.RUnlock()
			server.wazuhManager.HandleAlcazabaAlert(alert, hostname, hostIP)
		}
		autoContained := responseServer.EvaluateAutoPrevention(alert)
		if notifier != nil && (strings.EqualFold(alert.Severity, "high") || strings.EqualFold(alert.Severity, "critical")) {
			subject := fmt.Sprintf("[Sentinel %s] %s on %s", strings.ToUpper(alert.Severity), alert.RuleTitle, alert.HostID)
			body := fmt.Sprintf("Alert ID: %s\nHost: %s\nRule: %s\nSeverity: %s\nDescription: %s\n",
				alert.ID, alert.HostID, alert.RuleID, alert.Severity, alert.Description)
			if err := notifier.Send(subject, body); err != nil {
				log.Printf("notify: failed to send alert email: %v", err)
			}
		}
		if policyEngine != nil {
			if rule, mode, matched := policyEngine.Evaluate(alert.HostID, alert.RuleID, alert.Severity, alert.Source, time.Now()); matched {
				log.Printf("policy: alert=%s matched rule=%q mode=%s actions=%v (approval required)",
					alert.ID, rule.Name, mode, rule.Actions)
			}
		}
		// Push an immediate endpoint notification for critical/high alerts so the user can react fast.
		if strings.EqualFold(alert.Severity, "critical") || strings.EqualFold(alert.Severity, "high") {
			pidStr := ""
			procName := ""
			filePath := ""
			if alert.EventData != nil {
				if p, ok := alert.EventData["pid"]; ok {
					pidStr = fmt.Sprintf("%v", p)
				}
				if n, ok := alert.EventData["name"]; ok {
					procName = fmt.Sprintf("%v", n)
				} else if n, ok := alert.EventData["process_name"]; ok {
					procName = fmt.Sprintf("%v", n)
				}
				if fp, ok := alert.EventData["file_path"]; ok {
					filePath = fmt.Sprintf("%v", fp)
				} else if fp, ok := alert.EventData["path"]; ok {
					filePath = fmt.Sprintf("%v", fp)
				}
			}
			switch strings.ToLower(filepath.Base(procName)) {
			case "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe":
				return
			}
			desc := alert.Description
			if autoContained {
				desc = "[AUTO-CUARENTENA APLICADA] " + desc
			}
			payload, _ := json.Marshal(map[string]string{
				"target_id":    alert.HostID,
				"target_type":  "host",
				"alert_id":     alert.ID,
				"title":        alert.RuleTitle,
				"description":  desc,
				"severity":     alert.Severity,
				"process_name": procName,
				"pid":          pidStr,
				"file_path":    filePath,
			})
			_ = streamManager.SendAction(alert.HostID, &pb.Action{
				ActionId:   fmt.Sprintf("notify_%d", time.Now().UnixNano()),
				ActionType: "notify",
				Parameters: payload,
			})
		}
	}
	server.onAlert = onAlertFn

	maintenanceMgr := maintenance.NewManager(pgClient, "data")
	maintenanceServer := NewMaintenanceServer(maintenanceMgr, streamManager, wsHub)
	server.maintenanceServer = maintenanceServer

	var uebaStore pipeline.UEBAStore
	if pgClient != nil {
		uebaStore = postgresUEBAStore{pg: pgClient}
	}
	uebaEngine := pipeline.NewUEBAEngine(pipeline.DefaultUEBAConfig(), "data", uebaStore)
	server.uebaServer = NewUEBAServer(uebaEngine)

	vpatchMgr := vpatch.NewManager("data")

	alertService := detection.NewAlertService(alertSink{chClient: chClient}, wsAlertBroadcaster{hub: wsHub}, detection.DefaultAlertServiceOptions())
	ingestService, err := ingest.New(eventPipeline, detectionEngine, alertService, eventWriter, ingest.Options{
		EventTimeout:       cfg.EventTimeout,
		AgentOS:            server.agentOS,
		SeverityFor:        eventPipeline.SeverityFor,
		OnAlert:            onAlertFn,
		SequenceCorrelator: pipeline.NewSequenceCorrelator(),
		UEBA:               uebaEngine,
		EvaluateVirtualPatch: func(hostID string, ev *pipeline.NormalizedEvent) []detection.Alert {
			hits := vpatchMgr.EvaluateRuntimeEvent(hostID, ev)
			if len(hits) == 0 {
				return nil
			}
			activityClass := ""
			if ev != nil && ev.EnrichedData != nil {
				if cls, ok := ev.EnrichedData["activity_class"].(string); ok {
					activityClass = strings.TrimSpace(cls)
				}
			}
			out := make([]detection.Alert, 0, len(hits))
			for _, hit := range hits {
				actionTaken := "detected"
				autoContain := false
				severity := hit.Rule.Severity
				score := 75.0
				isCompensating := strings.EqualFold(hit.ShieldKind, "compensating_guard")
				if isCompensating {
					if strings.EqualFold(activityClass, "legitimate") {
						actionTaken = "detected"
						autoContain = false
						score = 45.0
						severity = "medium"
					} else if strings.EqualFold(hit.Rule.Mode, "enforce") && hit.Rule.RuntimeGuard != nil && hit.Rule.RuntimeGuard.AutoContain {
						actionTaken = "contained"
						autoContain = true
						score = 80.0
					} else {
						score = 65.0
					}
				} else if strings.EqualFold(hit.Rule.Mode, "enforce") && hit.Rule.RuntimeGuard != nil && hit.Rule.RuntimeGuard.AutoContain {
					actionTaken = "contained"
					autoContain = true
					score = 90.0
				}

				title := fmt.Sprintf("Escudo Virtual [%s]: %s", strings.ToUpper(actionTaken), hit.Rule.Name)
				desc := fmt.Sprintf("Guardia Runtime Virtual: %s (PID %d, cmd=%q).", hit.Reason, hit.PID, hit.CommandLine)
				if isCompensating {
					title = fmt.Sprintf("Guardia Compensatoria [%s]: %s", strings.ToUpper(actionTaken), hit.Rule.Name)
					desc = fmt.Sprintf("Violación de política de comportamiento (Guardia Compensatoria): %s (PID %d, cmd=%q). Esto NO confirma explotación de %s.", hit.Reason, hit.PID, hit.CommandLine, hit.Rule.CVEID)
				} else if hit.Rule.CVEID != "" {
					title = fmt.Sprintf("Escudo %s [%s]: %s", hit.Rule.CVEID, strings.ToUpper(actionTaken), hit.Rule.Name)
				}

				out = append(out, detection.Alert{
					ID:              fmt.Sprintf("vpatch_rt_%s_%s_%d", hit.Rule.ID, hostID, time.Now().UnixNano()),
					RuleID:          "vpatch/" + hit.Rule.ID,
					RuleTitle:       title,
					Severity:        severity,
					Description:     desc,
					HostID:          hostID,
					Timestamp:       time.Now(),
					Category:        "virtual_patch",
					Tags:            append([]string{"virtual_patch", "cve_shield", "runtime_guard"}, hit.Rule.MITRETags...),
					Status:          "new",
					Score:           score,
					DetectionMethod: "virtual_patch",
					DetectionType:   "cve_shield",
					Engine:          "vpatch_runtime_guard",
					EngineVersion:   "1",
					Source:          "server_vpatch",
					EventData: map[string]interface{}{
						"rule_id":        hit.Rule.ID,
						"cve_id":         hit.Rule.CVEID,
						"associated_cve": hit.Rule.CVEID,
						"rule_name":      hit.Rule.Name,
						"layer":          "runtime_guard",
						"shield_kind":    hit.ShieldKind,
						"cve_assessment": hit.Assessment,
						"action_taken":   actionTaken,
						"pid":            hit.PID,
						"process_name":   hit.ProcessName,
						"parent_name":    hit.ParentName,
						"command_line":   hit.CommandLine,
						"auto_contain":   autoContain,
					},
				})
			}
			return out
		},
		IsInMaintenanceWindow: func(hostID, processPath string, ts time.Time) bool {
			if processPath == "host_summary" {
				_, ok := maintenanceMgr.MatchActiveForHost(hostID, ts, 0, 0)
				return ok
			}
			_, ok := maintenanceMgr.MatchForHost(common.WindowMatchInput{
				HostID:      hostID,
				ProcessPath: processPath,
				Now:         ts,
			})
			return ok
		},
		ShouldExclude: func(alert detection.Alert, ev *pipeline.NormalizedEvent) bool {
			if server.isHostProtectionPaused(alert.HostID) {
				return true
			}
			if responseServer == nil || responseServer.responseMgr == nil {
				return false
			}
			allowCtx := response.AllowContext{
				HostID: alert.HostID,
				RuleID: alert.RuleID,
			}
			var pid int
			if ev != nil {
				if ev.Process != nil {
					pid = ev.Process.PID
					allowCtx.ProcessName = ev.Process.Name
					allowCtx.ProcessPath = ev.Process.Path
					allowCtx.SHA256 = ev.Process.Hash
					allowCtx.CommandLine = ev.Process.CommandLine
					allowCtx.User = ev.Process.User
					allowCtx.ParentName = ev.Process.ParentName
					allowCtx.ParentPath = ev.Process.ParentPath
				}
				if ev.Network != nil {
					if pid == 0 {
						pid = ev.Network.PID
					}
					if allowCtx.ProcessName == "" {
						allowCtx.ProcessName = ev.Network.ProcessName
					}
					if allowCtx.ProcessPath == "" && strings.ContainsAny(ev.Network.ProcessName, `/\`) {
						allowCtx.ProcessPath = ev.Network.ProcessName
					}
					allowCtx.RemoteIP = ev.Network.DstIP
					allowCtx.RemotePort = ev.Network.DstPort
				}
				if ev.Hash != nil {
					if pid == 0 {
						pid = ev.Hash.PID
					}
					allowCtx.FilePath = ev.Hash.FilePath
					if allowCtx.SHA256 == "" {
						allowCtx.SHA256 = ev.Hash.SHA256
					}
					if allowCtx.ProcessName == "" {
						allowCtx.ProcessName = ev.Hash.ProcessName
					}
				}
				if ev.EnrichedData != nil {
					fillEmptyStr := func(dst *string, key string) {
						if *dst == "" {
							if v, ok := ev.EnrichedData[key].(string); ok && v != "" {
								*dst = v
							}
						}
					}
					fillEmptyStr(&allowCtx.ProcessPath, "process_path")
					fillEmptyStr(&allowCtx.CommandLine, "command_line")
					fillEmptyStr(&allowCtx.User, "user")
					fillEmptyStr(&allowCtx.SHA256, "sha256")
					fillEmptyStr(&allowCtx.ParentName, "parent_name")
					fillEmptyStr(&allowCtx.ParentPath, "parent_path")
				}
			}
			if pid > 0 && alertEnrichment != nil {
				if snap, ok := alertEnrichment.LookupProcess(alert.HostID, pid); ok {
					if allowCtx.ProcessName == "" {
						allowCtx.ProcessName = snap.Name
					}
					if allowCtx.ProcessPath == "" {
						allowCtx.ProcessPath = snap.Path
					}
					if allowCtx.CommandLine == "" {
						allowCtx.CommandLine = snap.CommandLine
					}
					if allowCtx.User == "" {
						allowCtx.User = snap.User
					}
					if allowCtx.SHA256 == "" {
						allowCtx.SHA256 = snap.Hash
					}
					if allowCtx.ParentName == "" {
						allowCtx.ParentName = snap.ParentName
					}
					if allowCtx.ParentPath == "" {
						allowCtx.ParentPath = snap.ParentPath
					}
				}
			}
			if alert.EventData != nil {
				fillED := func(dst *string, key string) {
					if *dst == "" {
						if v, ok := alert.EventData[key].(string); ok && v != "" {
							*dst = v
						}
					}
				}
				fillED(&allowCtx.RemoteIP, "remote_address")
				fillED(&allowCtx.ParentName, "parent_name")
				fillED(&allowCtx.ParentPath, "parent_path")
				fillED(&allowCtx.CommandLine, "command_line")
				fillED(&allowCtx.User, "user")
				fillED(&allowCtx.ProcessPath, "path")
				fillED(&allowCtx.ProcessPath, "process_path")
				fillED(&allowCtx.SHA256, "sha256")
				fillED(&allowCtx.RawURL, "url")
				if allowCtx.RawURL == "" {
					if d, ok := alert.EventData["domain"].(string); ok && d != "" {
						allowCtx.RawURL = d
					}
				}
				if allowCtx.RemotePort == 0 {
					switch p := alert.EventData["remote_port"].(type) {
					case int:
						allowCtx.RemotePort = p
					case int32:
						allowCtx.RemotePort = int(p)
					case int64:
						allowCtx.RemotePort = int(p)
					case float64:
						allowCtx.RemotePort = int(p)
					}
				}
			}
			ok, _ := responseServer.responseMgr.ShouldSuppressAlert(alert.RuleID, alert.Severity, allowCtx)
			return ok
		},
	})
	if err != nil {
		log.Fatalf("Failed to build the ingest service: %v", err)
	}
	server.shouldExclude = func(alert detection.Alert) bool {
		if responseServer == nil || responseServer.responseMgr == nil {
			return false
		}
		allowCtx := response.AllowContext{
			HostID: alert.HostID,
			RuleID: alert.RuleID,
		}
		if alert.EventData != nil {
			fill := func(dst *string, key string) {
				if *dst != "" {
					return
				}
				if v, ok := alert.EventData[key].(string); ok && v != "" {
					*dst = v
				}
			}
			fill(&allowCtx.ProcessName, "process_name")
			fill(&allowCtx.ProcessPath, "process_path")
			fill(&allowCtx.ProcessPath, "path")
			fill(&allowCtx.FilePath, "file_path")
			fill(&allowCtx.RemoteIP, "remote_address")
			fill(&allowCtx.ParentName, "parent_name")
			fill(&allowCtx.ParentPath, "parent_path")
			fill(&allowCtx.CommandLine, "command_line")
			fill(&allowCtx.User, "user")
			fill(&allowCtx.SHA256, "sha256")
			fill(&allowCtx.RawURL, "url")
			if allowCtx.RawURL == "" {
				if d, ok := alert.EventData["domain"].(string); ok && d != "" {
					allowCtx.RawURL = d
				}
			}
		}
		ok, _ := responseServer.responseMgr.ShouldSuppressAlert(alert.RuleID, alert.Severity, allowCtx)
		return ok
	}
	server.alertService = alertService
	server.ingest = ingestService

	// Known agents are restored from the registry as offline; their next
	// heartbeat marks them online.
	if pgClient != nil {
		loadAgentRegistry(startupCtx, pgClient, server)
	}

	pb.RegisterAgentServiceServer(grpcServer, server)

	reflection.Register(grpcServer)

	// Start the threat intel worker: it looks up the addresses queued behind
	// alerts and reports malicious ones through the finding handler.
	threatIntelCtx, cancelThreatIntel := context.WithCancel(context.Background())
	defer cancelThreatIntel()
	if threatIntelWorker != nil {
		threatIntelWorker.SetResultHandler(server.handleThreatIntelResult)
		threatIntelWorker.SetFindingHandler(server.handleThreatIntelFinding)
		go threatIntelWorker.Start(threatIntelCtx)
	}
	if threatFoxClient != nil {
		go refreshThreatFoxIOCs(threatIntelCtx, threatFoxClient, cfg.ThreatFoxRefresh)
	}
	if urlFeeds != nil && urlFeeds.Config().Enabled {
		go refreshURLFeeds(threatIntelCtx, urlFeeds, urlFeeds.Config().RefreshInterval)
	}
	if pgClient != nil {
		go pruneHashVerdicts(threatIntelCtx, hashVerdictPruneInterval, pgClient.DeleteExpiredURLVerdicts)
	}
	if hashReputation != nil {
		go hashReputation.Start(threatIntelCtx)
		if pgClient != nil {
			go pruneHashVerdicts(threatIntelCtx, hashVerdictPruneInterval, pgClient.DeleteExpiredHashVerdicts)
		}
	}

	// Start gRPC server
	go func() {
		log.Printf("gRPC server starting on %s", grpcAddr)
		if err := grpcServer.Serve(lis); err != nil {
			log.Fatalf("gRPC server failed: %v", err)
		}
	}()

	// HTTP API
	router := gin.Default()

	// Configure CORS using official middleware
	corsConfig := cors.Config{
		AllowOrigins:     cfg.CORSOrigins,
		AllowMethods:     []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"Origin", "Content-Type", "Accept", "Authorization", "X-API-Key"},
		ExposeHeaders:    []string{"Content-Length"},
		AllowCredentials: true,
		MaxAge:           12 * time.Hour,
	}
	router.Use(cors.New(corsConfig))

	log.Println("CORS middleware configured")

	// Agent deployment endpoints (install scripts, binaries, certs)
	deployServer := NewDeployServer(cfg.DeployDir, cfg.MTLSCertDir, cfg.GRPCPort, tlsEnabled)
	deployServer.SetAgentAPIKey(deriveAgentAPIKey(apiKey))
	deployServer.SetSigningKey(os.Getenv("SENTINEL_SIGNING_KEY"))

	// Fleet & RMM manager (groups, software catalog, jobs, policies, resource history)
	fleetMgr := fleet.NewManager("data")
	fleetServer := NewFleetServer(fleetMgr, server, responseServer, wsHub, apiKey)
	responseServer.onFleetActionResult = fleetServer.HandleActionResult
	responseServer.onInventoryCollected = fleetServer.RecordInventoryAndEvaluate
	server.onHeartbeat = func(hostID string, status map[string]string) {
		fleetMgr.RecordResourceSample(hostID, status)

		readRaw, hasRead := status["disk_read_mbps"]
		writeRaw, hasWrite := status["disk_write_mbps"]
		if !hasRead && !hasWrite {
			return
		}
		readMBps := -1.0
		if hasRead && readRaw != "" {
			if v, err := strconv.ParseFloat(readRaw, 64); err == nil {
				readMBps = v
			}
		}
		writeMBps := -1.0
		if hasWrite && writeRaw != "" {
			if v, err := strconv.ParseFloat(writeRaw, 64); err == nil {
				writeMBps = v
			}
		}
		now := time.Now()
		findings := uebaEngine.ObserveHostDiskIO(hostID, now, readMBps, writeMBps)
		if len(findings) == 0 {
			return
		}
		var alerts []detection.Alert
		for _, f := range findings {
			if _, ok := maintenanceMgr.MatchActiveForHost(f.HostID, now, 0, f.Value); ok {
				continue
			}
			alerts = append(alerts, detection.Alert{
				ID:          fmt.Sprintf("ueba_%s_%s_%d", f.MetricName, f.HostID, now.UnixNano()),
				RuleID:      "ueba/hourly_resource_anomaly",
				RuleTitle:   fmt.Sprintf("UEBA: Anomalía horaria de %s", f.MetricName),
				Severity:    "low",
				Description: fmt.Sprintf("Consumo anómalo de %s (%.1f MB/s vs media %.1f ± %.1f a las %02d:00h).", f.MetricName, f.Value, f.Mean, f.StdDev, f.HourOfDay),
				HostID:      f.HostID,
				EventID:     fmt.Sprintf("hb_disk_%d", now.UnixNano()),
				Timestamp:   now,
				EventData: map[string]interface{}{
					"metric":      f.MetricName,
					"value":       f.Value,
					"mean":        f.Mean,
					"std_dev":     f.StdDev,
					"threshold":   f.Threshold,
					"hour_of_day": f.HourOfDay,
					"is_weekend":  f.IsWeekend,
				},
				Category:        "ueba",
				Tags:            []string{"ueba", "baseline_anomaly"},
				Status:          "new",
				Score:           40,
				DetectionMethod: "ueba",
				DetectionType:   "behavioral_baseline",
				Engine:          "ueba_engine",
				EngineVersion:   "1",
				Source:          "pipeline",
			})
		}
		if len(alerts) > 0 {
			published := alertService.PublishAll(context.Background(), alerts)
			if onAlertFn != nil {
				for _, a := range published {
					go onAlertFn(a)
				}
			}
		}
	}

	protectionServer := NewProtectionServer(urlFeeds, server, responseServer, streamManager, wsHub, "data")
	protectionServer.urlRep = urlRepEngine
	urlRepEngine.SetAllowlistCheck(func(req enrichment.URLRiskRequest, domain, rawURL string) bool {
		if responseServer == nil || responseServer.responseMgr == nil {
			return false
		}
		allowCtx := response.AllowContext{
			ProcessName: req.ProcessName,
			ProcessPath: req.ProcessPath,
			SHA256:      req.SHA256,
			HostID:      req.HostID,
			RawURL:      firstNonEmptyStr(rawURL, domain),
			CommandLine: req.CommandLine,
		}
		if domain != "" {
			if allowed, _ := responseServer.responseMgr.IsAllowedCtx("domain", domain, allowCtx); allowed {
				return true
			}
		}
		if rawURL != "" {
			if allowed, _ := responseServer.responseMgr.IsAllowedCtx("url", rawURL, allowCtx); allowed {
				return true
			}
		}
		return false
	})
	server.protectionServer = protectionServer
	if smtpListen := strings.TrimSpace(os.Getenv("EMAIL_SMTP_PROXY_ADDR")); smtpListen != "" {
		smtpUpstream := strings.TrimSpace(os.Getenv("EMAIL_SMTP_UPSTREAM_ADDR"))
		protectionServer.smtpProxyAddr = smtpListen
		proxy := emailproxy.NewSMTPProxy(smtpListen, smtpUpstream, protectionServer.InspectSMTPMessage)
		go func() {
			if err := proxy.Start(threatIntelCtx); err != nil {
				log.Printf("smtp proxy error: %v", err)
			}
		}()
	}

	kevClient := vpatch.NewKEVClient("data", "", nil)
	vpatchServer := NewVPatchServer(vpatchMgr, kevClient, fleetMgr, streamManager, wsHub)
	vpatchServer.geoBlock = geoblock.NewManager("data")
	server.vpatchServer = vpatchServer
	server.predictiveServer = NewPredictiveServer()
	server.predictiveServer.SetServer(server)
	server.predictiveServer.SetResponseServer(responseServer)
	server.apexServer = NewApexServer(server, responseServer, chClient, tlsEnabled, strings.TrimSpace(os.Getenv("SENTINEL_SIGNING_KEY")) != "", pgClient != nil)
	appControlServer := NewAppControlServer("data", streamManager, responseServer, wsHub)
	server.appControlServer = appControlServer
	fleetServer.SetAppControl(appControlServer)
	fleetServer.PreauthorizeExistingCatalog()
	responseServer.isDrillSafeSuppress = server.predictiveServer.ShouldSuppressAutoPrevention
	go refreshKEVFeed(threatIntelCtx, kevClient, 12*time.Hour)

	endpointAuthMgr := NewEndpointAuthManager(startupCtx, pgClient, "data", streamManager)
	server.endpointAuth = endpointAuthMgr

	userMgr := NewUserManager(startupCtx, pgClient, "data")
	server.userManager = userMgr

	var wazuhSettingsStore wazuh.SettingsStore
	if pgClient != nil {
		wazuhSettingsStore = pgClient
	}
	wazuhMgr := wazuh.NewManager(startupCtx, wazuhSettingsStore, "data", apiKey, func() []wazuh.EndpointRef {
		server.agentsMu.RLock()
		defer server.agentsMu.RUnlock()
		refs := make([]wazuh.EndpointRef, 0, len(server.agents))
		for _, a := range server.agents {
			refs = append(refs, wazuh.EndpointRef{HostID: a.HostID, Hostname: a.Hostname, IP: a.IP})
		}
		return refs
	})
	wazuhMgr.Start()
	server.wazuhManager = wazuhMgr
	log.Println("Wazuh integration manager initialized (bidirectional SIEM/XDR 4.x & 5.x)")

	server.onStreamConnected = func(hostID string) {
		appControlServer.SyncHost(hostID)
		fleetServer.DispatchQueuedJobsForHost(hostID)
		maintenanceServer.SyncHost(hostID)
		protectionServer.SyncHost(hostID)
		_ = vpatchServer.SyncHost(hostID)
		endpointAuthMgr.SyncHost(hostID)
	}

	server.sysStatus = &SystemStatusProvider{
		startedAt:             time.Now(),
		tlsEnabled:            tlsEnabled,
		deployServer:          deployServer,
		prevention:            responseServer.prevention,
		threatFox:             threatFoxClient,
		urlFeeds:              urlFeeds,
		urlRep:                urlRepEngine,
		emailQuarantineCount:  protectionServer.EmailQuarantineCount,
		vpatchMgr:             vpatchMgr,
		kevClient:             kevClient,
		wazuhManager:          wazuhMgr,
		endpointAuth:          endpointAuthMgr,
		threatIntelCfg:        threatIntelCfg,
		smtpEnabled:           notifier != nil,
		smtpHost:              strings.TrimSpace(os.Getenv("SMTP_HOST")),
		yaraSigned:            strings.TrimSpace(os.Getenv("SENTINEL_SIGNING_KEY")) != "",
		abuseCHConfigured:     cfg.AbuseCHAuthKey != "",
		virusTotalConfigured:  strings.TrimSpace(os.Getenv("VIRUSTOTAL_API_KEY")) != "",
		circlEnabled:          os.Getenv("CIRCL_HASHLOOKUP_ENABLED") != "false",
		hashReputationEnabled: os.Getenv("HASH_REPUTATION_ENABLED") == "true",
	}
	if policyEngine != nil {
		server.sysStatus.policyCount = 1
	}

	updateCtx, cancelUpdate := context.WithCancel(context.Background())
	server.updateManager = NewUpdateManager(UpdateManagerConfig{
		CurrentVersion:  version,
		DetectionEngine: detectionEngine,
		SysStatus:       server.sysStatus,
		ThreatFox:       threatFoxClient,
		URLFeeds:        urlFeeds,
		WSHub:           wsHub,
		OnSyncAgents: func(ctx context.Context) {
			agentKey := deriveAgentAPIKey(apiKey)
			for _, hostID := range streamManager.ConnectedHosts() {
				actionID := fmt.Sprintf("rules_sync_%d", time.Now().UnixNano())
				params := actionDispatchParams{
					TargetID:   hostID,
					TargetType: "host",
					AlertID:    "management",
					APIKey:     agentKey,
				}
				_, _ = responseServer.dispatchConfirmedAndWait(ctx, actionID, hostID, "update_rules", params, "Sync YARA rules after server signature reload", 10*time.Second)
			}
		},
	})
	server.updateManager.Start(updateCtx)

	registerRoutes(router, server, chClient, streamManager, wsHub, responseServer, deployServer, fleetServer, apiKey, cfg.CORSOrigins, tlsEnabled)

	go func() {
		log.Println("HTTP server starting on port " + cfg.HTTPPort)
		if err := router.Run(":" + cfg.HTTPPort); err != nil && err != http.ErrServerClosed {
			log.Printf("HTTP server error: %v", err)
		}
	}()

	log.Println("Sentinel Server started successfully")
	log.Println("HTTP API: http://localhost:" + cfg.HTTPPort)
	log.Println("gRPC API: localhost:" + cfg.GRPCPort)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("Shutting down server...")
	grpcServer.GracefulStop()
	// Flush the events still queued in memory.
	stopWriter()
	<-eventWriter.Done()
	// Stop the async threat intel worker and update checker.
	wazuhMgr.Stop()
	cancelUpdate()
	cancelThreatIntel()
	log.Println("Server stopped")
}

// loadAgentRegistry restores the agents known to the metadata store as
// offline: they appear in the API until their next heartbeat marks them
// online. A failure is logged; the server runs with an empty registry.
func loadAgentRegistry(ctx context.Context, pg *postgres.Client, server *Server) {
	agents, err := pg.ListAgents(ctx)
	if err != nil {
		log.Printf("WARNING: cannot load the agent registry: %v", err)
		return
	}

	server.agentsMu.Lock()
	defer server.agentsMu.Unlock()
	for _, agent := range agents {
		info := &AgentInfo{
			HostID:       agent.HostID,
			Hostname:     agent.Hostname,
			OS:           agent.OS,
			Arch:         agent.Arch,
			Version:      agent.Version,
			IP:           agent.IP,
			Status:       "offline",
			RegisteredAt: agent.FirstSeenAt.Unix(),
			Metadata:     agent.Metadata,
		}
		if agent.LastHeartbeatAt != nil {
			info.LastHeartbeat = agent.LastHeartbeatAt.Unix()
		}
		server.agents[agent.HostID] = info
	}
	if len(agents) > 0 {
		log.Printf("Loaded %d known agents from the registry (offline until their next heartbeat)", len(agents))
	}
}

// refreshThreatFoxIOCs keeps the ThreatFox indicator cache fresh. The first
// download happens immediately; a failure is logged and retried on the next
// tick. The detection path only reads the cache, so this goroutine is the only
// one that talks to the feed.
func refreshThreatFoxIOCs(ctx context.Context, client *enrichment.ThreatFoxClient, interval time.Duration) {
	if interval <= 0 {
		interval = time.Hour
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if err := client.Refresh(ctx); err != nil {
				log.Printf("threatfox: refresh failed: %v", err)
			} else {
				log.Printf("threatfox: %d indicators cached", len(client.IOCs()))
			}
			timer.Reset(interval)
		}
	}
}

func refreshURLFeeds(ctx context.Context, mgr *enrichment.URLFeedManager, interval time.Duration) {
	if interval <= 0 {
		interval = time.Hour
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if err := mgr.RefreshAll(ctx); err != nil {
				log.Printf("url_feeds: refresh warning: %v", err)
			} else {
				st := mgr.Stats()
				log.Printf("url_feeds: %d malicious URLs and %d domains cached", st.TotalURLs, st.TotalDomains)
			}
			timer.Reset(interval)
		}
	}
}
