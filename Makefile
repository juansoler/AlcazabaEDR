.PHONY: all build build-agent build-agent-linux build-agent-windows build-deploy \
        build-server build-ui test test-agent test-server test-web-email run-docker stop-docker \
        run-agent run-server run-ui lint generate-proto generate-certs fetch-yarax sync-yara-rules deps clean help

# Build commands
build-agent-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/sentinel-agent-linux-amd64 ./cmd/agent

build-agent-windows:
	GOOS=windows GOARCH=amd64 go build -o bin/sentinel-agent-windows.exe ./cmd/agent

# Agent binaries served by the deploy API (one-liner installs)
build-deploy:
	go build -ldflags "-s -w" -o deploy/sentinel-agent-windows-amd64.exe ./cmd/agent
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "-s -w" -o deploy/sentinel-agent-linux-amd64 ./cmd/agent
	@if [ -f third_party/yarax/windows-amd64/yara_x_capi.dll ]; then cp third_party/yarax/windows-amd64/yara_x_capi.dll deploy/yara_x_capi.dll; fi

fetch-yarax:
	./scripts/fetch_yarax.sh amd64 --deploy

sync-yara-rules:
	./scripts/sync_yara_rules.sh

build-agent:
	go build -o bin/sentinel-agent ./cmd/agent

build-server:
	go build -o bin/sentinel-server ./cmd/server

build-ui:
	cd ui && npm run build

build: build-agent build-server build-ui

# Test commands
test:
	go test ./... -cover

test-agent:
	go test ./pkg/agent/... -v

test-server:
	go test ./pkg/server/... -v

test-web-email:
	go test -v ./pkg/common -run "TestNormalizeURL|TestExtractURLs|TestInspectFileHeader|TestInspectAttachment|TestAnalyzeRawEmail|TestURLHeuristics"
	go test -v ./pkg/server/enrichment -run "TestThreatFoxClientMatchURLAndDomain|TestURLFeedManager"
	go test -v ./pkg/server/detection -run "TestMasterEngine_Evaluate(URL|Email)"
	go test -v ./pkg/server/ingest -run "TestE2E_Malicious(URL|Email)"
	go test -v ./pkg/server/emailproxy
	go test -v ./pkg/agent/collectors -run "TestEmailCollector|TestURLMonitor"
	go test -v ./cmd/agent -run "TestBlockAndUnblock|TestAgentWebEmail"
	go test -v ./cmd/server -run "TestProtectionAPI|TestEvaluateAutoPrevention_BlocksMalicious|TestE2E_(ProtectionAPI|SMTPProxy)"

# The race detector needs cgo, so it only runs where a C toolchain exists.
test-race:
	CGO_ENABLED=1 go test -race ./pkg/server/... ./cmd/server/...

# Docker commands
run-docker:
	docker-compose up -d

stop-docker:
	docker-compose down

# Development
run-agent:
	go run ./cmd/agent

run-server:
	go run ./cmd/server

run-ui:
	cd ui && npm run dev

# Linting
lint:
	golangci-lint run ./...

# Code generation
generate-proto:
	buf generate

# Certificates
generate-certs:
	./scripts/generate-certs.sh

# Clean
clean:
	rm -rf bin/
	go clean -cache

# Dependencies
deps:
	go mod tidy
	cd ui && npm install

# Help
help:
	@echo "Sentinel EDR - Build Commands"
	@echo "============================="
	@echo "build-agent         - Build agent for current platform"
	@echo "build-agent-linux   - Build agent for Linux"
	@echo "build-agent-windows - Build agent for Windows"
	@echo "build-deploy        - Build agent binaries for the deploy API"
	@echo "build-server        - Build server"
	@echo "build-ui            - Build Next.js UI"
	@echo "test                - Run all tests"
	@echo "test-race           - Run server tests with the race detector"
	@echo "run-docker          - Start all services with Docker"
	@echo "run-agent           - Run agent locally"
	@echo "run-server          - Run server locally"
	@echo "run-ui              - Run UI locally"
	@echo "lint                - Run linter"
	@echo "generate-certs      - Generate mTLS certificates"
	@echo "clean               - Clean build artifacts"
