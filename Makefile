.PHONY: all build-agent build-server build-ui test clean run-docker elastic-up elastic-down elastic-logs elastic-status

# Elastic Stack commands
elastic-up:
	docker compose -f docker-compose.elastic.yml up -d
	@echo "Waiting for Elasticsearch..."
	@timeout 60 bash -c 'until curl -s http://localhost:9200 > /dev/null 2>&1; do sleep 2; done' 2>/dev/null || true
	@echo "Run 'make elastic-init' to complete setup"

elastic-down:
	docker compose -f docker-compose.elastic.yml down

elastic-logs:
	docker compose -f docker-compose.elastic.yml logs -f

elastic-status:
	@curl -s -u alcazaba_reader:ChangeMeAlcazabaReader123! http://localhost:9200/_cluster/health | jq . 2>/dev/null || echo "Elasticsearch not available"

elastic-init:
	./scripts/elastic-init.sh

elastic-stop:
	docker compose -f docker-compose.elastic.yml stop

elastic-restart:
	docker compose -f docker-compose.elastic.yml restart

# Build commands
build-agent-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/sentinel-agent-linux-amd64 ./cmd/agent

build-agent-windows:
	GOOS=windows GOARCH=amd64 go build -o bin/sentinel-agent-windows.exe ./cmd/agent

# Agent binaries served by the deploy API (one-liner installs)
build-deploy:
	go build -ldflags "-s -w" -o deploy/sentinel-agent-windows-amd64.exe ./cmd/agent
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "-s -w" -o deploy/sentinel-agent-linux-amd64 ./cmd/agent

build-agent:
	go build -o bin/sentinel-agent ./cmd/agent

build-server:
	go build -o bin/sentinel-server ./cmd/server

build-ui:
	cd ui && npm run build

build: build-agent build-server build-ui

# Test commands
test:
	go test ./... -v -cover

test-agent:
	go test ./pkg/agent/... -v

test-server:
	go test ./pkg/server/... -v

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
	protoc --go_out=. --go-grpc_out=. pkg/common/proto/*.proto

# Content rules
sign-rules:
	./scripts/sign-content.sh

verify-rules:
	./scripts/verify-content.sh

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
	@echo "============================"
	@echo "build-agent         - Build agent for current platform"
	@echo "build-agent-linux   - Build agent for Linux"
	@echo "build-agent-windows - Build agent for Windows"
	@echo "build-deploy        - Build agent binaries for the deploy API"
	@echo "build-server        - Build server"
	@echo "build-ui            - Build Next.js UI"
	@echo "test                - Run all tests"
	@echo "run-docker          - Start all services with Docker"
	@echo "run-agent           - Run agent locally"
	@echo "run-server          - Run server locally"
	@echo "run-ui              - Run UI locally"
	@echo "lint                - Run linter"
	@echo "generate-certs      - Generate mTLS certificates"
	@echo "clean               - Clean build artifacts"
	@echo ""
	@echo "Elastic Stack Commands"
	@echo "----------------------"
	@echo "elastic-up          - Start Elastic stack (ES, Kibana, Fleet)"
	@echo "elastic-down        - Stop Elastic stack"
	@echo "elastic-logs        - View Elastic stack logs"
	@echo "elastic-status      - Check Elasticsearch health"
	@echo "elastic-init        - Initialize Elastic stack (passwords, roles, ILM)"
	@echo "elastic-stop        - Stop Elastic containers"
	@echo "elastic-restart     - Restart Elastic containers"
