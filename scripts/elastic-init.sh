#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
cd "$PROJECT_ROOT"

source .env.elastic 2>/dev/null || true

ELASTIC_PASSWORD="${ELASTIC_PASSWORD:-ChangeMeElasticPassword123!}"
KIBANA_PASSWORD="${KIBANA_PASSWORD:-ChangeMeKibanaPassword123!}"
STACK_VERSION="${STACK_VERSION:-9.3.0}"

echo "=== AlcazabaEDR Elastic Stack Initialization ==="

echo "[1/8] Starting Elasticsearch..."
docker compose -f docker-compose.elastic.yml up -d elasticsearch

echo "[2/8] Waiting for Elasticsearch to be healthy..."
until curl -s -u elastic:${ELASTIC_PASSWORD} http://localhost:9200/_cluster/health | grep -qE 'green|yellow'; do
  echo "  Waiting for Elasticsearch..."
  sleep 5
done
echo "  Elasticsearch is healthy."

echo "[3/8] Setting Kibana system password..."
curl -u elastic:${ELASTIC_PASSWORD} -X POST "http://localhost:9200/_security/user/kibana_system/_password" \
  -H "Content-Type: application/json" \
  -d "{\"password\":\"${KIBANA_PASSWORD}\"}" \
  && echo "  Kibana password set." || echo "  Warning: Failed to set Kibana password."

echo "[4/8] Starting Kibana..."
docker compose -f docker-compose.elastic.yml up -d kibana

echo "[5/8] Creating alcazaba_reader role..."
curl -u elastic:${ELASTIC_PASSWORD} -X POST "http://localhost:9200/_security/role/alcazaba_reader" \
  -H "Content-Type: application/json" \
  -d '{
    "cluster": ["monitor"],
    "indices": [
      {
        "names": ["logs-*", "metrics-*", ".alerts-security.alerts-*"],
        "privileges": ["read", "view_index_metadata"]
      }
    ]
  }' \
  && echo "  Role created." || echo "  Warning: Failed to create role (may already exist)."

echo "[6/8] Creating alcazaba_reader user..."
ALCAZABA_READER_PASSWORD="${ELASTICSEARCH_PASSWORD:-ChangeMeAlcazabaReader123!}"
curl -u elastic:${ELASTIC_PASSWORD} -X POST "http://localhost:9200/_security/user/alcazaba_reader" \
  -H "Content-Type: application/json" \
  -d "{
    \"password\": \"${ALCAZABA_READER_PASSWORD}\",
    \"roles\": [\"alcazaba_reader\"],
    \"full_name\": \"AlcazabaEDR Reader\"
  }" \
  && echo "  User created." || echo "  Warning: Failed to create user (may already exist)."

echo "[7/8] Creating ILM policy for retention..."
curl -u elastic:${ELASTIC_PASSWORD} -X PUT "http://localhost:9200/_ilm/policy/alcazaba-retention" \
  -H "Content-Type: application/json" \
  -d '{
    "policy": {
      "phases": {
        "hot": {
          "min_age": "0ms",
          "actions": {
            "rollover": {
              "max_age": "7d",
              "max_primary_shard_size": "50gb"
            }
          }
        },
        "warm": {
          "min_age": "7d",
          "actions": {
            "shrink": { "number_of_shards": 1 },
            "forcemerge": { "max_num_segments": 1 }
          }
        },
        "delete": {
          "min_age": "30d",
          "actions": {
            "delete": {}
          }
        }
      }
    }
  }' \
  && echo "  ILM policy created." || echo "  Warning: Failed to create ILM policy."

echo "[8/8] Starting Fleet Server..."
echo "  Note: You need to configure FLEET_SERVER_SERVICE_TOKEN in .env.elastic"
echo "  Obtain it from Kibana: Management > Fleet > Fleet Server > New token"
docker compose -f docker-compose.elastic.yml up -d fleet-server

echo ""
echo "=== Initialization Complete ==="
echo ""
echo "Elasticsearch: http://localhost:9200"
echo "Kibana:        http://localhost:5601"
echo "Fleet Server:   http://localhost:8220"
echo ""
echo "Credentials:"
echo "  elastic user:         elastic / ${ELASTIC_PASSWORD}"
echo "  alcazaba_reader user: alcazaba_reader / ${ALCAZABA_READER_PASSWORD}"
echo ""
echo "Next steps:"
echo "  1. Access Kibana at http://localhost:5601"
echo "  2. Go to Management > Fleet > Create a policy for Windows/Linux agents"
echo "  3. Generate enrollment tokens and install Elastic Agent on endpoints"
echo "  4. Add FLEET_SERVER_SERVICE_TOKEN to .env.elastic if not already set"
echo ""