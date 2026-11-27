package elastic

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/elastic/go-elasticsearch/v8"
	"github.com/elastic/go-elasticsearch/v8/esapi"
)

type Config struct {
	Node         string
	Username     string
	Password     string
	IndexPattern string
	Timeout      time.Duration
	TLSEnabled   bool
}

func NewConfig() *Config {
	return &Config{
		Node:         getEnv("ELASTICSEARCH_NODE", "http://127.0.0.1:9200"),
		Username:     getEnv("ELASTICSEARCH_USERNAME", "alcazaba_reader"),
		Password:     getEnv("ELASTICSEARCH_PASSWORD", ""),
		IndexPattern: getEnv("ELASTICSEARCH_INDEX_PATTERN", "logs-*,metrics-*,.alerts-security.alerts-*"),
		Timeout:      parseDuration(getEnv("ELASTICSEARCH_TIMEOUT", "30s")),
		TLSEnabled:   getEnv("ELASTICSEARCH_TLS_ENABLED", "false") == "true",
	}
}

func getEnv(key, defaultVal string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return defaultVal
}

func parseDuration(s string) time.Duration {
	if d, err := time.ParseDuration(s); err == nil {
		return d
	}
	return 30 * time.Second
}

type Client struct {
	cfg    *Config
	client *elasticsearch.Client
}

func NewClient(cfg *Config) (*Client, error) {
	esCfg := elasticsearch.Config{
		Addresses: []string{cfg.Node},
		Username:  cfg.Username,
		Password:  cfg.Password,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: !cfg.TLSEnabled,
			},
		},
	}

	client, err := elasticsearch.NewClient(esCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create elasticsearch client: %w", err)
	}

	return &Client{
		cfg:    cfg,
		client: client,
	}, nil
}

func (c *Client) Health(ctx context.Context) error {
	res, err := c.client.Cluster.Health(
		c.client.Cluster.Health.WithContext(ctx),
		c.client.Cluster.Health.WithTimeout(c.cfg.Timeout),
	)
	if err != nil {
		return fmt.Errorf("failed to check elasticsearch health: %w", err)
	}
	defer res.Body.Close()

	if res.IsError() {
		return fmt.Errorf("elasticsearch health check failed: %s", res.String())
	}
	return nil
}

func (c *Client) Search(ctx context.Context, query map[string]interface{}, size int) ([]map[string]interface{}, error) {
	if size <= 0 {
		size = 100
	}

	body := map[string]interface{}{
		"size": size,
		"sort": []map[string]string{
			{"@timestamp": "desc"},
		},
		"query": query,
	}

	res, err := c.client.Search(
		c.client.Search.WithContext(ctx),
		c.client.Search.WithIndex(c.cfg.IndexPattern),
		c.client.Search.WithBody(toJSON(body)),
		c.client.Search.WithTimeout(c.cfg.Timeout),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to execute search: %w", err)
	}
	defer res.Body.Close()

	if res.IsError() {
		return nil, fmt.Errorf("search failed: %s", res.String())
	}

	var result struct {
		Hits struct {
			Hits []struct {
				ID     string                 `json:"_id"`
				Index  string                 `json:"_index"`
				Source map[string]interface{} `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}

	if err := parseJSON(res.Body, &result); err != nil {
		return nil, fmt.Errorf("failed to parse search response: %w", err)
	}

	events := make([]map[string]interface{}, 0, len(result.Hits.Hits))
	for _, hit := range result.Hits.Hits {
		hit.Source["_id"] = hit.ID
		hit.Source["_index"] = hit.Index
		events = append(events, hit.Source)
	}

	return events, nil
}

func (c *Client) SearchRaw(ctx context.Context, query map[string]interface{}) (*esapi.Response, error) {
	res, err := c.client.Search(
		c.client.Search.WithContext(ctx),
		c.client.Search.WithIndex(c.cfg.IndexPattern),
		c.client.Search.WithBody(toJSON(query)),
		c.client.Search.WithTimeout(c.cfg.Timeout),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to execute search: %w", err)
	}
	return res, nil
}

func (c *Client) GetHosts(ctx context.Context) ([]map[string]interface{}, error) {
	query := map[string]interface{}{
		"size": 0,
		"aggs": map[string]interface{}{
			"hosts": map[string]interface{}{
				"composite": map[string]interface{}{
					"size": 1000,
					"sources": []map[string]interface{}{
						{
							"host_name": map[string]interface{}{
								"terms": map[string]interface{}{
									"field": "host.name",
								},
							},
						},
						{
							"host_id": map[string]interface{}{
								"terms": map[string]interface{}{
									"field": "host.id",
								},
							},
						},
						{
							"host_ip": map[string]interface{}{
								"terms": map[string]interface{}{
									"field": "host.ip",
								},
							},
						},
						{
							"os_name": map[string]interface{}{
								"terms": map[string]interface{}{
									"field": "host.os.name",
								},
							},
						},
						{
							"last_seen": map[string]interface{}{
								"max": map[string]interface{}{
									"field": "@timestamp",
								},
							},
						},
					},
				},
			},
		},
	}

	res, err := c.client.Search(
		c.client.Search.WithContext(ctx),
		c.client.Search.WithIndex(c.cfg.IndexPattern),
		c.client.Search.WithBody(toJSON(query)),
		c.client.Search.WithTimeout(c.cfg.Timeout),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to get hosts: %w", err)
	}
	defer res.Body.Close()

	if res.IsError() {
		return nil, fmt.Errorf("get hosts failed: %s", res.String())
	}

	var result struct {
		Aggregations struct {
			Hosts struct {
				Buckets []struct {
					Key map[string]interface{} `json:"key"`
				} `json:"buckets"`
			} `json:"hosts"`
		} `json:"aggregations"`
	}

	if err := parseJSON(res.Body, &result); err != nil {
		return nil, fmt.Errorf("failed to parse hosts response: %w", err)
	}

	hosts := make([]map[string]interface{}, 0, len(result.Aggregations.Hosts.Buckets))
	for _, bucket := range result.Aggregations.Hosts.Buckets {
		hosts = append(hosts, bucket.Key)
	}

	return hosts, nil
}

func toJSON(m map[string]interface{}) *bytes.Reader {
	data, _ := json.Marshal(m)
	return bytes.NewReader(data)
}

func parseJSON(r io.Reader, v interface{}) error {
	return json.NewDecoder(r).Decode(v)
}
