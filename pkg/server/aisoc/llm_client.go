package aisoc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// LLMConfig configures an optional OpenAI-compatible LLM endpoint
// (e.g. Ollama http://host.docker.internal:11434/v1, vLLM, LM Studio, or OpenAI).
type LLMConfig struct {
	Enabled     bool   `json:"enabled"`
	EndpointURL string `json:"endpoint_url"`
	Model       string `json:"model"`
	APIKey      string `json:"api_key,omitempty"`
	TimeoutSec  int    `json:"timeout_sec,omitempty"`
}

// SafeLLMConfig omits the raw API key for API responses.
type SafeLLMConfig struct {
	Enabled     bool   `json:"enabled"`
	EndpointURL string `json:"endpoint_url"`
	Model       string `json:"model"`
	APIKeySet   bool   `json:"api_key_set"`
	TimeoutSec  int    `json:"timeout_sec"`
}

func (c LLMConfig) safe() SafeLLMConfig {
	timeout := c.TimeoutSec
	if timeout <= 0 {
		timeout = 15
	}
	return SafeLLMConfig{
		Enabled:     c.Enabled,
		EndpointURL: c.EndpointURL,
		Model:       c.Model,
		APIKeySet:   strings.TrimSpace(c.APIKey) != "",
		TimeoutSec:  timeout,
	}
}

type chatCompletionRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	Temperature float64       `json:"temperature"`
	MaxTokens   int           `json:"max_tokens,omitempty"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatCompletionResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

func callOpenAICompatible(ctx context.Context, cfg LLMConfig, systemPrompt, userPrompt string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.EndpointURL), "/")
	if base == "" {
		return "", fmt.Errorf("llm endpoint url is empty")
	}
	url := base + "/chat/completions"
	if strings.HasSuffix(base, "/chat/completions") {
		url = base
	}
	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		model = "llama3.1:8b"
	}
	timeout := time.Duration(cfg.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	payload := chatCompletionRequest{
		Model: model,
		Messages: []chatMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: userPrompt},
		},
		Temperature: 0.1,
		MaxTokens:   400,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal llm request: %w", err)
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("build llm request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if key := strings.TrimSpace(cfg.APIKey); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}

	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("llm request failed: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("read llm response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("llm returned HTTP %d", resp.StatusCode)
	}

	var parsed chatCompletionResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", fmt.Errorf("decode llm response: %w", err)
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		return "", fmt.Errorf("llm error: %s", parsed.Error.Message)
	}
	if len(parsed.Choices) == 0 || strings.TrimSpace(parsed.Choices[0].Message.Content) == "" {
		return "", fmt.Errorf("llm returned empty completion")
	}
	return strings.TrimSpace(parsed.Choices[0].Message.Content), nil
}
