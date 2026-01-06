package clickhouse

import (
	"log"
)

type Client struct{}

func NewClient(dsn string) (*Client, error) {
	log.Printf("ClickHouse client created (simulated) - DSN: %s", dsn)
	return &Client{}, nil
}

func (c *Client) Close() error {
	log.Println("ClickHouse client closed")
	return nil
}
