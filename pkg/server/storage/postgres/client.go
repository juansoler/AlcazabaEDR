package postgres

import (
	"log"
)

type Client struct{}

func NewClient(dsn string) (*Client, error) {
	log.Printf("PostgreSQL client created (simulated) - DSN: %s", dsn)
	return &Client{}, nil
}

func (c *Client) Close() error {
	log.Println("PostgreSQL client closed")
	return nil
}
