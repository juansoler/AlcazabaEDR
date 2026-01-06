package ingest

import (
	"log"
)

type Service struct{}

type ServiceConfig struct{}

func NewService(cfg ServiceConfig) *Service {
	return &Service{}
}

func (s *Service) SendEvents(events []interface{}) error {
	log.Printf("Received %d events (simulated)", len(events))
	return nil
}

func NewGRPCServer(service *Service) *Service {
	return service
}
