package enrichment

import (
	"log"
)

type OpenSourceEnricher struct{}

func NewOpenSourceEnricher() *OpenSourceEnricher {
	log.Println("Open source enricher created (simulated)")
	return &OpenSourceEnricher{}
}
