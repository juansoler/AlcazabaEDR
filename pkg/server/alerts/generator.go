package alerts

import (
	"log"
)

type Generator struct {
	enricher interface{}
}

func NewGenerator(enricher interface{}) *Generator {
	log.Println("Alert generator created (simulated)")
	return &Generator{enricher: enricher}
}

func (g *Generator) ListHandler(c interface{}) {
	log.Println("List alerts handler called")
}

func (g *Generator) GetHandler(c interface{}) {
	log.Println("Get alert handler called")
}

func (g *Generator) AcknowledgeHandler(c interface{}) {
	log.Println("Acknowledge alert handler called")
}
