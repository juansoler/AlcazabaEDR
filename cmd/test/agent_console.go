//go:build ignore

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"sentinel/pkg/agent/collectors"
)

var version = "2.0.0"

func main() {
	agentID, _ := os.Hostname()
	if agentID == "" {
		agentID = "UNKNOWN"
	}

	fmt.Println("╔════════════════════════════════════════════════════════════╗")
	fmt.Println("║          🛡️  SENTINEL EDR - Agente de Consola              ║")
	fmt.Println("╚════════════════════════════════════════════════════════════╝")
	fmt.Println()
	fmt.Printf("  Version:  %s\n", version)
	fmt.Printf("  Hostname: %s\n", agentID)
	fmt.Printf("  PID:      %d\n", os.Getpid())
	fmt.Println()

	showMenu()
}

func showMenu() {
	fmt.Println("╔════════════════════════════════════════════════════════════╗")
	fmt.Println("║  Menu                                                      ║")
	fmt.Println("╚════════════════════════════════════════════════════════════╝")
	fmt.Println()
	fmt.Println("  [1] Listar procesos (nuevo collector API Windows)")
	fmt.Println("  [2] Listar conexiones de red")
	fmt.Println("  [3] Monitoreo continuo")
	fmt.Println("  [4] Verificar firmas")
	fmt.Println("  [0] Salir")
	fmt.Println()
	fmt.Print("  Opcion: ")

	var opcion string
	fmt.Scanln(&opcion)
	fmt.Println()

	switch opcion {
	case "1":
		listProcesses()
	case "2":
		listNetworkConnections()
	case "3":
		continuousMonitoring()
	case "4":
		checkSignatures()
	case "0":
		fmt.Println("👋 Saliendo...")
		os.Exit(0)
	default:
		fmt.Println("❌ Opcion invalida")
	}
	fmt.Println()
	showMenu()
}

func listProcesses() {
	fmt.Println("╔════════════════════════════════════════════════════════════╗")
	fmt.Println("║  Procesos (API Windows - Sin WMIC)                         ║")
	fmt.Println("╚════════════════════════════════════════════════════════════╝")
	fmt.Println()

	processCol := collectors.NewProcessCollector()
	processes := processCol.GetProcesses()

	fmt.Printf("  Total procesos: %d\n\n", len(processes))

	signed := 0
	unsigned := 0
	system := 0

	for i, proc := range processes {
		if i >= 20 {
			fmt.Printf("  ... y %d procesos mas\n", len(processes)-20)
			break
		}

		status := "✓"
		if proc.Signature != "Valid" {
			status = "⚠"
			unsigned++
		} else {
			signed++
		}

		marker := " "
		if proc.IsSystemProcess {
			marker = "🔴"
			system++
		}

		name := proc.Name
		if len(name) > 25 {
			name = name[:25]
		}

		fmt.Printf("  %s PID=%-6d %-25s %s\n", marker, proc.ID, name, status)
	}

	fmt.Println()
	fmt.Printf("  Resumen: Firmados=%d, No firmados=%d, Sistema=%d\n", signed, unsigned, system)
}

func listNetworkConnections() {
	fmt.Println("╔════════════════════════════════════════════════════════════╗")
	fmt.Println("║  Conexiones de Red                                          ║")
	fmt.Println("╚════════════════════════════════════════════════════════════╝")
	fmt.Println()

	networkCol := collectors.NewNetworkCollector()
	connections := networkCol.GetConnections()

	fmt.Printf("  Total conexiones: %d\n\n", len(connections))

	for i, conn := range connections {
		if i >= 15 {
			fmt.Printf("  ... y %d conexiones mas\n", len(connections)-15)
			break
		}
		fmt.Printf("  %s %s:%d -> %s:%d\n", conn.Protocol, conn.LocalAddress, conn.LocalPort, conn.RemoteAddress, conn.RemotePort)
	}
}

func continuousMonitoring() {
	fmt.Println("╔════════════════════════════════════════════════════════════╗")
	fmt.Println("║  Monitoreo Continuo                                          ║")
	fmt.Println("╚════════════════════════════════════════════════════════════╝")
	fmt.Println()
	fmt.Println("  Ctrl+C para detener")
	fmt.Println()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	processCol := collectors.NewProcessCollector()
	eventCh := make(chan interface{}, 100)

	go processCol.Start(ctx, eventCh)

	eventCount := 0

	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGINT)

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	fmt.Println("  Monitoreando...")

	for {
		select {
		case event := <-eventCh:
			eventCount++
			if eventCount <= 5 {
				switch e := event.(type) {
				case *collectors.ProcessData:
					fmt.Printf("  [%d] PROCESO: %s (PID=%d)\n", eventCount, e.Name, e.ID)
				}
			}
		case <-ticker.C:
			fmt.Printf("  Total eventos: %d\n", eventCount)
		case <-c:
			fmt.Println("\n  Detenido")
			return
		}
	}
}

func checkSignatures() {
	fmt.Println("╔════════════════════════════════════════════════════════════╗")
	fmt.Println("║  Firmas Digitales                                           ║")
	fmt.Println("╚════════════════════════════════════════════════════════════╝")
	fmt.Println()

	processCol := collectors.NewProcessCollector()
	processes := processCol.GetProcesses()

	signed := 0
	unsigned := 0

	for _, proc := range processes {
		if proc.Signature == "Valid" {
			signed++
		} else {
			unsigned++
		}
	}

	fmt.Printf("  Firmados:    %d (%.1f%%)\n", signed, float64(signed)/float64(len(processes))*100)
	fmt.Printf("  No firmados: %d (%.1f%%)\n", unsigned, float64(unsigned)/float64(len(processes))*100)
}

func init() {
	log.SetFlags(0)
	log.SetPrefix("")
}
