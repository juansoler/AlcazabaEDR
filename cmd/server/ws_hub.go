package main

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"

	"github.com/gorilla/websocket"
)

// WebSocketHub manages WebSocket client connections and broadcasts.
type WebSocketHub struct {
	clients    map[*websocket.Conn]bool
	broadcast  chan []byte
	register   chan *websocket.Conn
	unregister chan *websocket.Conn
	mu         sync.Mutex
}

func NewWebSocketHub() *WebSocketHub {
	return &WebSocketHub{
		clients:    make(map[*websocket.Conn]bool),
		broadcast:  make(chan []byte, 256),
		register:   make(chan *websocket.Conn),
		unregister: make(chan *websocket.Conn),
	}
}

func (h *WebSocketHub) Run() {
	for {
		select {
		case client := <-h.register:
			h.mu.Lock()
			h.clients[client] = true
			h.mu.Unlock()
			log.Printf("WebSocket client connected. Total clients: %d", len(h.clients))

		case client := <-h.unregister:
			h.mu.Lock()
			if _, ok := h.clients[client]; ok {
				delete(h.clients, client)
				client.Close()
			}
			h.mu.Unlock()
			log.Printf("WebSocket client disconnected. Total clients: %d", len(h.clients))

		case message := <-h.broadcast:
			h.mu.Lock()
			for client := range h.clients {
				err := client.WriteMessage(websocket.TextMessage, message)
				if err != nil {
					client.Close()
					delete(h.clients, client)
				}
			}
			h.mu.Unlock()
		}
	}
}

func (h *WebSocketHub) BroadcastAlert(alert interface{}) {
	msg, _ := json.Marshal(map[string]interface{}{
		"type":    "alert",
		"payload": alert,
	})
	select {
	case h.broadcast <- msg:
	default:
		log.Println("WebSocket broadcast buffer full")
	}
}

func (h *WebSocketHub) BroadcastEvent(event interface{}) {
	msg, _ := json.Marshal(map[string]interface{}{
		"type":    "event",
		"payload": event,
	})
	select {
	case h.broadcast <- msg:
	default:
		log.Println("WebSocket broadcast buffer full")
	}
}

// newUpgrader creates a WebSocket upgrader that only accepts connections
// from origins listed in allowedOrigins. An empty origin (non-browser
// clients) is allowed; a mismatched origin is rejected.
func newUpgrader(allowedOrigins []string) websocket.Upgrader {
	allowed := make(map[string]bool, len(allowedOrigins))
	for _, o := range allowedOrigins {
		allowed[strings.TrimSpace(o)] = true
	}

	return websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool {
			origin := r.Header.Get("Origin")
			if origin == "" {
				// Non-browser clients (curl, agents) don't send Origin.
				return true
			}
			return allowed[origin]
		},
	}
}
