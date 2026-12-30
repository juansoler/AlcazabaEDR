package main

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	wsClientSendBuffer = 64
	wsWriteTimeout     = 10 * time.Second
)

type wsClient struct {
	conn *websocket.Conn
	send chan []byte
	done chan struct{}
	once sync.Once
}

func (c *wsClient) close() {
	c.once.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

func (c *wsClient) writePump(hub *WebSocketHub) {
	defer func() {
		c.close()
		hub.mu.Lock()
		if cur, ok := hub.clients[c.conn]; ok && cur == c {
			delete(hub.clients, c.conn)
		}
		hub.mu.Unlock()
	}()
	for {
		select {
		case <-c.done:
			return
		case msg, ok := <-c.send:
			if !ok {
				return
			}
			_ = c.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		}
	}
}

// WebSocketHub manages WebSocket client connections and non-blocking broadcasts.
type WebSocketHub struct {
	clients    map[*websocket.Conn]*wsClient
	broadcast  chan []byte
	register   chan *websocket.Conn
	unregister chan *websocket.Conn
	mu         sync.Mutex
}

func NewWebSocketHub() *WebSocketHub {
	return &WebSocketHub{
		clients:    make(map[*websocket.Conn]*wsClient),
		broadcast:  make(chan []byte, 256),
		register:   make(chan *websocket.Conn),
		unregister: make(chan *websocket.Conn),
	}
}

func (h *WebSocketHub) Run() {
	for {
		select {
		case conn := <-h.register:
			client := &wsClient{
				conn: conn,
				send: make(chan []byte, wsClientSendBuffer),
				done: make(chan struct{}),
			}
			h.mu.Lock()
			h.clients[conn] = client
			total := len(h.clients)
			h.mu.Unlock()
			go client.writePump(h)
			log.Printf("WebSocket client connected. Total clients: %d", total)

		case conn := <-h.unregister:
			h.mu.Lock()
			client, ok := h.clients[conn]
			if ok {
				delete(h.clients, conn)
			}
			total := len(h.clients)
			h.mu.Unlock()
			if ok {
				client.close()
			}
			log.Printf("WebSocket client disconnected. Total clients: %d", total)

		case message := <-h.broadcast:
			h.mu.Lock()
			var slow []*wsClient
			for conn, client := range h.clients {
				select {
				case client.send <- message:
				default:
					slow = append(slow, client)
					delete(h.clients, conn)
				}
			}
			h.mu.Unlock()
			for _, client := range slow {
				client.close()
			}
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
