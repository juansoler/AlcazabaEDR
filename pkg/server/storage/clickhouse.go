package storage

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"strings"
	"time"

	_ "github.com/ClickHouse/clickhouse-go/v2"
	pb "sentinel/pkg/common"
)

type ClickHouseClient struct {
	db *sql.DB
}

type EventRecord struct {
	EventID   string    `db:"event_id"`
	HostID    string    `db:"host_id"`
	EventType string    `db:"event_type"`
	Timestamp time.Time `db:"timestamp"`
	// Process fields
	PID         int    `db:"pid"`
	Name        string `db:"name"`
	Path        string `db:"path"`
	CommandLine string `db:"command_line"`
	ParentName  string `db:"parent_name"`
	ParentPID   int    `db:"parent_pid"`
	User        string `db:"user"`
	Hash        string `db:"hash"`
	SessionID   int    `db:"session_id"`
	// Network fields
	Protocol           string `db:"protocol"`
	LocalAddress       string `db:"local_address"`
	LocalPort          int    `db:"local_port"`
	RemoteAddress      string `db:"remote_address"`
	RemotePort         int    `db:"remote_port"`
	State              string `db:"state"`
	NetworkPID         int    `db:"network_pid"`
	NetworkProcessName string `db:"network_process_name"`
	// Resource fields
	ResourcePID         int     `db:"resource_pid"`
	ResourceProcessName string  `db:"resource_process_name"`
	CPUPercent          float64 `db:"cpu_percent"`
	MemoryBytes         int64   `db:"memory_bytes"`
	ThreadCount         int     `db:"thread_count"`
	HandleCount         int64   `db:"handle_count"`
	// Hash fields
	FilePath        string `db:"file_path"`
	MD5             string `db:"md5"`
	SHA1            string `db:"sha1"`
	SHA256          string `db:"sha256"`
	FileSize        int64  `db:"file_size"`
	HashPID         int    `db:"hash_pid"`
	HashProcessName string `db:"hash_process_name"`
}

type ProcessData struct {
	PID         int    `db:"pid"`
	Name        string `db:"name"`
	Path        string `db:"path"`
	CommandLine string `db:"command_line"`
	ParentName  string `db:"parent_name"`
	ParentPID   int    `db:"parent_pid"`
	User        string `db:"user"`
	Hash        string `db:"hash"`
	SessionID   int    `db:"session_id"`
}

type NetworkData struct {
	Protocol      string `db:"protocol"`
	LocalAddress  string `db:"local_address"`
	LocalPort     int    `db:"local_port"`
	RemoteAddress string `db:"remote_address"`
	RemotePort    int    `db:"remote_port"`
	State         string `db:"state"`
	PID           int    `db:"pid"`
	ProcessName   string `db:"process_name"`
}

type ResourceData struct {
	PID         int     `db:"pid"`
	ProcessName string  `db:"process_name"`
	CPUPercent  float64 `db:"cpu_percent"`
	MemoryBytes int64   `db:"memory_bytes"`
	ThreadCount int     `db:"thread_count"`
	HandleCount int64   `db:"handle_count"`
}

type HashData struct {
	FilePath    string `db:"file_path"`
	MD5         string `db:"md5"`
	SHA1        string `db:"sha1"`
	SHA256      string `db:"sha256"`
	FileSize    int64  `db:"file_size"`
	ProcessName string `db:"process_name"`
	PID         int    `db:"pid"`
}

type AlertRecord struct {
	AlertID       string    `db:"alert_id"`
	HostID        string    `db:"host_id"`
	Severity      string    `db:"severity"`
	Title         string    `db:"title"`
	Description   string    `db:"description"`
	DetectionType string    `db:"detection_type"`
	RuleID        string    `db:"rule_id"`
	Score         int32     `db:"score"`
	Timestamp     time.Time `db:"timestamp"`
	Status        string    `db:"status"`
	AssignedTo    string    `db:"assigned_to"`
	ResolvedAt    time.Time `db:"resolved_at"`
	Resolution    string    `db:"resolution"`
}

func NewClickHouseClient(dsn string) (*ClickHouseClient, error) {
	db, err := sql.Open("clickhouse", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to ClickHouse: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("failed to ping ClickHouse: %w", err)
	}

	client := &ClickHouseClient{db: db}

	if err := client.initTables(); err != nil {
		return nil, fmt.Errorf("failed to initialize tables: %w", err)
	}

	return client, nil
}

func (c *ClickHouseClient) initTables() error {
	ctx := context.Background()

	eventsTable := `
	CREATE TABLE IF NOT EXISTS events (
		event_id String,
		host_id String,
		event_type String,
		timestamp DateTime,
		pid Int32 DEFAULT 0,
		name String DEFAULT '',
		path String DEFAULT '',
		command_line String DEFAULT '',
		parent_name String DEFAULT '',
		parent_pid Int32 DEFAULT 0,
		user String DEFAULT '',
		hash String DEFAULT '',
		session_id Int32 DEFAULT 0,
		protocol String DEFAULT '',
		local_address String DEFAULT '',
		local_port Int32 DEFAULT 0,
		remote_address String DEFAULT '',
		remote_port Int32 DEFAULT 0,
		state String DEFAULT '',
		process_name String DEFAULT '',
		cpu_percent Float64 DEFAULT 0,
		memory_bytes Int64 DEFAULT 0,
		thread_count Int32 DEFAULT 0,
		handle_count Int64 DEFAULT 0,
		file_path String DEFAULT '',
		md5 String DEFAULT '',
		sha1 String DEFAULT '',
		sha256 String DEFAULT '',
		file_size Int64 DEFAULT 0
	) ENGINE = MergeTree()
	PARTITION BY toYYYYMM(timestamp)
	ORDER BY (event_type, host_id, timestamp)
	TTL timestamp + toIntervalDay(90)
	`

	if _, err := c.db.ExecContext(ctx, eventsTable); err != nil {
		return fmt.Errorf("failed to create events table: %w", err)
	}

	alertsTable := `
	CREATE TABLE IF NOT EXISTS alerts (
		alert_id String,
		host_id String,
		severity String,
		title String,
		description String,
		detection_type String,
		rule_id String,
		score Int32,
		timestamp DateTime,
		status String DEFAULT 'new',
		assigned_to String DEFAULT '',
		resolved_at DateTime DEFAULT NULL,
		resolution String DEFAULT ''
	) ENGINE = MergeTree()
	PARTITION BY toYYYYMM(timestamp)
	ORDER BY (severity, host_id, timestamp)
	TTL timestamp + toIntervalDay(365)
	`

	if _, err := c.db.ExecContext(ctx, alertsTable); err != nil {
		return fmt.Errorf("failed to create alerts table: %w", err)
	}

	log.Println("ClickHouse tables initialized successfully")
	return nil
}

type EventValues struct {
	EventID       string
	HostID        string
	EventType     string
	Timestamp     time.Time
	PID           int32
	Name          string
	Path          string
	CommandLine   string
	ParentName    string
	ParentPID     int32
	User          string
	Hash          string
	SessionID     int32
	Protocol      string
	LocalAddress  string
	LocalPort     int32
	RemoteAddress string
	RemotePort    int32
	State         string
	ProcessName   string
	CPUPercent    float64
	MemoryBytes   int64
	ThreadCount   int32
	HandleCount   int64
	FilePath      string
	MD5           string
	SHA1          string
	SHA256        string
	FileSize      int64
}

func (c *ClickHouseClient) StoreEvent(ctx context.Context, event *pb.Event) error {
	v := EventValues{}

	v.EventID = event.EventId
	v.HostID = event.HostId
	v.EventType = event.EventType.String()
	v.Timestamp = time.Unix(event.Timestamp, 0)

	switch e := event.EventData.(type) {
	case *pb.Event_Process:
		p := e.Process
		v.PID = p.Pid
		v.Name = p.Name
		v.Path = p.Path
		v.CommandLine = p.CommandLine
		v.ParentName = p.ParentName
		v.ParentPID = p.ParentPid
		v.User = p.User
		v.Hash = p.Hash
		v.SessionID = p.SessionId

	case *pb.Event_Network:
		netData := e.Network
		v.PID = netData.Pid
		v.Protocol = netData.Protocol
		v.LocalAddress = netData.LocalAddress
		v.LocalPort = netData.LocalPort
		v.RemoteAddress = netData.RemoteAddress
		v.RemotePort = netData.RemotePort
		v.State = netData.State
		v.ProcessName = netData.ProcessName

	case *pb.Event_Resource:
		resData := e.Resource
		v.PID = resData.Pid
		v.ProcessName = resData.ProcessName
		v.CPUPercent = resData.CpuPercent
		v.MemoryBytes = resData.MemoryBytes
		v.ThreadCount = resData.ThreadCount
		v.HandleCount = resData.HandleCount

	case *pb.Event_Hash:
		hashData := e.Hash
		v.PID = hashData.Pid
		v.ProcessName = hashData.ProcessName
		v.FilePath = hashData.FilePath
		v.MD5 = hashData.Md5
		v.SHA1 = hashData.Sha1
		v.SHA256 = hashData.Sha256
		v.FileSize = hashData.FileSize
	}

	query := fmt.Sprintf(`
		INSERT INTO events (
			event_id, host_id, event_type, timestamp,
			pid, name, path, command_line, parent_name, parent_pid, user, hash, session_id,
			protocol, local_address, local_port, remote_address, remote_port, state, process_name,
			cpu_percent, memory_bytes, thread_count, handle_count,
			file_path, md5, sha1, sha256, file_size
		) VALUES ('%s', '%s', '%s', '%s', %d, '%s', '%s', '%s', '%s', %d, '%s', '%s', %d,
			'%s', '%s', %d, '%s', %d, '%s', '%s', %f, %d, %d, %d, '%s', '%s', '%s', '%s', %d)
	`,
		escapeString(v.EventID), escapeString(v.HostID), escapeString(v.EventType), v.Timestamp.Format("2006-01-02 15:04:05"),
		v.PID, escapeString(v.Name), escapeString(v.Path), escapeString(v.CommandLine), escapeString(v.ParentName), v.ParentPID, escapeString(v.User), escapeString(v.Hash), v.SessionID,
		escapeString(v.Protocol), escapeString(v.LocalAddress), v.LocalPort, escapeString(v.RemoteAddress), v.RemotePort, escapeString(v.State), escapeString(v.ProcessName),
		v.CPUPercent, v.MemoryBytes, v.ThreadCount, v.HandleCount,
		escapeString(v.FilePath), escapeString(v.MD5), escapeString(v.SHA1), escapeString(v.SHA256), v.FileSize,
	)

	_, err := c.db.ExecContext(ctx, query)
	if err != nil {
		return fmt.Errorf("failed to store event: %w", err)
	}

	return nil
}

func escapeString(s string) string {
	return strings.Replace(s, "'", "''", -1)
}

func (c *ClickHouseClient) GetRecentEvents(ctx context.Context, hostID string, limit int) ([]EventRecord, error) {
	query := `
		SELECT 
			event_id, host_id, event_type, timestamp,
			pid, name, path, command_line, parent_name, parent_pid, user, hash, session_id,
			protocol, local_address, local_port, remote_address, remote_port, state, process_name,
			cpu_percent, memory_bytes, thread_count, handle_count,
			file_path, md5, sha1, sha256, file_size
		FROM events 
		ORDER BY timestamp DESC
		LIMIT ?
	`

	rows, err := c.db.QueryContext(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to query events: %w", err)
	}
	defer rows.Close()

	var events []EventRecord
	for rows.Next() {
		var event EventRecord
		err := rows.Scan(
			&event.EventID, &event.HostID, &event.EventType, &event.Timestamp,
			&event.PID, &event.Name, &event.Path, &event.CommandLine, &event.ParentName, &event.ParentPID, &event.User, &event.Hash, &event.SessionID,
			&event.Protocol, &event.LocalAddress, &event.LocalPort, &event.RemoteAddress, &event.RemotePort, &event.State, &event.NetworkProcessName,
			&event.CPUPercent, &event.MemoryBytes, &event.ThreadCount, &event.HandleCount,
			&event.FilePath, &event.MD5, &event.SHA1, &event.SHA256, &event.FileSize,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan event: %w", err)
		}
		events = append(events, event)
	}

	return events, rows.Err()
}

func (c *ClickHouseClient) GetEventStats(ctx context.Context, hostID string) (map[string]int64, error) {
	query := `
		SELECT 
			event_type,
			count() as count
		FROM events 
		WHERE host_id = ? OR host_id = ''
		AND timestamp >= now() - INTERVAL 1 HOUR
		GROUP BY event_type
	`

	rows, err := c.db.QueryContext(ctx, query, hostID)
	if err != nil {
		return nil, fmt.Errorf("failed to query stats: %w", err)
	}
	defer rows.Close()

	stats := make(map[string]int64)
	for rows.Next() {
		var eventType string
		var count int64
		if err := rows.Scan(&eventType, &count); err != nil {
			return nil, fmt.Errorf("failed to scan stat: %w", err)
		}
		stats[eventType] = count
	}

	return stats, rows.Err()
}

func (c *ClickHouseClient) StoreAlert(ctx context.Context, alert *AlertRecord) error {
	query := `
		INSERT INTO alerts (
			alert_id, host_id, severity, title, description,
			detection_type, rule_id, score, timestamp, status
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`

	_, err := c.db.ExecContext(ctx, query,
		alert.AlertID, alert.HostID, alert.Severity, alert.Title, alert.Description,
		alert.DetectionType, alert.RuleID, alert.Score, alert.Timestamp, alert.Status,
	)
	if err != nil {
		return fmt.Errorf("failed to store alert: %w", err)
	}

	return nil
}

func (c *ClickHouseClient) GetRecentAlerts(ctx context.Context, hostID string, limit int) ([]AlertRecord, error) {
	var query string
	var args []interface{}

	if hostID == "" {
		query = `
			SELECT 
				alert_id, host_id, severity, title, description,
				detection_type, rule_id, score, timestamp, status,
				assigned_to, resolved_at, resolution
			FROM alerts 
			ORDER BY timestamp DESC
			LIMIT ?
		`
		args = []interface{}{limit}
	} else {
		query = `
			SELECT 
				alert_id, host_id, severity, title, description,
				detection_type, rule_id, score, timestamp, status,
				assigned_to, resolved_at, resolution
			FROM alerts 
			WHERE host_id = ?
			ORDER BY timestamp DESC
			LIMIT ?
		`
		args = []interface{}{hostID, limit}
	}

	rows, err := c.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query alerts: %w", err)
	}
	defer rows.Close()

	var alerts []AlertRecord
	for rows.Next() {
		var alert AlertRecord
		err := rows.Scan(
			&alert.AlertID, &alert.HostID, &alert.Severity, &alert.Title, &alert.Description,
			&alert.DetectionType, &alert.RuleID, &alert.Score, &alert.Timestamp, &alert.Status,
			&alert.AssignedTo, &alert.ResolvedAt, &alert.Resolution,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan alert: %w", err)
		}
		alerts = append(alerts, alert)
	}

	return alerts, rows.Err()
}

func (c *ClickHouseClient) GetAlertStats(ctx context.Context) (map[string]int64, error) {
	query := `
		SELECT 
			severity,
			count() as count
		FROM alerts 
		WHERE timestamp >= now() - INTERVAL 24 HOUR
		GROUP BY severity
	`

	rows, err := c.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to query alert stats: %w", err)
	}
	defer rows.Close()

	stats := make(map[string]int64)
	for rows.Next() {
		var severity string
		var count int64
		if err := rows.Scan(&severity, &count); err != nil {
			return nil, fmt.Errorf("failed to scan alert stat: %w", err)
		}
		stats[severity] = count
	}

	return stats, rows.Err()
}

func (c *ClickHouseClient) GetEventCount(ctx context.Context) (int64, error) {
	query := `SELECT count() FROM events`

	var count int64
	err := c.db.QueryRowContext(ctx, query).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to get event count: %w", err)
	}

	return count, nil
}

func (c *ClickHouseClient) Close() error {
	return c.db.Close()
}
