package storage

import (
	"context"
	"database/sql"
	"encoding/json"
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
	EventID   string    `json:"event_id" db:"event_id"`
	HostID    string    `json:"host_id" db:"host_id"`
	EventType string    `json:"event_type" db:"event_type"`
	Timestamp time.Time `json:"timestamp" db:"timestamp"`
	// Process fields
	PID         int    `json:"pid" db:"pid"`
	Name        string `json:"name" db:"name"`
	Path        string `json:"path" db:"path"`
	CommandLine string `json:"command_line" db:"command_line"`
	ParentName  string `json:"parent_name" db:"parent_name"`
	ParentPID   int    `json:"parent_pid" db:"parent_pid"`
	User        string `json:"user" db:"user"`
	Hash        string `json:"hash" db:"hash"`
	SessionID   int    `json:"session_id" db:"session_id"`
	// Network fields
	Protocol      string `json:"protocol" db:"protocol"`
	LocalAddress  string `json:"local_address" db:"local_address"`
	LocalPort     int    `json:"local_port" db:"local_port"`
	RemoteAddress string `json:"remote_address" db:"remote_address"`
	RemotePort    int    `json:"remote_port" db:"remote_port"`
	State         string `json:"state" db:"state"`
	ProcessName   string `json:"process_name" db:"process_name"`
	// Resource fields
	CPUPercent  float64 `json:"cpu_percent" db:"cpu_percent"`
	MemoryBytes int64   `json:"memory_bytes" db:"memory_bytes"`
	ThreadCount int     `json:"thread_count" db:"thread_count"`
	HandleCount int64   `json:"handle_count" db:"handle_count"`
	// Hash fields
	FilePath string `json:"file_path" db:"file_path"`
	MD5      string `json:"md5" db:"md5"`
	SHA1     string `json:"sha1" db:"sha1"`
	SHA256   string `json:"sha256" db:"sha256"`
	FileSize int64  `json:"file_size" db:"file_size"`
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
	AlertID       string     `json:"alert_id" db:"alert_id"`
	HostID        string     `json:"host_id" db:"host_id"`
	Severity      string     `json:"severity" db:"severity"`
	Title         string     `json:"title" db:"title"`
	Description   string     `json:"description" db:"description"`
	DetectionType string     `json:"detection_type" db:"detection_type"`
	RuleID        string     `json:"rule_id" db:"rule_id"`
	Score         int32      `json:"score" db:"score"`
	Timestamp     time.Time  `json:"timestamp" db:"timestamp"`
	Status        string     `json:"status" db:"status"`
	AssignedTo    string     `json:"assigned_to" db:"assigned_to"`
	ResolvedAt    *time.Time `json:"resolved_at" db:"resolved_at"`
	Resolution    string     `json:"resolution" db:"resolution"`
	// EventID links the alert to the event that produced it.
	EventID string `json:"event_id" db:"event_id"`
	// Detection metadata: which engine produced the alert, from which rule
	// source, and which indicator matched. Empty values mean "not
	// applicable", never a guess.
	DetectionMethod string `json:"detection_method" db:"detection_method"`
	RulesVersion    string `json:"rules_version" db:"rules_version"`
	Source          string `json:"source" db:"source"`
	Engine          string `json:"engine" db:"engine"`
	EngineVersion   string `json:"engine_version" db:"engine_version"`
	IOCType         string `json:"ioc_type" db:"ioc_type"`
	IOCValue        string `json:"ioc_value" db:"ioc_value"`
	// MetadataJSON is a bounded JSON document with the evidence of the
	// alert (factors, indicators). It is validated and size-limited by the
	// writer; it is never an arbitrary blob.
	MetadataJSON string `json:"metadata_json" db:"metadata_json"`
	// EventDataJSON stores the event data as a JSON string in the database.
	EventDataJSON string `json:"-" db:"event_data"`
	// EventData is the typed event data map exposed to the UI after unmarshalling
	// from the database. It contains the full process / file / network details
	// that the detection engine attached to the alert.
	EventData map[string]interface{} `json:"event_data" db:"-"`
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
		-- Process fields
		pid Int32 DEFAULT 0,
		name String DEFAULT '',
		path String DEFAULT '',
		command_line String DEFAULT '',
		parent_name String DEFAULT '',
		parent_pid Int32 DEFAULT 0,
		user String DEFAULT '',
		hash String DEFAULT '',
		session_id Int32 DEFAULT 0,
		-- Network fields
		protocol String DEFAULT '',
		local_address String DEFAULT '',
		local_port Int32 DEFAULT 0,
		remote_address String DEFAULT '',
		remote_port Int32 DEFAULT 0,
		state String DEFAULT '',
		process_name String DEFAULT '',
		-- Resource fields
		cpu_percent Float64 DEFAULT 0,
		memory_bytes Int64 DEFAULT 0,
		thread_count Int32 DEFAULT 0,
		handle_count Int64 DEFAULT 0,
		-- Hash fields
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
		resolved_at Nullable(DateTime) DEFAULT NULL,
		resolution String DEFAULT ''
	) ENGINE = MergeTree()
	PARTITION BY toYYYYMM(timestamp)
	ORDER BY (severity, host_id, timestamp)
	TTL timestamp + toIntervalDay(365)
	`

	if _, err := c.db.ExecContext(ctx, alertsTable); err != nil {
		return fmt.Errorf("failed to create alerts table: %w", err)
	}

	// Columns added after the first deployment. ADD COLUMN IF NOT EXISTS is
	// idempotent and additive: existing rows read the default, and running
	// this on every start changes nothing once applied.
	for _, column := range alertDetectionColumns {
		if _, err := c.db.ExecContext(ctx, "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS "+column); err != nil {
			return fmt.Errorf("failed to add column to alerts: %w", err)
		}
	}

	log.Println("ClickHouse tables initialized successfully")
	return nil
}

// alertDetectionColumns are the detection metadata columns of the alerts
// table, in the order they were introduced. They are constants of this
// package, never user input.
var alertDetectionColumns = []string{
	"event_id String DEFAULT ''",
	"detection_method String DEFAULT ''",
	"rules_version String DEFAULT ''",
	"source String DEFAULT ''",
	"engine String DEFAULT ''",
	"engine_version String DEFAULT ''",
	"ioc_type String DEFAULT ''",
	"ioc_value String DEFAULT ''",
	"metadata_json String DEFAULT ''",
	"event_data String DEFAULT ''",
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
	return c.StoreEvents(ctx, []*pb.Event{event})
}

// StoreEvents writes a whole batch in a single INSERT. One statement per
// event was the bottleneck: each event cost a round trip to ClickHouse.
func (c *ClickHouseClient) StoreEvents(ctx context.Context, events []*pb.Event) error {
	if len(events) == 0 {
		return nil
	}

	const columns = 29
	var query strings.Builder
	query.WriteString(`INSERT INTO events (
			event_id, host_id, event_type, timestamp,
			pid, name, path, command_line, parent_name, parent_pid, user, hash, session_id,
			protocol, local_address, local_port, remote_address, remote_port, state, process_name,
			cpu_percent, memory_bytes, thread_count, handle_count,
			file_path, md5, sha1, sha256, file_size
		) VALUES `)

	args := make([]interface{}, 0, columns*len(events))
	for i, event := range events {
		if i > 0 {
			query.WriteString(", ")
		}
		query.WriteString("(")
		for column := 0; column < columns; column++ {
			if column > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
		}
		query.WriteString(")")
		args = append(args, eventValues(event)...)
	}

	if _, err := c.db.ExecContext(ctx, query.String(), args...); err != nil {
		return fmt.Errorf("failed to store %d events: %w", len(events), err)
	}
	return nil
}

// eventValues flattens an event into the column order of the events table.
func eventValues(event *pb.Event) []interface{} {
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

	return []interface{}{
		v.EventID, v.HostID, v.EventType, v.Timestamp,
		v.PID, v.Name, v.Path, v.CommandLine, v.ParentName, v.ParentPID, v.User, v.Hash, v.SessionID,
		v.Protocol, v.LocalAddress, v.LocalPort, v.RemoteAddress, v.RemotePort, v.State, v.ProcessName,
		v.CPUPercent, v.MemoryBytes, v.ThreadCount, v.HandleCount,
		v.FilePath, v.MD5, v.SHA1, v.SHA256, v.FileSize,
	}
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
		WHERE (? = '' OR host_id = ?)
		ORDER BY timestamp DESC
		LIMIT ?
	`

	rows, err := c.db.QueryContext(ctx, query, hostID, hostID, limit)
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
			&event.Protocol, &event.LocalAddress, &event.LocalPort, &event.RemoteAddress, &event.RemotePort, &event.State, &event.ProcessName,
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
		WHERE (? = '' OR host_id = ?)
		AND timestamp >= now() - INTERVAL 1 HOUR
		GROUP BY event_type
	`

	rows, err := c.db.QueryContext(ctx, query, hostID, hostID)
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
			detection_type, rule_id, score, timestamp, status,
			assigned_to, resolution,
			event_id, detection_method, rules_version, source, engine,
			engine_version, ioc_type, ioc_value, metadata_json, event_data
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`

	_, err := c.db.ExecContext(ctx, query,
		alert.AlertID, alert.HostID, alert.Severity, alert.Title, alert.Description,
		alert.DetectionType, alert.RuleID, alert.Score, alert.Timestamp, alert.Status,
		alert.AssignedTo, alert.Resolution,
		alert.EventID, alert.DetectionMethod, alert.RulesVersion, alert.Source, alert.Engine,
		alert.EngineVersion, alert.IOCType, alert.IOCValue, alert.MetadataJSON, alert.EventDataJSON,
	)
	if err != nil {
		return fmt.Errorf("failed to store alert %s: %w", alert.AlertID, err)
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
				assigned_to, resolution, resolved_at,
				event_id, detection_method, rules_version, source, engine,
				engine_version, ioc_type, ioc_value, metadata_json, event_data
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
				assigned_to, resolution, resolved_at,
				event_id, detection_method, rules_version, source, engine,
				engine_version, ioc_type, ioc_value, metadata_json, event_data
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
			&alert.AssignedTo, &alert.Resolution, &alert.ResolvedAt,
			&alert.EventID, &alert.DetectionMethod, &alert.RulesVersion, &alert.Source, &alert.Engine,
			&alert.EngineVersion, &alert.IOCType, &alert.IOCValue, &alert.MetadataJSON, &alert.EventDataJSON,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan alert: %w", err)
		}
		// The event data is stored as a JSON string in the database and is
		// turned back into the map shape the engines and the UI work with.
		alert.EventData = unmarshalJSONMap(alert.EventDataJSON)
		alerts = append(alerts, alert)
	}

	return alerts, rows.Err()
}

// GetAlertByID fetches a single alert by its ID.
func (c *ClickHouseClient) GetAlertByID(ctx context.Context, alertID string) (*AlertRecord, error) {
	query := `
		SELECT 
			alert_id, host_id, severity, title, description,
			detection_type, rule_id, score, timestamp, status,
			assigned_to, resolution, resolved_at,
			event_id, detection_method, rules_version, source, engine,
			engine_version, ioc_type, ioc_value, metadata_json, event_data
		FROM alerts
		WHERE alert_id = ?
		LIMIT 1
	`
	var alert AlertRecord
	err := c.db.QueryRowContext(ctx, query, alertID).Scan(
		&alert.AlertID, &alert.HostID, &alert.Severity, &alert.Title, &alert.Description,
		&alert.DetectionType, &alert.RuleID, &alert.Score, &alert.Timestamp, &alert.Status,
		&alert.AssignedTo, &alert.Resolution, &alert.ResolvedAt,
		&alert.EventID, &alert.DetectionMethod, &alert.RulesVersion, &alert.Source, &alert.Engine,
		&alert.EngineVersion, &alert.IOCType, &alert.IOCValue, &alert.MetadataJSON, &alert.EventDataJSON,
	)
	if err != nil {
		return nil, err
	}
	alert.EventData = unmarshalJSONMap(alert.EventDataJSON)
	return &alert, nil
}

// UpdateAlertStatus updates an alert's lifecycle status and resolution note synchronously.
func (c *ClickHouseClient) UpdateAlertStatus(ctx context.Context, alertID, status, resolution string) error {
	var resolvedAt interface{}
	if status == "mitigated" || status == "resolved" || status == "dismissed" {
		now := time.Now().UTC()
		resolvedAt = &now
	}
	query := `
		ALTER TABLE alerts
		UPDATE status = ?, resolution = ?, resolved_at = ?
		WHERE alert_id = ?
		SETTINGS mutations_sync = 1
	`
	if _, err := c.db.ExecContext(ctx, query, status, resolution, resolvedAt, alertID); err != nil {
		return fmt.Errorf("failed to update alert %s: %w", alertID, err)
	}
	return nil
}

// BulkUpdateAlertStatus updates multiple alerts using batched ClickHouse
// mutations (max 200 IDs per ALTER TABLE) instead of one mutation per alert.
func (c *ClickHouseClient) BulkUpdateAlertStatus(ctx context.Context, alertIDs []string, status, resolution string) (int, error) {
	seen := make(map[string]struct{}, len(alertIDs))
	ids := make([]string, 0, len(alertIDs))
	for _, id := range alertIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return 0, nil
	}

	var resolvedAt interface{}
	if status == "mitigated" || status == "resolved" || status == "dismissed" {
		now := time.Now().UTC()
		resolvedAt = &now
	}

	const chunkSize = 200
	updated := 0
	for i := 0; i < len(ids); i += chunkSize {
		end := i + chunkSize
		if end > len(ids) {
			end = len(ids)
		}
		chunk := ids[i:end]
		placeholders := make([]string, len(chunk))
		args := make([]interface{}, 0, 3+len(chunk))
		args = append(args, status, resolution, resolvedAt)
		for j, id := range chunk {
			placeholders[j] = "?"
			args = append(args, id)
		}
		query := fmt.Sprintf(`
			ALTER TABLE alerts
			UPDATE status = ?, resolution = ?, resolved_at = ?
			WHERE alert_id IN (%s)
			SETTINGS mutations_sync = 1
		`, strings.Join(placeholders, ", "))
		if _, err := c.db.ExecContext(ctx, query, args...); err != nil {
			return updated, fmt.Errorf("failed to bulk update %d alerts: %w", len(chunk), err)
		}
		updated += len(chunk)
	}
	return updated, nil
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

// unmarshalJSONMap converts a JSON string into a map[string]interface{}.
// An empty or invalid string returns nil.
func unmarshalJSONMap(s string) map[string]interface{} {
	var m map[string]interface{}
	if s == "" {
		return nil
	}
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return nil
	}
	return m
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

// GetProcessList returns a list of recent process events for a host
func (c *ClickHouseClient) GetProcessList(ctx context.Context, hostID string, limit int) ([]ProcessData, error) {
	var query string
	var args []interface{}

	if hostID != "" {
		query = `
			SELECT pid, name, path, command_line, parent_name, parent_pid, user, hash, session_id
			FROM events
			WHERE host_id = ? AND event_type = 'EVENT_TYPE_PROCESS'
			ORDER BY timestamp DESC
			LIMIT ?
		`
		args = []interface{}{hostID, limit}
	} else {
		query = `
			SELECT pid, name, path, command_line, parent_name, parent_pid, user, hash, session_id
			FROM events
			WHERE event_type = 'EVENT_TYPE_PROCESS'
			ORDER BY timestamp DESC
			LIMIT ?
		`
		args = []interface{}{limit}
	}

	rows, err := c.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query processes: %w", err)
	}
	defer rows.Close()

	var processes []ProcessData
	for rows.Next() {
		var proc ProcessData
		err := rows.Scan(
			&proc.PID, &proc.Name, &proc.Path, &proc.CommandLine,
			&proc.ParentName, &proc.ParentPID, &proc.User, &proc.Hash, &proc.SessionID,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan process: %w", err)
		}
		processes = append(processes, proc)
	}

	return processes, rows.Err()
}

// GetNetworkConnections returns recent network connections for a host
func (c *ClickHouseClient) GetNetworkConnections(ctx context.Context, hostID string, limit int) ([]NetworkData, error) {
	var query string
	var args []interface{}

	if hostID != "" {
		query = `
			SELECT protocol, local_address, local_port, remote_address, remote_port, state, pid, process_name
			FROM events
			WHERE host_id = ? AND event_type = 'EVENT_TYPE_NETWORK'
			ORDER BY timestamp DESC
			LIMIT ?
		`
		args = []interface{}{hostID, limit}
	} else {
		query = `
			SELECT protocol, local_address, local_port, remote_address, remote_port, state, pid, process_name
			FROM events
			WHERE event_type = 'EVENT_TYPE_NETWORK'
			ORDER BY timestamp DESC
			LIMIT ?
		`
		args = []interface{}{limit}
	}

	rows, err := c.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query network connections: %w", err)
	}
	defer rows.Close()

	var connections []NetworkData
	for rows.Next() {
		var conn NetworkData
		err := rows.Scan(
			&conn.Protocol, &conn.LocalAddress, &conn.LocalPort,
			&conn.RemoteAddress, &conn.RemotePort, &conn.State,
			&conn.PID, &conn.ProcessName,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan network connection: %w", err)
		}
		connections = append(connections, conn)
	}

	return connections, rows.Err()
}

func (c *ClickHouseClient) GetAlertCount(ctx context.Context) (int64, error) {
	query := `SELECT count() FROM alerts`

	var count int64
	err := c.db.QueryRowContext(ctx, query).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to get alert count: %w", err)
	}

	return count, nil
}

func (c *ClickHouseClient) ClearEvents(ctx context.Context) (int64, error) {
	// Get count before clearing
	count, err := c.GetEventCount(ctx)
	if err != nil {
		return 0, fmt.Errorf("failed to get event count before clearing: %w", err)
	}

	query := `TRUNCATE TABLE events`
	_, err = c.db.ExecContext(ctx, query)
	if err != nil {
		return 0, fmt.Errorf("failed to clear events: %w", err)
	}

	return count, nil
}

func (c *ClickHouseClient) ClearAlerts(ctx context.Context) (int64, error) {
	// Get count before clearing
	count, err := c.GetAlertCount(ctx)
	if err != nil {
		return 0, fmt.Errorf("failed to get alert count before clearing: %w", err)
	}

	query := `TRUNCATE TABLE alerts`
	_, err = c.db.ExecContext(ctx, query)
	if err != nil {
		return 0, fmt.Errorf("failed to clear alerts: %w", err)
	}

	return count, nil
}

func (c *ClickHouseClient) ClearEventsByHost(ctx context.Context, hostID string) (int64, error) {
	query := `ALTER TABLE events DELETE WHERE host_id = ?`

	result, err := c.db.ExecContext(ctx, query, hostID)
	if err != nil {
		return 0, fmt.Errorf("failed to clear events for host %s: %w", hostID, err)
	}

	affected, _ := result.RowsAffected()
	return affected, nil
}

func (c *ClickHouseClient) ClearAlertsByHost(ctx context.Context, hostID string) (int64, error) {
	query := `ALTER TABLE alerts DELETE WHERE host_id = ?`

	result, err := c.db.ExecContext(ctx, query, hostID)
	if err != nil {
		return 0, fmt.Errorf("failed to clear alerts for host %s: %w", hostID, err)
	}

	affected, _ := result.RowsAffected()
	return affected, nil
}

func (c *ClickHouseClient) Close() error {
	return c.db.Close()
}

// Ping reports whether ClickHouse answers. The health endpoint uses it so it
// cannot claim the database is up when it is not.
func (c *ClickHouseClient) Ping(ctx context.Context) error {
	return c.db.PingContext(ctx)
}
