// Package store is the controller's persistence: nodes, fibers, manual next-hop
// pins, reported metrics and the address pools they are allocated from.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite" // pure-Go driver: no cgo, so cross-building stays trivial
)

// ErrNotFound is returned when a lookup misses, so callers can map it to 404
// without string matching.
var ErrNotFound = errors.New("not found")

type Store struct{ db *sql.DB }

// Node is a member of the network. PublicKey arrives from the agent; the
// matching private key is generated on the node and never leaves it.
type Node struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Overlay         string    `json:"overlay"` // 10.88.0.7/32
	PublicKey       string    `json:"public_key"`
	CreatedAt       time.Time `json:"created_at"`
	LastSeen        time.Time `json:"last_seen"`
	Applied         int64     `json:"applied_version"`
	ListenPortStart int       `json:"listen_port_start"`
	ListenPortEnd   int       `json:"listen_port_end"`
}

// Link is one fiber. The initiator/listener roles are frozen at creation: they
// decide which end configures an endpoint and which end learns its peer's
// address by roaming, and there is no correct way to swap them in place.
type Link struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Initiator     string    `json:"initiator"` // node ID that dials
	Listener      string    `json:"listener"`  // node ID that waits
	Endpoint      string    `json:"endpoint"`  // host:port, as the initiator can reach it
	ListenerPort  int       `json:"listener_port"`
	InitiatorPort int       `json:"initiator_port"`
	TransportI    string    `json:"transport_initiator"` // 100.64.0.0/31
	TransportL    string    `json:"transport_listener"`  // 100.64.0.1/31
	CreatedAt     time.Time `json:"created_at"`
}

// Metric is one end's view of a fiber.
type Metric struct {
	LinkID       string    `json:"link_id"`
	NodeID       string    `json:"node_id"`
	RTTms        float64   `json:"rtt_ms"`
	HandshakeAge int64     `json:"handshake_age_sec"`
	Alive        bool      `json:"alive"`
	Endpoint     string    `json:"endpoint"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// Pin is a manual next-hop override entered in the console.
type Pin struct {
	NodeID string `json:"node_id"`
	DstID  string `json:"dst_id"`
	LinkID string `json:"link_id"`
}

const schema = `
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY, value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS nodes (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  overlay TEXT NOT NULL UNIQUE,
  public_key TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL DEFAULT 0,
  applied_version INTEGER NOT NULL DEFAULT 0,
  listen_port_start INTEGER NOT NULL DEFAULT 51820,
  listen_port_end INTEGER NOT NULL DEFAULT 51899
);
CREATE TABLE IF NOT EXISTS links (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL DEFAULT '',
  initiator TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  listener TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  endpoint TEXT NOT NULL,
  listener_port INTEGER NOT NULL,
  initiator_port INTEGER NOT NULL,
  transport_i TEXT NOT NULL,
  transport_l TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS metrics (
  link_id TEXT NOT NULL REFERENCES links(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  rtt_ms REAL NOT NULL,
  handshake_age INTEGER NOT NULL,
  alive INTEGER NOT NULL DEFAULT 0,
  endpoint TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (link_id, node_id)
);
CREATE TABLE IF NOT EXISTS pins (
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  dst_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  link_id TEXT NOT NULL REFERENCES links(id) ON DELETE CASCADE,
  PRIMARY KEY (node_id, dst_id)
);
CREATE TABLE IF NOT EXISTS join_tokens (
  token_hash TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);
`

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	// The controller is single-writer; one connection removes a whole class of
	// SQLite locking surprises for no measurable cost at this scale.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}
	// SQLite's CREATE TABLE IF NOT EXISTS deliberately does not alter an older
	// installation. Keep the small, additive migrations here so upgrading the
	// controller never makes existing nodes unreadable.
	if err := ensureColumn(db, "nodes", "listen_port_start", "listen_port_start INTEGER NOT NULL DEFAULT 51820"); err != nil {
		db.Close()
		return nil, err
	}
	if err := ensureColumn(db, "nodes", "listen_port_end", "listen_port_end INTEGER NOT NULL DEFAULT 51899"); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func ensureColumn(db *sql.DB, table, column, definition string) error {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return fmt.Errorf("inspect %s schema: %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, primaryKey int
		var defaultValue any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &defaultValue, &primaryKey); err != nil {
			return fmt.Errorf("read %s schema: %w", table, err)
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read %s schema: %w", table, err)
	}
	if _, err := db.Exec("ALTER TABLE " + table + " ADD COLUMN " + definition); err != nil {
		return fmt.Errorf("add %s.%s: %w", table, column, err)
	}
	return nil
}

// ---------------------------------------------------------------- settings

func (s *Store) Set(key, value string) error {
	_, err := s.db.Exec(
		`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		key, value)
	if err != nil {
		return fmt.Errorf("set %s: %w", key, err)
	}
	return nil
}

func (s *Store) Get(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("get %s: %w", key, err)
	}
	return v, nil
}

func (s *Store) GetOr(key, fallback string) string {
	v, err := s.Get(key)
	if err != nil {
		return fallback
	}
	return v
}

// ---------------------------------------------------------------- nodes

func (s *Store) CreateNode(n Node, tokenHash string) error {
	_, err := s.db.Exec(
		`INSERT INTO nodes(id,name,overlay,public_key,token_hash,created_at,listen_port_start,listen_port_end) VALUES(?,?,?,?,?,?,?,?)`,
		n.ID, n.Name, n.Overlay, n.PublicKey, tokenHash, time.Now().Unix(), n.ListenPortStart, n.ListenPortEnd)
	if err != nil {
		return fmt.Errorf("create node %s: %w", n.Name, err)
	}
	return nil
}

func (s *Store) Nodes() ([]Node, error) {
	rows, err := s.db.Query(
		`SELECT id,name,overlay,public_key,created_at,last_seen,applied_version,listen_port_start,listen_port_end FROM nodes ORDER BY created_at`)
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		var n Node
		var created, seen int64
		if err := rows.Scan(&n.ID, &n.Name, &n.Overlay, &n.PublicKey, &created, &seen, &n.Applied, &n.ListenPortStart, &n.ListenPortEnd); err != nil {
			return nil, fmt.Errorf("scan node: %w", err)
		}
		n.CreatedAt = time.Unix(created, 0)
		if seen > 0 {
			n.LastSeen = time.Unix(seen, 0)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// NodeByToken authenticates an agent. The token is stored hashed, so a stolen
// database does not hand over working agent credentials.
func (s *Store) NodeByToken(tokenHash string) (Node, error) {
	var n Node
	var created, seen int64
	err := s.db.QueryRow(
		`SELECT id,name,overlay,public_key,created_at,last_seen,applied_version,listen_port_start,listen_port_end FROM nodes WHERE token_hash=?`,
		tokenHash).Scan(&n.ID, &n.Name, &n.Overlay, &n.PublicKey, &created, &seen, &n.Applied, &n.ListenPortStart, &n.ListenPortEnd)
	if errors.Is(err, sql.ErrNoRows) {
		return n, ErrNotFound
	}
	if err != nil {
		return n, fmt.Errorf("look up node by token: %w", err)
	}
	n.CreatedAt = time.Unix(created, 0)
	return n, nil
}

func (s *Store) TouchNode(id string, applied int64) error {
	_, err := s.db.Exec(`UPDATE nodes SET last_seen=?, applied_version=? WHERE id=?`,
		time.Now().Unix(), applied, id)
	if err != nil {
		return fmt.Errorf("update node %s: %w", id, err)
	}
	return nil
}

func (s *Store) RenameNode(id, name string) error {
	res, err := s.db.Exec(`UPDATE nodes SET name=? WHERE id=?`, name, id)
	return affected(res, err, "rename node")
}

func (s *Store) DeleteNode(id string) error {
	res, err := s.db.Exec(`DELETE FROM nodes WHERE id=?`, id)
	return affected(res, err, "delete node")
}

// ---------------------------------------------------------------- links

func (s *Store) CreateLink(l Link) error {
	_, err := s.db.Exec(
		`INSERT INTO links(id,name,initiator,listener,endpoint,listener_port,initiator_port,transport_i,transport_l,created_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?)`,
		l.ID, l.Name, l.Initiator, l.Listener, l.Endpoint, l.ListenerPort, l.InitiatorPort,
		l.TransportI, l.TransportL, time.Now().Unix())
	if err != nil {
		return fmt.Errorf("create link: %w", err)
	}
	return nil
}

func (s *Store) Links() ([]Link, error) {
	rows, err := s.db.Query(
		`SELECT id,name,initiator,listener,endpoint,listener_port,initiator_port,transport_i,transport_l,created_at
		 FROM links ORDER BY created_at`)
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	defer rows.Close()
	var out []Link
	for rows.Next() {
		var l Link
		var created int64
		if err := rows.Scan(&l.ID, &l.Name, &l.Initiator, &l.Listener, &l.Endpoint,
			&l.ListenerPort, &l.InitiatorPort, &l.TransportI, &l.TransportL, &created); err != nil {
			return nil, fmt.Errorf("scan link: %w", err)
		}
		l.CreatedAt = time.Unix(created, 0)
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Store) DeleteLink(id string) error {
	res, err := s.db.Exec(`DELETE FROM links WHERE id=?`, id)
	return affected(res, err, "delete link")
}

// ---------------------------------------------------------------- metrics

// RecordMetric stores one end's measurement, ignoring reports about links that
// no longer exist.
//
// An agent's report always describes the world as it was before its next sync,
// so a report naming a just-deleted fiber is normal, not an error. Rejecting it
// used to fail the entire sync request, which meant the agent never received the
// state that would have told it the fiber was gone -- deleting a link wedged
// every agent still holding it, permanently. The guard lives in SQL so no caller
// can reintroduce that by forgetting to handle it.
func (s *Store) RecordMetric(m Metric) error {
	_, err := s.db.Exec(
		`INSERT INTO metrics(link_id,node_id,rtt_ms,handshake_age,alive,endpoint,updated_at)
		 SELECT ?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM links WHERE id=?)
		 ON CONFLICT(link_id,node_id) DO UPDATE SET rtt_ms=excluded.rtt_ms,
		   handshake_age=excluded.handshake_age, alive=excluded.alive,
		   endpoint=excluded.endpoint, updated_at=excluded.updated_at`,
		m.LinkID, m.NodeID, m.RTTms, m.HandshakeAge, m.Alive, m.Endpoint, time.Now().Unix(), m.LinkID)
	if err != nil {
		return fmt.Errorf("record metric for link %s: %w", m.LinkID, err)
	}
	return nil
}

func (s *Store) Metrics() ([]Metric, error) {
	rows, err := s.db.Query(`SELECT link_id,node_id,rtt_ms,handshake_age,alive,endpoint,updated_at FROM metrics`)
	if err != nil {
		return nil, fmt.Errorf("list metrics: %w", err)
	}
	defer rows.Close()
	var out []Metric
	for rows.Next() {
		var m Metric
		var updated int64
		if err := rows.Scan(&m.LinkID, &m.NodeID, &m.RTTms, &m.HandshakeAge, &m.Alive, &m.Endpoint, &updated); err != nil {
			return nil, fmt.Errorf("scan metric: %w", err)
		}
		m.UpdatedAt = time.Unix(updated, 0)
		out = append(out, m)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- pins

func (s *Store) SetPin(p Pin) error {
	_, err := s.db.Exec(
		`INSERT INTO pins(node_id,dst_id,link_id) VALUES(?,?,?)
		 ON CONFLICT(node_id,dst_id) DO UPDATE SET link_id=excluded.link_id`,
		p.NodeID, p.DstID, p.LinkID)
	if err != nil {
		return fmt.Errorf("pin next hop: %w", err)
	}
	return nil
}

func (s *Store) ClearPin(nodeID, dstID string) error {
	_, err := s.db.Exec(`DELETE FROM pins WHERE node_id=? AND dst_id=?`, nodeID, dstID)
	if err != nil {
		return fmt.Errorf("clear pin: %w", err)
	}
	return nil
}

func (s *Store) Pins() ([]Pin, error) {
	rows, err := s.db.Query(`SELECT node_id,dst_id,link_id FROM pins`)
	if err != nil {
		return nil, fmt.Errorf("list pins: %w", err)
	}
	defer rows.Close()
	var out []Pin
	for rows.Next() {
		var p Pin
		if err := rows.Scan(&p.NodeID, &p.DstID, &p.LinkID); err != nil {
			return nil, fmt.Errorf("scan pin: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- join tokens

func (s *Store) CreateJoinToken(hash string, ttl time.Duration) error {
	_, err := s.db.Exec(`INSERT INTO join_tokens(token_hash,expires_at) VALUES(?,?)`,
		hash, time.Now().Add(ttl).Unix())
	if err != nil {
		return fmt.Errorf("create join token: %w", err)
	}
	return nil
}

// ConsumeJoinToken burns a token, and reports whether it was valid. Marking it
// used in the same statement that checks it is what makes "one time" true even
// if two agents race with the same token.
func (s *Store) ConsumeJoinToken(hash string) error {
	res, err := s.db.Exec(`UPDATE join_tokens SET used=1 WHERE token_hash=? AND used=0 AND expires_at>?`,
		hash, time.Now().Unix())
	if err != nil {
		return fmt.Errorf("consume join token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("consume join token: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------------------------------------------------------------- allocation

// NextCounter hands out monotonically increasing indices for the address and
// port pools. Allocations are never reused, so a deleted node's overlay address
// cannot be handed to a different machine while some peer still has stale
// routes pointing at it.
func (s *Store) NextCounter(name string) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("begin allocation: %w", err)
	}
	defer tx.Rollback()

	var cur int
	err = tx.QueryRow(`SELECT CAST(value AS INTEGER) FROM settings WHERE key=?`, "counter."+name).Scan(&cur)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("read counter %s: %w", name, err)
	}
	cur++
	if _, err := tx.Exec(
		`INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		"counter."+name, fmt.Sprint(cur)); err != nil {
		return 0, fmt.Errorf("bump counter %s: %w", name, err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit allocation: %w", err)
	}
	return cur, nil
}

func affected(res sql.Result, err error, what string) error {
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
