// Package audit appends hash-chained audit records (doc 05 §3) and verifies the chain.
//
// hash = SHA-256(prev_hash || canonical JSON of the record). The canonical form is produced from the
// stored values (timestamps truncated to microseconds, detail re-marshalled with sorted keys), so a
// record read back from PostgreSQL hashes to the same value it was written with. Appends are
// serialised per organization by locking the organization's row in audit_heads.
package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
)

// Record is one audit entry.
type Record struct {
	OrgID      string         `json:"org_id"`
	TS         time.Time      `json:"ts"`
	ActorType  string         `json:"actor_type"` // user | system
	ActorID    string         `json:"actor_id"`
	ActorEmail string         `json:"actor_email"`
	Action     string         `json:"action"`
	ObjectType string         `json:"object_type"`
	ObjectID   string         `json:"object_id"`
	Detail     map[string]any `json:"detail"`
	IP         string         `json:"ip"`
	UserAgent  string         `json:"user_agent"`
}

// genesis is the prev_hash of an organization's first record.
var genesis = make([]byte, 32)

func canonical(r Record) ([]byte, error) {
	r.TS = r.TS.UTC().Truncate(time.Microsecond)
	if r.Detail == nil {
		r.Detail = map[string]any{}
	}
	// Round-trip detail through JSON so numbers and nested values have one representation.
	b, err := json.Marshal(r.Detail)
	if err != nil {
		return nil, err
	}
	var norm map[string]any
	if err := json.Unmarshal(b, &norm); err != nil {
		return nil, err
	}
	r.Detail = norm
	return json.Marshal(r)
}

// Hash computes the chained hash of r.
func Hash(prev []byte, r Record) ([]byte, error) {
	c, err := canonical(r)
	if err != nil {
		return nil, fmt.Errorf("canonical audit record: %w", err)
	}
	h := sha256.New()
	h.Write(prev)
	h.Write(c)
	return h.Sum(nil), nil
}

// Append writes r inside tx (which must have app.org_id set to r.OrgID).
func Append(ctx context.Context, tx pgx.Tx, r Record) error {
	r.TS = time.Now().UTC().Truncate(time.Microsecond)
	if _, err := tx.Exec(ctx, `INSERT INTO audit_heads (org_id, last_hash) VALUES ($1, $2) ON CONFLICT DO NOTHING`, r.OrgID, genesis); err != nil {
		return fmt.Errorf("audit head: %w", err)
	}
	var prev []byte
	if err := tx.QueryRow(ctx, `SELECT last_hash FROM audit_heads WHERE org_id = $1 FOR UPDATE`, r.OrgID).Scan(&prev); err != nil {
		return fmt.Errorf("lock audit head: %w", err)
	}
	h, err := Hash(prev, r)
	if err != nil {
		return err
	}
	var actor *string
	if r.ActorID != "" {
		actor = &r.ActorID
	}
	var ip *netip.Addr
	if a, err := netip.ParseAddr(r.IP); err == nil {
		ip = &a
	} else {
		r.IP = ""
	}
	if r.Detail == nil {
		r.Detail = map[string]any{}
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_log (org_id, ts, actor_type, actor_id, actor_email, action, object_type, object_id, detail, ip, user_agent, prev_hash, hash)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		r.OrgID, r.TS, r.ActorType, actor, r.ActorEmail, r.Action, r.ObjectType, r.ObjectID, r.Detail, ip, r.UserAgent, prev, h)
	if err != nil {
		return fmt.Errorf("insert audit record: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE audit_heads SET last_hash = $2 WHERE org_id = $1`, r.OrgID, h); err != nil {
		return fmt.Errorf("advance audit head: %w", err)
	}
	return nil
}

// Result of a chain verification.
type Result struct {
	Records  int    `json:"records"`
	OK       bool   `json:"ok"`
	BrokenAt int64  `json:"broken_at,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// ErrBroken is returned (with details in Result) when the chain does not verify.
var ErrBroken = errors.New("audit chain broken")

// Verify recomputes the chain of the organization set in tx (app.org_id) and checks the head.
func Verify(ctx context.Context, tx pgx.Tx, orgID string) (Result, error) {
	rows, err := tx.Query(ctx, `SELECT id, ts, actor_type, coalesce(actor_id::text, ''), actor_email, action, object_type, object_id,
		detail, coalesce(host(ip), ''), user_agent, prev_hash, hash FROM audit_log WHERE org_id = $1 ORDER BY id`, orgID)
	if err != nil {
		return Result{}, fmt.Errorf("read audit log: %w", err)
	}
	defer rows.Close()
	res := Result{OK: true}
	prev := genesis
	for rows.Next() {
		var id int64
		var r Record
		var prevHash, hash []byte
		if err := rows.Scan(&id, &r.TS, &r.ActorType, &r.ActorID, &r.ActorEmail, &r.Action, &r.ObjectType, &r.ObjectID,
			&r.Detail, &r.IP, &r.UserAgent, &prevHash, &hash); err != nil {
			return res, fmt.Errorf("scan audit record: %w", err)
		}
		r.OrgID = orgID
		res.Records++
		if !bytes.Equal(prevHash, prev) {
			return Result{Records: res.Records, BrokenAt: id, Reason: "prev_hash does not match the previous record"}, ErrBroken
		}
		want, err := Hash(prev, r)
		if err != nil {
			return res, err
		}
		if !bytes.Equal(want, hash) {
			return Result{Records: res.Records, BrokenAt: id, Reason: "record content does not match its hash"}, ErrBroken
		}
		prev = hash
	}
	if err := rows.Err(); err != nil {
		return res, err
	}
	var head []byte
	err = tx.QueryRow(ctx, `SELECT last_hash FROM audit_heads WHERE org_id = $1`, orgID).Scan(&head)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if res.Records != 0 {
			return Result{Records: res.Records, Reason: "records exist but the chain head is missing"}, ErrBroken
		}
	case err != nil:
		return res, fmt.Errorf("read audit head: %w", err)
	case !bytes.Equal(head, prev):
		return Result{Records: res.Records, Reason: "chain head does not match the last record (records removed?)"}, ErrBroken
	}
	return res, nil
}
