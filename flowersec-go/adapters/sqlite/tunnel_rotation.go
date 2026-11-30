package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"time"

	"github.com/floegence/flowersec/flowersec-go/v7/controlplane"
)

var ErrRotationConflict = errors.New("sqlite: tunnel rotation generation or endpoint is unavailable")

const rotationSchema = `CREATE TABLE IF NOT EXISTS tunnel_rotations (
 authority TEXT NOT NULL, channel TEXT NOT NULL, audience TEXT NOT NULL, first_id TEXT NOT NULL, second_id TEXT NOT NULL,
 previous_group TEXT NOT NULL, next_group TEXT UNIQUE NOT NULL, expires INTEGER NOT NULL,
 first_key TEXT NOT NULL, second_key TEXT NOT NULL, first_grant BLOB, second_grant BLOB,
 first_ready INTEGER NOT NULL DEFAULT 0, second_ready INTEGER NOT NULL DEFAULT 0,
 first_drained INTEGER NOT NULL DEFAULT 0, second_drained INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(authority,channel,audience,first_id,second_id)
) STRICT;`

func (store *Store) BeginTunnelRotation(ctx context.Context, options controlplane.TunnelIssueOptions) (string, error) {
	if store == nil || store.db == nil || ctx == nil || options.AuthorityScope == "" || options.Session.ChannelID == "" || options.RendezvousGroupID == "" || options.FirstEndpointID == options.SecondEndpointID || options.AllowReplacement {
		return "", ErrRotationConflict
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, rotationSchema); err != nil {
		return "", err
	}
	relation := []any{options.AuthorityScope, options.Session.ChannelID, options.ListenerAudience, options.FirstEndpointID, options.SecondEndpointID}
	const sameRelation = `authority=? AND channel=? AND audience=? AND first_id=? AND second_id=?`
	var previous, next string
	var expires int64
	var bothReady bool
	var settled bool
	err = tx.QueryRowContext(ctx, `SELECT previous_group,next_group,expires,first_ready AND second_ready,first_drained AND second_drained FROM tunnel_rotations WHERE `+sameRelation, relation...).Scan(&previous, &next, &expires, &bothReady, &settled)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return "", err
	case previous == options.RendezvousGroupID && !settled && (bothReady || expires > time.Now().Unix()):
		return next, nil
	case previous == options.RendezvousGroupID && !bothReady && expires <= time.Now().Unix():
		if _, err := tx.ExecContext(ctx, `UPDATE admissions SET record=NULL WHERE lease IS NULL AND credential IN (SELECT first_key FROM tunnel_rotations WHERE next_group=? UNION ALL SELECT second_key FROM tunnel_rotations WHERE next_group=?)`, next, next); err != nil {
			return "", err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM tunnel_rotations WHERE next_group=?`, next); err != nil {
			return "", err
		}
	case next == options.RendezvousGroupID && settled:
		if _, err := tx.ExecContext(ctx, `DELETE FROM tunnel_rotations WHERE `+sameRelation, relation...); err != nil {
			return "", err
		}
	default:
		return "", ErrRotationConflict
	}
	previous = options.RendezvousGroupID
	options.RendezvousGroupID = rand.Text()
	if options.Session.ExpiresAt.IsZero() {
		options.Session.ExpiresAt = time.Now().Add(time.Minute)
	}
	pair, err := controlplane.NewIssuer().IssueTunnelPair(options)
	if err != nil {
		return "", err
	}
	for _, leg := range []controlplane.IssuedArtifact{pair.First, pair.Second} {
		record, err := leg.AuthorizationRecord().Encode()
		if err != nil {
			return "", err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO admissions(credential,record) VALUES(?,?)`, leg.LookupKey(), record); err != nil {
			return "", err
		}
	}
	args := append(relation, previous, options.RendezvousGroupID, options.Session.ExpiresAt.Unix(), pair.First.LookupKey(), pair.Second.LookupKey(), pair.First.ArtifactJSON(), pair.Second.ArtifactJSON())
	_, err = tx.ExecContext(ctx, `INSERT INTO tunnel_rotations(authority,channel,audience,first_id,second_id,previous_group,next_group,expires,first_key,second_key,first_grant,second_grant) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, args...)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return options.RendezvousGroupID, nil
}

func (store *Store) ClaimTunnelRotation(ctx context.Context, group, authenticatedEndpoint string) ([]byte, error) {
	if store == nil || store.db == nil || ctx == nil || authenticatedEndpoint == "" {
		return nil, ErrRotationConflict
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var grant []byte
	err = tx.QueryRowContext(ctx, `SELECT CASE WHEN first_id=? THEN first_grant ELSE second_grant END FROM tunnel_rotations WHERE next_group=? AND ? IN(first_id,second_id) AND expires>?`, authenticatedEndpoint, group, authenticatedEndpoint, time.Now().Unix()).Scan(&grant)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && len(grant) == 0) {
		return nil, ErrRotationConflict
	}
	if err != nil {
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE tunnel_rotations SET first_grant=CASE WHEN first_id=? THEN NULL ELSE first_grant END, second_grant=CASE WHEN second_id=? THEN NULL ELSE second_grant END WHERE next_group=?`, authenticatedEndpoint, authenticatedEndpoint, group)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return grant, nil
}

func (store *Store) AcknowledgeTunnelRotation(ctx context.Context, group, authenticatedEndpoint string, drained bool) (bool, error) {
	if store == nil || store.db == nil || ctx == nil || authenticatedEndpoint == "" {
		return false, ErrRotationConflict
	}
	statement := `UPDATE tunnel_rotations SET first_ready=first_ready OR first_id=?1, second_ready=second_ready OR second_id=?1 WHERE next_group=?2 AND ((first_id=?1 AND first_grant IS NULL) OR (second_id=?1 AND second_grant IS NULL)) RETURNING first_ready AND second_ready`
	if drained {
		statement = `UPDATE tunnel_rotations SET first_drained=first_drained OR first_id=?1, second_drained=second_drained OR second_id=?1 WHERE next_group=?2 AND ?1 IN(first_id,second_id) AND first_ready AND second_ready RETURNING first_drained AND second_drained`
	}
	var complete bool
	err := store.db.QueryRowContext(ctx, statement, authenticatedEndpoint, group).Scan(&complete)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrRotationConflict
	}
	return complete, err
}
