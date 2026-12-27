package evidence

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/shared"
)

// Store reads evidence documents from MongoDB and the incident's stored hash
// from PostgreSQL, both with read-only logins.
type Store struct {
	docs *mongo.Collection
	pool *pgxpool.Pool
}

// NewStore returns the repository.
func NewStore(docs *mongo.Collection, pool *pgxpool.Pool) *Store {
	return &Store{docs: docs, pool: pool}
}

// Document returns an incident's evidence document, or shared.ErrNotFound.
func (s *Store) Document(ctx context.Context, id string) (Document, error) {
	var d Document
	err := s.docs.FindOne(ctx, bson.D{{Key: "_id", Value: id}}).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return Document{}, shared.ErrNotFound
	}
	return d, err
}

// IncidentHash returns the evidence hash stored on the incident ("" if none was
// recorded), or shared.ErrNotFound if there is no such incident.
func (s *Store) IncidentHash(ctx context.Context, id string) (string, error) {
	var hash *string
	err := s.pool.QueryRow(ctx, `SELECT evidence_hash FROM incidents.incidents WHERE id = $1`, id).Scan(&hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", shared.ErrNotFound
	}
	if err != nil || hash == nil {
		return "", err
	}
	return *hash, nil
}
