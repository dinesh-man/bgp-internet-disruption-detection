// Package migrations holds the PostgreSQL schema changes of the whole platform, one
// numbered sequence applied by cmd/migrate. Embedding them makes the migrate image
// self-contained: the binary knows exactly which version its release needs.
package migrations

import "embed"

// FS contains every migration file.
//
//go:embed *.sql
var FS embed.FS
