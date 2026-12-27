// Command api serves the public read API (contract: api/openapi.yaml): incidents
// from PostgreSQL and their evidence from MongoDB.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/connstring"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/auth"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/evidence"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/incidents"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/api/statistics"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/postgres"
)

// version is set at build time with -ldflags "-X main.version=<git sha>".
var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "api:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := api.LoadConfig()
	if err != nil {
		return err
	}
	log := platform.NewLogger(os.Stdout, cfg.LogLevel, "api", version)
	reg := platform.NewRegistry()
	ctx := context.Background()

	pool, err := postgres.Connect(ctx, cfg.PostgresURL, "api", 10)
	if err != nil {
		return err
	}
	defer pool.Close()
	mongoClient, evidenceDB, err := connectMongo(cfg.MongoURL)
	if err != nil {
		return err
	}
	defer mongoClient.Disconnect(context.Background()) //nolint:errcheck // best effort on shutdown

	var verifier auth.Verifier
	if cfg.OIDCIssuer != "" {
		dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		verifier, err = auth.NewOIDC(dctx, cfg.OIDCIssuer, cfg.OIDCAudience)
		cancel()
		if err != nil {
			return err
		}
	}

	handler, err := api.New(api.Deps{
		Config: cfg,
		Repositories: api.Repositories{
			Incidents:  incidents.NewPostgres(pool),
			Evidence:   evidence.NewStore(evidenceDB.Collection("incidents"), pool),
			Statistics: statistics.NewPostgres(pool),
		},
		Verifier: verifier,
		Registry: reg,
		Log:      log,
	})
	if err != nil {
		return err
	}
	health := platform.NewHealthServer(cfg.HTTPAddr, reg, map[string]platform.ReadinessCheck{
		"postgres": pool.Ping,
		"mongodb":  func(ctx context.Context) error { return mongoClient.Ping(ctx, nil) },
	}, log)
	log.Info("starting", "listen", cfg.ListenAddr, "public_base_url", cfg.PublicBaseURL, "token_verification", verifier != nil)
	return platform.Run(ctx, api.NewServer(cfg, handler, log).Run, health.Run)
}

// connectMongo connects to the evidence database named in the URL.
func connectMongo(url string) (*mongo.Client, *mongo.Database, error) {
	cs, err := connstring.ParseAndValidate(url)
	if err != nil || cs.Database == "" {
		return nil, nil, errors.New("MONGO_URL must be a valid MongoDB URL that names the evidence database")
	}
	client, err := mongo.Connect(options.Client().ApplyURI(url).SetAppName("api").SetTimeout(10 * time.Second))
	if err != nil {
		return nil, nil, fmt.Errorf("connecting to MongoDB: %w", err) // the driver's error never contains the URL
	}
	return client, client.Database(cs.Database), nil
}
