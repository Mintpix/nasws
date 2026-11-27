// Command nasws-gateway runs the nasws TLS + WSS gateway.
//
// Usage: nasws-gateway --config /path/to/config.json
// See config.example.json for the shape; secrets are injected at deploy time.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/Mintpix/nasws/gateway"
)

func main() {
	configPath := flag.String("config", "", "path to JSON config (see config.example.json)")
	flag.Parse()
	if *configPath == "" {
		flag.Usage()
		os.Exit(2)
	}
	log := slog.Default()

	cfg, err := gateway.Load(*configPath)
	if err != nil {
		log.Error("invalid config", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := gateway.NewServer(cfg, log).Run(ctx); err != nil {
		log.Error("gateway exited", "err", err)
		os.Exit(1)
	}
}
