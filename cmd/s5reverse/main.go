// Command s5reverse serves named loopback services between two pinned peers
// on a dedicated s5session endpoint.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"

	"github.com/mazixs/S5Core/internal/signals"
)

func main() {
	c, err := parseConfig(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), signals.Terminate...)
	defer stop()
	if err := run(ctx, c); err != nil {
		log.Fatal(err)
	}
}
