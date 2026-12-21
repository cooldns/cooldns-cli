package main

import (
	"context"
	"os"

	"github.com/cooldns/cooldns-cli/internal/commands"
)

var version = "dev"

func main() {
	app := &commands.App{
		In:      os.Stdin,
		Out:     os.Stdout,
		Err:     os.Stderr,
		Version: version,
	}

	os.Exit(app.Run(context.Background(), os.Args[1:]))
}
