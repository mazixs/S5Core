package main

import (
	"os"

	"github.com/mazixs/S5Core/internal/s5client"
)

func main() { os.Exit(s5client.Main(checkTimezone)) }
