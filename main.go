package main

import (
	"fmt"
	"os"

	"autofuzzer/api"
	"autofuzzer/config"
)

func main() {
	// Ensure data directory exists
	os.MkdirAll("./data", 0755)

	cfg := config.Load()

	router := api.SetupRouter(cfg)

	fmt.Println("╔══════════════════════════════════════════════════════════════╗")
	fmt.Println("║              🐉 DRACO SEARCH - AutoFuzzer                    ║")
	fmt.Println("║              Advanced Security Fuzzing Platform              ║")
	fmt.Println("╠══════════════════════════════════════════════════════════════╣")
	fmt.Printf("║  Server starting on port %s                              ║\n", cfg.Port)
	fmt.Println("║                                                              ║")
	fmt.Println("║  Endpoints:                                                  ║")
	fmt.Println("║  • Dashboard:      GET  /api/dashboard                       ║")
	fmt.Println("║  • Targets:        GET  /api/targets                         ║")
	fmt.Println("║  • Start Fuzzing:  POST /api/fuzz/start                      ║")
	fmt.Println("║  • HackerOne:      POST /api/targets/import/hackerone        ║")
	fmt.Println("╚══════════════════════════════════════════════════════════════╝")

	router.Run(":" + cfg.Port)
}
