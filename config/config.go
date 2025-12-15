package config

import (
	"os"
)

type Config struct {
	Port           string
	HackerOneUser  string
	HackerOneToken string
	OllamaURL      string
	OllamaModel    string
}

func Load() *Config {
	return &Config{
		Port:           getEnv("PORT", "8080"),
		HackerOneUser:  getEnv("HACKERONE_USER", "laz3rdrag0n"),
		HackerOneToken: getEnv("HACKERONE_TOKEN", "wfGQwaS3QPF9c3Q/QRmvUkQg15frMubPz6V9pCVVYTw="),
		OllamaURL:      getEnv("OLLAMA_URL", "http://localhost:11434"),
		OllamaModel:    getEnv("OLLAMA_MODEL", "llama3.1"),
	}
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}
