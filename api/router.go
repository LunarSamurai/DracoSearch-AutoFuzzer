package api

import (
	"autofuzzer/config"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
)

func SetupRouter(cfg *config.Config) *gin.Engine {
	r := gin.Default()

	// CORS
	r.Use(cors.New(cors.Config{
		AllowOrigins:     []string{"http://localhost:5173", "http://localhost:3000", "http://127.0.0.1:5173"},
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"Origin", "Content-Type", "Accept", "Authorization"},
		AllowCredentials: true,
	}))

	h := NewHandlers(cfg)

	api := r.Group("/api")
	{
		// Dashboard
		api.GET("/dashboard", h.GetDashboard)

		// Targets
		api.GET("/targets", h.GetTargets)
		api.POST("/targets", h.CreateTarget)
		api.DELETE("/targets/:id", h.DeleteTarget)
		api.DELETE("/targets", h.ClearAllTargets)
		
		// HackerOne integration
		api.POST("/targets/import/hackerone", h.ImportFromHackerOne)
		api.GET("/hackerone/programs", h.SearchHackerOnePrograms)

		// Fuzzing
		api.POST("/fuzz/start", h.StartFuzzing)
		api.GET("/fuzz/session/:id", h.GetFuzzingStatus)
		api.POST("/fuzz/session/:id/stop", h.StopFuzzing)
		api.GET("/fuzz/sessions", h.GetAllSessions)

		// Vulnerabilities
		api.GET("/vulnerabilities", h.GetVulnerabilities)
		api.GET("/vulnerabilities/:id", h.GetVulnerability)
		api.PUT("/vulnerabilities/:id/status", h.UpdateVulnerabilityStatus)
		api.DELETE("/vulnerabilities", h.ClearAllVulnerabilities)

		// Reports
		api.POST("/reports/generate", h.GenerateReport)
		api.GET("/reports", h.GetReports)
		api.GET("/reports/:id", h.GetReport)
		api.PUT("/reports/:id", h.UpdateReport)
		api.DELETE("/reports/:id", h.DeleteReport)
		api.GET("/reports/:id/feedback", h.GetReportFeedback)
		api.POST("/reports/:id/improve", h.ImproveReport)

		// Settings
		api.GET("/settings", h.GetSettings)
		api.PUT("/settings", h.UpdateSettings)
	}

	return r
}
