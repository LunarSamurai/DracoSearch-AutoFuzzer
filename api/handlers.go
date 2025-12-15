package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"autofuzzer/config"
	"autofuzzer/fuzzer"
	"autofuzzer/hackerone"
	"autofuzzer/llm"
	"autofuzzer/models"
	"autofuzzer/owasp"
	"autofuzzer/storage"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

type Handlers struct {
	config      *config.Config
	fuzzEngine  *fuzzer.Engine
	h1Client    *hackerone.Client
	llmClient   *llm.OllamaClient
	owaspTester *owasp.OWASPTester
	store       *storage.Store
}

func NewHandlers(cfg *config.Config) *Handlers {
	return &Handlers{
		config:      cfg,
		fuzzEngine:  fuzzer.NewEngine(),
		h1Client:    hackerone.NewClient(cfg.HackerOneUser, cfg.HackerOneToken),
		llmClient:   llm.NewOllamaClient(cfg.OllamaURL, cfg.OllamaModel),
		owaspTester: owasp.NewOWASPTester(),
		store:       storage.NewStore("./data/draco_search.json"),
	}
}

// Dashboard - Real metrics from storage
func (h *Handlers) GetDashboard(c *gin.Context) {
	metrics := h.store.GetDashboardMetrics()
	c.JSON(http.StatusOK, metrics)
}

// Targets
func (h *Handlers) GetTargets(c *gin.Context) {
	targets := h.store.GetAllTargets()
	c.JSON(http.StatusOK, targets)
}

func (h *Handlers) CreateTarget(c *gin.Context) {
	var target models.Target
	if err := c.ShouldBindJSON(&target); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	target.ID = uuid.New().String()
	target.CreatedAt = time.Now()
	target.Status = "active"
	target.Source = "manual"

	h.store.AddTarget(&target)
	c.JSON(http.StatusCreated, target)
}

func (h *Handlers) DeleteTarget(c *gin.Context) {
	id := c.Param("id")
	h.store.DeleteTarget(id)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (h *Handlers) ClearAllTargets(c *gin.Context) {
	h.store.ClearAllTargets()
	c.JSON(http.StatusOK, gin.H{"cleared": true})
}

// HackerOne Integration
func (h *Handlers) ImportFromHackerOne(c *gin.Context) {
	var targets []models.Target
	var err error
	var apiError string

	// Try authenticated API first if credentials exist
	if h.config.HackerOneUser != "" && h.config.HackerOneToken != "" {
		targets, err = h.h1Client.GetPrograms()
		if err != nil {
			apiError = err.Error()
			// Fall back to public programs
			targets, err = h.h1Client.SearchPublicPrograms()
		}
	} else {
		// No credentials - try public programs
		targets, err = h.h1Client.SearchPublicPrograms()
	}

	// If API fails, provide demo targets
	if err != nil || len(targets) == 0 {
		targets = getDemoTargets()
		if apiError != "" {
			// Log the error but continue with demo data
			println("HackerOne API error (using demo data):", apiError)
		}
	}

	// Get existing targets to check for duplicates
	existingTargets := h.store.GetAllTargets()
	existingPrograms := make(map[string]bool)
	existingURLs := make(map[string]bool)
	
	for _, t := range existingTargets {
		if t.Program != "" {
			existingPrograms[strings.ToLower(t.Program)] = true
		}
		if t.H1ProgramID != "" {
			existingPrograms[t.H1ProgramID] = true
		}
		if t.URL != "" {
			existingURLs[strings.ToLower(t.URL)] = true
		}
	}

	// Only store new targets (skip duplicates)
	imported := 0
	skipped := 0
	for i := range targets {
		// Check if program already exists by program name, ID, or URL
		programLower := strings.ToLower(targets[i].Program)
		urlLower := strings.ToLower(targets[i].URL)
		
		if existingPrograms[programLower] || existingPrograms[targets[i].H1ProgramID] || existingURLs[urlLower] {
			skipped++
			continue
		}
		
		// Mark as existing to prevent duplicates within this batch
		existingPrograms[programLower] = true
		existingURLs[urlLower] = true
		
		h.store.AddTarget(&targets[i])
		imported++
	}

	c.JSON(http.StatusOK, gin.H{
		"imported": imported,
		"skipped":  skipped,
		"total":    len(targets),
	})
}

// getDemoTargets returns sample bug bounty programs for demo/testing
func getDemoTargets() []models.Target {
	now := time.Now()
	return []models.Target{
		{
			ID:           uuid.New().String(),
			Name:         "Vimeo",
			Program:      "vimeo",
			URL:          "https://hackerone.com/vimeo",
			Status:       "active",
			Source:       "hackerone-demo",
			OffersBounty: true,
			CreatedAt:    now,
			Scope:        []string{"*.vimeo.com", "player.vimeo.com", "api.vimeo.com"},
			RiskLevel:    "caution",
			PolicyAnalysis: &models.ParsedPolicy{
				AllowsAutomatedScanning: false,
				RateLimit:               "Be respectful of rate limits",
				RiskLevel:               "caution",
				ProhibitedActions:       []string{"DoS attacks", "Social engineering", "Physical attacks"},
			},
		},
		{
			ID:           uuid.New().String(),
			Name:         "Glassdoor",
			Program:      "glassdoor",
			URL:          "https://hackerone.com/glassdoor",
			Status:       "active",
			Source:       "hackerone-demo",
			OffersBounty: true,
			CreatedAt:    now,
			Scope:        []string{"*.glassdoor.com", "api.glassdoor.com"},
			RiskLevel:    "caution",
			PolicyAnalysis: &models.ParsedPolicy{
				AllowsAutomatedScanning: true,
				RateLimit:               "Max 10 requests per second",
				RiskLevel:               "safe",
				ProhibitedActions:       []string{"Accessing other users data"},
			},
		},
		{
			ID:           uuid.New().String(),
			Name:         "Dropbox",
			Program:      "dropbox",
			URL:          "https://hackerone.com/dropbox",
			Status:       "active",
			Source:       "hackerone-demo",
			OffersBounty: true,
			CreatedAt:    now,
			Scope:        []string{"*.dropbox.com", "*.dropboxapi.com", "paper.dropbox.com"},
			RiskLevel:    "safe",
			PolicyAnalysis: &models.ParsedPolicy{
				AllowsAutomatedScanning: true,
				RateLimit:               "Reasonable rate limiting expected",
				RiskLevel:               "safe",
				SafeHarborDetails:       "Safe harbor provided for good faith research",
			},
		},
		{
			ID:           uuid.New().String(),
			Name:         "Shopify",
			Program:      "shopify",
			URL:          "https://hackerone.com/shopify",
			Status:       "active",
			Source:       "hackerone-demo",
			OffersBounty: true,
			CreatedAt:    now,
			Scope:        []string{"*.shopify.com", "*.myshopify.com", "checkout.shopify.com"},
			RiskLevel:    "caution",
			PolicyAnalysis: &models.ParsedPolicy{
				AllowsAutomatedScanning: false,
				RateLimit:               "Manual testing only",
				RiskLevel:               "caution",
				ProhibitedActions:       []string{"Automated scanning", "Testing on live stores"},
			},
		},
		{
			ID:           uuid.New().String(),
			Name:         "GitHub",
			Program:      "github",
			URL:          "https://hackerone.com/github",
			Status:       "active",
			Source:       "hackerone-demo",
			OffersBounty: true,
			CreatedAt:    now,
			Scope:        []string{"*.github.com", "*.githubusercontent.com", "api.github.com"},
			RiskLevel:    "safe",
			PolicyAnalysis: &models.ParsedPolicy{
				AllowsAutomatedScanning: true,
				RateLimit:               "Follow API rate limits",
				RiskLevel:               "safe",
				SafeHarborDetails:       "GitHub provides safe harbor for security researchers",
			},
		},
	}
}

func (h *Handlers) SearchHackerOnePrograms(c *gin.Context) {
	targets, err := h.h1Client.SearchPublicPrograms()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, targets)
}

// Fuzzing
func (h *Handlers) StartFuzzing(c *gin.Context) {
	var req struct {
		TargetID string `json:"target_id"`
		Config   struct {
			TestTypes     []string          `json:"test_types"`
			RateLimit     int               `json:"rate_limit"`
			Timeout       int               `json:"timeout"`
			AuthToken     string            `json:"auth_token"`
			CustomHeaders map[string]string `json:"custom_headers"`
		} `json:"config"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	target := h.store.GetTarget(req.TargetID)
	if target == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "target not found"})
		return
	}

	// Map OWASP IDs to vulnerability types
	var testTypes []models.VulnerabilityType
	for _, t := range req.Config.TestTypes {
		switch t {
		case "A01":
			testTypes = append(testTypes, models.BrokenAccessControl)
			testTypes = append(testTypes, models.PathTraversal)
			testTypes = append(testTypes, models.OpenRedirect)
		case "A02":
			testTypes = append(testTypes, models.SensitiveDataExposure)
		case "A03":
			testTypes = append(testTypes, models.SQLInjection)
			testTypes = append(testTypes, models.XSS)
			testTypes = append(testTypes, models.CommandInjection)
		case "A05":
			testTypes = append(testTypes, models.SecurityMisconfig)
			testTypes = append(testTypes, models.XXE)
		case "A06":
			testTypes = append(testTypes, models.VulnComponents)
		case "A07":
			testTypes = append(testTypes, models.BrokenAuth)
		case "A08":
			testTypes = append(testTypes, models.InsecureDeserial)
		case "A09":
			testTypes = append(testTypes, models.InsufficientLogging)
		case "A10":
			testTypes = append(testTypes, models.SSRF)
		}
	}

	// Default to common tests if none selected
	if len(testTypes) == 0 {
		testTypes = []models.VulnerabilityType{
			models.SQLInjection,
			models.XSS,
			models.CommandInjection,
			models.SSRF,
			models.PathTraversal,
			models.OpenRedirect,
		}
	}

	// Build config
	fuzzConfig := models.FuzzConfig{
		TestTypes:     testTypes,
		RateLimit:     req.Config.RateLimit,
		Timeout:       req.Config.Timeout,
		AuthToken:     req.Config.AuthToken,
		CustomHeaders: req.Config.CustomHeaders,
	}

	if fuzzConfig.RateLimit == 0 {
		fuzzConfig.RateLimit = 10
	}
	if fuzzConfig.Timeout == 0 {
		fuzzConfig.Timeout = 30
	}

	session := h.fuzzEngine.StartSession(target, fuzzConfig)
	session.TargetName = target.Name
	session.TargetURL = target.URL

	h.store.AddSession(session)

	// Start background goroutine to track progress
	go h.trackSession(session.ID)

	c.JSON(http.StatusOK, session)
}

func (h *Handlers) trackSession(sessionID string) {
	addedFindings := make(map[string]bool)
	
	for {
		time.Sleep(2 * time.Second)
		
		session := h.fuzzEngine.GetSession(sessionID)
		if session == nil {
			return
		}

		// Update storage with latest session state
		h.store.UpdateSession(session)

		// Store only NEW findings (avoid duplicates)
		for i := range session.Findings {
			finding := &session.Findings[i]
			// Create unique key for this finding
			key := fmt.Sprintf("%s:%s:%s", finding.Type, finding.Endpoint, finding.Payload)
			
			if !addedFindings[key] {
				addedFindings[key] = true
				h.store.AddVulnerability(finding)
			}
		}

		if session.Status == "completed" || session.Status == "failed" || session.Status == "cancelled" {
			// Final save to ensure completion state is persisted
			h.store.UpdateSession(session)
			
			// Save all findings one more time
			for i := range session.Findings {
				finding := &session.Findings[i]
				key := fmt.Sprintf("%s:%s:%s", finding.Type, finding.Endpoint, finding.Payload)
				if !addedFindings[key] {
					addedFindings[key] = true
					h.store.AddVulnerability(finding)
				}
			}
			
			// Record scan completion
			h.store.RecordScan(session.TargetID, len(session.Findings))
			return
		}
	}
}

func (h *Handlers) GetFuzzingStatus(c *gin.Context) {
	sessionID := c.Param("id")
	
	// Get log offset for delta updates (optional)
	logOffset := 0
	if offsetStr := c.Query("log_offset"); offsetStr != "" {
		if parsed, err := strconv.Atoi(offsetStr); err == nil && parsed >= 0 {
			logOffset = parsed
		}
	}
	
	// First check live engine
	session := h.fuzzEngine.GetSession(sessionID)
	if session == nil {
		// Fall back to stored session
		session = h.store.GetSession(sessionID)
	}

	if session == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "session not found"})
		return
	}

	// If log_offset provided, only return logs after that index
	if logOffset > 0 && session.Logs != nil && logOffset < len(session.Logs) {
		// Create a response with only new logs
		response := gin.H{
			"id":             session.ID,
			"target_id":      session.TargetID,
			"target_name":    session.TargetName,
			"target_url":     session.TargetURL,
			"status":         session.Status,
			"progress":       session.Progress,
			"started_at":     session.StartedAt,
			"completed_at":   session.CompletedAt,
			"findings":       session.Findings,
			"total_requests": session.TotalRequests,
			"tested_paths":   session.TestedPaths,
			"error_count":    session.ErrorCount,
			"logs":           session.Logs[logOffset:],
			"log_offset":     logOffset,
			"total_logs":     len(session.Logs),
		}
		c.JSON(http.StatusOK, response)
		return
	}

	c.JSON(http.StatusOK, session)
}

func (h *Handlers) GetAllSessions(c *gin.Context) {
	sessions := h.store.GetAllSessions()
	c.JSON(http.StatusOK, sessions)
}

func (h *Handlers) StopFuzzing(c *gin.Context) {
	sessionID := c.Param("id")
	h.fuzzEngine.StopSession(sessionID)
	c.JSON(http.StatusOK, gin.H{"stopped": true})
}

// Vulnerabilities
func (h *Handlers) GetVulnerabilities(c *gin.Context) {
	vulns := h.store.GetAllVulnerabilities()
	c.JSON(http.StatusOK, vulns)
}

func (h *Handlers) GetVulnerability(c *gin.Context) {
	id := c.Param("id")
	vuln := h.store.GetVulnerability(id)
	if vuln == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "vulnerability not found"})
		return
	}
	c.JSON(http.StatusOK, vuln)
}

func (h *Handlers) UpdateVulnerabilityStatus(c *gin.Context) {
	id := c.Param("id")
	var req struct {
		Status string `json:"status"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	vuln := h.store.GetVulnerability(id)
	if vuln == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "vulnerability not found"})
		return
	}

	vuln.Status = req.Status
	h.store.AddVulnerability(vuln)
	c.JSON(http.StatusOK, vuln)
}

func (h *Handlers) ClearAllVulnerabilities(c *gin.Context) {
	h.store.ClearAllVulnerabilities()
	c.JSON(http.StatusOK, gin.H{"cleared": true})
}

// Reports
func (h *Handlers) GenerateReport(c *gin.Context) {
	var req struct {
		VulnerabilityID string               `json:"vulnerability_id"`
		Vulnerability   *models.Vulnerability `json:"vulnerability"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var vuln *models.Vulnerability

	// First try to get from store by ID
	if req.VulnerabilityID != "" {
		vuln = h.store.GetVulnerability(req.VulnerabilityID)
	}

	// If not found, use the vulnerability data passed in request
	if vuln == nil && req.Vulnerability != nil {
		vuln = req.Vulnerability
	}

	// If still no vulnerability, create a placeholder
	if vuln == nil {
		vuln = &models.Vulnerability{
			ID:          req.VulnerabilityID,
			Title:       "Security Vulnerability",
			Description: "A security vulnerability was detected during automated scanning.",
			Type:        models.SQLInjection,
			Severity:    models.SeverityHigh,
			Status:      "new",
		}
	}

	// Generate report using LLM
	content, err := h.llmClient.GenerateReport(vuln)
	if err != nil {
		// Generate basic report if LLM fails
		content = h.generateBasicReport(vuln)
	}

	report := &models.Report{
		ID:              uuid.New().String(),
		VulnerabilityID: vuln.ID,
		TargetID:        vuln.TargetID,
		Title:           vuln.Title,
		Content:         content,
		LLMGenerated:    content,
		UserEdited:      content,
		Status:          "draft",
		CreatedAt:       time.Now(),
		UpdatedAt:       time.Now(),
	}

	h.store.AddReport(report)
	c.JSON(http.StatusOK, report)
}

func (h *Handlers) generateBasicReport(vuln *models.Vulnerability) string {
	return `# ` + vuln.Title + `

## Summary
` + vuln.Description + `

## Severity
**` + string(vuln.Severity) + `**

## Vulnerability Type
` + string(vuln.Type) + `

## Affected Endpoint
` + vuln.Endpoint + `

## Proof of Concept
**Payload:**
` + "```" + `
` + vuln.Payload + `
` + "```" + `

**Evidence:**
` + vuln.Evidence + `

## Impact
` + vuln.Impact + `

## Remediation
` + vuln.Remediation + `

## Timeline
- Discovered: ` + vuln.DiscoveredAt.Format("2006-01-02 15:04:05") + `
`
}

func (h *Handlers) GetReports(c *gin.Context) {
	reports := h.store.GetAllReports()
	c.JSON(http.StatusOK, reports)
}

func (h *Handlers) GetReport(c *gin.Context) {
	id := c.Param("id")
	report := h.store.GetReport(id)
	if report == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "report not found"})
		return
	}
	c.JSON(http.StatusOK, report)
}

func (h *Handlers) UpdateReport(c *gin.Context) {
	id := c.Param("id")
	report := h.store.GetReport(id)
	if report == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "report not found"})
		return
	}

	var req struct {
		Content string `json:"content"`
		Title   string `json:"title"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if req.Content != "" {
		report.UserEdited = req.Content
	}
	if req.Title != "" {
		report.Title = req.Title
	}
	report.UpdatedAt = time.Now()
	h.store.UpdateReport(report)
	c.JSON(http.StatusOK, report)
}

func (h *Handlers) DeleteReport(c *gin.Context) {
	id := c.Param("id")
	h.store.DeleteReport(id)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (h *Handlers) GetReportFeedback(c *gin.Context) {
	id := c.Param("id")
	report := h.store.GetReport(id)
	if report == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "report not found"})
		return
	}

	feedback, err := h.llmClient.GetFeedback(report.UserEdited)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	report.Feedback = feedback
	h.store.UpdateReport(report)
	c.JSON(http.StatusOK, gin.H{"feedback": feedback})
}

func (h *Handlers) ImproveReport(c *gin.Context) {
	id := c.Param("id")
	report := h.store.GetReport(id)
	if report == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "report not found"})
		return
	}

	var req struct {
		Section     string `json:"section"`
		Instruction string `json:"instruction"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	improved, err := h.llmClient.ImproveSection(req.Section, report.UserEdited, req.Instruction)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"improved": improved})
}

// Settings
func (h *Handlers) GetSettings(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"hackerone_configured": h.config.HackerOneUser != "" && h.config.HackerOneToken != "",
		"ollama_configured":    h.config.OllamaURL != "",
		"ollama_model":         h.config.OllamaModel,
	})
}

func (h *Handlers) UpdateSettings(c *gin.Context) {
	var req struct {
		HackerOneUser  string `json:"hackerone_user"`
		HackerOneToken string `json:"hackerone_token"`
		OllamaURL      string `json:"ollama_url"`
		OllamaModel    string `json:"ollama_model"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Update config
	if req.HackerOneUser != "" {
		h.config.HackerOneUser = req.HackerOneUser
	}
	if req.HackerOneToken != "" {
		h.config.HackerOneToken = req.HackerOneToken
		h.h1Client = hackerone.NewClient(h.config.HackerOneUser, h.config.HackerOneToken)
	}
	if req.OllamaURL != "" {
		h.config.OllamaURL = req.OllamaURL
	}
	if req.OllamaModel != "" {
		h.config.OllamaModel = req.OllamaModel
		h.llmClient = llm.NewOllamaClient(h.config.OllamaURL, h.config.OllamaModel)
	}

	c.JSON(http.StatusOK, gin.H{"updated": true})
}
