package fuzzer

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"autofuzzer/models"

	"github.com/google/uuid"
)

type Engine struct {
	client    *http.Client
	sessions  map[string]*models.FuzzingSession
	cancels   map[string]context.CancelFunc
	mu        sync.RWMutex
	resultsCh chan models.Vulnerability
}

func NewEngine() *Engine {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}

	return &Engine{
		client: &http.Client{
			Timeout:   30 * time.Second,
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		sessions:  make(map[string]*models.FuzzingSession),
		cancels:   make(map[string]context.CancelFunc),
		resultsCh: make(chan models.Vulnerability, 100),
	}
}

// addLog adds a log entry to the session in a thread-safe manner
// Limited to 1000 logs to prevent memory issues
func (e *Engine) addLog(session *models.FuzzingSession, logType, message string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	
	// Limit logs to prevent memory bloat
	if len(session.Logs) >= 1000 {
		// Remove oldest 100 logs when limit reached
		session.Logs = session.Logs[100:]
	}
	
	session.Logs = append(session.Logs, models.SessionLog{
		Timestamp: time.Now(),
		Type:      logType,
		Message:   message,
	})
}

func (e *Engine) StartSession(target *models.Target, config models.FuzzConfig) *models.FuzzingSession {
	session := &models.FuzzingSession{
		ID:         uuid.New().String(),
		TargetID:   target.ID,
		TargetName: target.Name,
		TargetURL:  target.URL,
		Status:     "running",
		Progress:   0,
		Config:     config,
		StartedAt:  time.Now(),
		Findings:   []models.Vulnerability{},
		Logs:       []models.SessionLog{},
	}

	e.mu.Lock()
	e.sessions[session.ID] = session
	e.mu.Unlock()

	// Initial startup logs
	e.addLog(session, "command", fmt.Sprintf("$ draco-fuzz --target %s --url %s", target.Name, target.URL))
	e.addLog(session, "info", "")
	e.addLog(session, "info", "  ╔══════════════════════════════════════════════════════════════╗")
	e.addLog(session, "info", "  ║           DRACO SEARCH - Security Fuzzing Engine             ║")
	e.addLog(session, "info", "  ║                      v1.0.0                                  ║")
	e.addLog(session, "info", "  ╚══════════════════════════════════════════════════════════════╝")
	e.addLog(session, "info", "")
	e.addLog(session, "success", "✓ Fuzzing engine initialized")
	e.addLog(session, "success", fmt.Sprintf("✓ Target: %s (%s)", target.Name, target.URL))
	e.addLog(session, "success", fmt.Sprintf("✓ Rate limit: %d req/s", config.RateLimit))
	e.addLog(session, "success", fmt.Sprintf("✓ Test modules: %d enabled", len(config.TestTypes)))

	go e.runFuzzing(session, target)

	return session
}

func (e *Engine) GetSession(id string) *models.FuzzingSession {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.sessions[id]
}

func (e *Engine) GetAllSessions() []*models.FuzzingSession {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var sessions []*models.FuzzingSession
	for _, s := range e.sessions {
		sessions = append(sessions, s)
	}
	return sessions
}

func (e *Engine) StopSession(id string) {
	e.mu.Lock()
	if cancel, ok := e.cancels[id]; ok {
		cancel()
	}
	if session, ok := e.sessions[id]; ok {
		session.Status = "cancelled"
	}
	e.mu.Unlock()
}

func (e *Engine) runFuzzing(session *models.FuzzingSession, target *models.Target) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	e.mu.Lock()
	e.cancels[session.ID] = cancel
	e.mu.Unlock()

	// Parse base URL
	baseURL := target.URL
	if len(target.Scope) > 0 && target.Scope[0] != "" {
		// Use first scope item if it looks like a URL
		if strings.HasPrefix(target.Scope[0], "http") {
			baseURL = target.Scope[0]
		}
	}

	// Log start of endpoint discovery
	e.addLog(session, "info", "")
	e.addLog(session, "info", "═══════════════════════════════════════════════════════════════════")
	e.addLog(session, "info", "                    PHASE 1: ENDPOINT DISCOVERY")
	e.addLog(session, "info", "═══════════════════════════════════════════════════════════════════")
	e.addLog(session, "info", "")
	e.addLog(session, "command", fmt.Sprintf("Scanning %s for endpoints...", baseURL))

	// Discover endpoints based on the target
	endpoints := e.discoverEndpoints(baseURL)
	session.TestedPaths = len(endpoints)

	// Log discovered endpoints
	for _, ep := range endpoints {
		e.addLog(session, "output", fmt.Sprintf("  → Found: %s", ep))
		time.Sleep(50 * time.Millisecond) // Small delay for visual effect
	}
	
	e.addLog(session, "success", fmt.Sprintf("✓ Discovered %d endpoints", len(endpoints)))

	totalTests := len(endpoints) * len(session.Config.TestTypes)
	if totalTests == 0 {
		totalTests = 1
	}
	session.TotalRequests = totalTests * 5 // ~5 payloads per test type
	completed := 0

	// Log start of vulnerability scanning
	e.addLog(session, "info", "")
	e.addLog(session, "info", "═══════════════════════════════════════════════════════════════════")
	e.addLog(session, "info", "                    PHASE 2: VULNERABILITY SCANNING")
	e.addLog(session, "info", "═══════════════════════════════════════════════════════════════════")
	e.addLog(session, "info", "")

	for _, endpoint := range endpoints {
		e.addLog(session, "info", fmt.Sprintf("Testing endpoint: %s", endpoint))
		
		for _, testType := range session.Config.TestTypes {
			select {
			case <-ctx.Done():
				e.addLog(session, "warning", "Scan cancelled by user")
				session.Status = "cancelled"
				return
			default:
				testTypeName := string(testType)
				e.addLog(session, "command", fmt.Sprintf("  [%s] Running %s tests...", endpoint, testTypeName))
				
				findings := e.testEndpointWithLogging(endpoint, testType, session.Config, session)
				
				e.mu.Lock()
				for _, f := range findings {
					f.TargetID = target.ID
					session.Findings = append(session.Findings, f)
				}
				completed++
				session.Progress = (completed * 100) / totalTests
				e.mu.Unlock()

				// Rate limiting
				if session.Config.RateLimit > 0 {
					time.Sleep(time.Duration(1000/session.Config.RateLimit) * time.Millisecond)
				}
			}
		}
		e.addLog(session, "info", "")
	}

	now := time.Now()
	e.mu.Lock()
	session.CompletedAt = &now
	session.Status = "completed"
	session.Progress = 100
	e.mu.Unlock()

	// Log completion
	e.addLog(session, "info", "")
	e.addLog(session, "info", "═══════════════════════════════════════════════════════════════════")
	e.addLog(session, "info", "                         SCAN COMPLETE")
	e.addLog(session, "info", "═══════════════════════════════════════════════════════════════════")
	e.addLog(session, "info", "")
	e.addLog(session, "success", fmt.Sprintf("✓ Total requests sent: %d", session.TotalRequests))
	e.addLog(session, "success", fmt.Sprintf("✓ Endpoints tested: %d", session.TestedPaths))
	e.addLog(session, "success", fmt.Sprintf("✓ Duration: %v", time.Since(session.StartedAt).Round(time.Second)))
	if len(session.Findings) > 0 {
		e.addLog(session, "error", fmt.Sprintf("✗ Vulnerabilities found: %d", len(session.Findings)))
	} else {
		e.addLog(session, "success", "✓ No vulnerabilities found")
	}
	e.addLog(session, "info", "")
}

func (e *Engine) discoverEndpoints(baseURL string) []string {
	// Parse the base URL
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return []string{baseURL}
	}

	// Make sure we have a scheme
	if parsed.Scheme == "" {
		parsed.Scheme = "http"
	}

	baseWithScheme := fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host)

	// Common vulnerable endpoint paths
	commonPaths := []string{
		"",
		"/",
		"/api",
		"/api/v1",
		"/api/login",
		"/api/search",
		"/api/users",
		"/api/users/1",
		"/api/users/2",
		"/api/fetch",
		"/api/exec",
		"/api/config",
		"/api/debug",
		"/api/admin",
		"/api/proxy",
		"/api/comment",
		"/api/auth/weak",
		"/api/token",
		"/login",
		"/auth",
		"/admin",
		"/search",
		"/user",
		"/users",
		"/profile",
		"/settings",
		"/config",
		"/debug",
		"/download",
		"/redirect",
		"/fetch",
		"/proxy",
	}

	endpoints := make([]string, 0, len(commonPaths))
	for _, path := range commonPaths {
		endpoint := baseWithScheme + path
		endpoints = append(endpoints, endpoint)
	}

	return endpoints
}

func (e *Engine) testEndpoint(endpoint string, testType models.VulnerabilityType, config models.FuzzConfig) []models.Vulnerability {
	return e.testEndpointWithLogging(endpoint, testType, config, nil)
}

func (e *Engine) testEndpointWithLogging(endpoint string, testType models.VulnerabilityType, config models.FuzzConfig, session *models.FuzzingSession) []models.Vulnerability {
	var findings []models.Vulnerability
	var payloads []string

	switch testType {
	case models.SQLInjection:
		payloads = SQLiPayloads
	case models.XSS:
		payloads = XSSPayloads
	case models.SSRF:
		payloads = SSRFPayloads
	case models.CommandInjection:
		payloads = CommandInjectionPayloads
	case models.PathTraversal:
		payloads = PathTraversalPayloads
	case models.OpenRedirect:
		payloads = OpenRedirectPayloads
	default:
		return findings
	}

	// Limit payloads to prevent too many requests
	if len(payloads) > 10 {
		payloads = payloads[:10]
	}

	for _, payload := range payloads {
		vuln := e.sendPayloadWithLogging(endpoint, payload, testType, config, session)
		if vuln != nil {
			// Check if we already found this type of vuln on this endpoint
			duplicate := false
			for _, f := range findings {
				if f.Endpoint == vuln.Endpoint && f.Type == vuln.Type {
					duplicate = true
					break
				}
			}
			if !duplicate {
				findings = append(findings, *vuln)
			}
		}
	}

	return findings
}

func (e *Engine) sendPayload(endpoint, payload string, testType models.VulnerabilityType, config models.FuzzConfig) *models.Vulnerability {
	// Determine parameter based on endpoint
	params := e.getParamsForEndpoint(endpoint)
	
	for _, param := range params {
		// Test GET request with payload in query string
		testURL := endpoint
		if strings.Contains(endpoint, "?") {
			testURL = endpoint + "&" + param + "=" + url.QueryEscape(payload)
		} else {
			testURL = endpoint + "?" + param + "=" + url.QueryEscape(payload)
		}

		req, err := http.NewRequest("GET", testURL, nil)
		if err != nil {
			continue
		}

		// Add headers
		for k, v := range config.CustomHeaders {
			req.Header.Set(k, v)
		}
		if config.AuthToken != "" {
			req.Header.Set("Authorization", "Bearer "+config.AuthToken)
		}
		req.Header.Set("User-Agent", "DracoSearch/1.0 (Security Scanner)")

		start := time.Now()
		resp, err := e.client.Do(req)
		if err != nil {
			continue
		}
		
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		
		elapsed := time.Since(start)
		bodyStr := string(body)

		// Analyze response for vulnerabilities
		if vuln := e.analyzeResponse(endpoint, payload, testType, resp, bodyStr, elapsed, param); vuln != nil {
			vuln.Request = fmt.Sprintf("GET %s", testURL)
			vuln.Response = fmt.Sprintf("Status: %d\nBody: %s", resp.StatusCode, truncate(bodyStr, 500))
			return vuln
		}

		// Also test POST for some endpoints
		if shouldTestPost(endpoint) {
			postVuln := e.testPostPayload(endpoint, param, payload, testType, config)
			if postVuln != nil {
				return postVuln
			}
		}
	}

	return nil
}

func (e *Engine) sendPayloadWithLogging(endpoint, payload string, testType models.VulnerabilityType, config models.FuzzConfig, session *models.FuzzingSession) *models.Vulnerability {
	// Determine parameter based on endpoint
	params := e.getParamsForEndpoint(endpoint)
	
	for _, param := range params {
		// Test GET request with payload in query string
		testURL := endpoint
		if strings.Contains(endpoint, "?") {
			testURL = endpoint + "&" + param + "=" + url.QueryEscape(payload)
		} else {
			testURL = endpoint + "?" + param + "=" + url.QueryEscape(payload)
		}

		// Log the request
		if session != nil {
			truncPayload := payload
			if len(truncPayload) > 80 {
				truncPayload = truncPayload[:80] + "..."
			}
			e.addLog(session, "request", fmt.Sprintf("    → GET %s", truncateURL(testURL, 100)))
			e.addLog(session, "payload", fmt.Sprintf("      Payload [%s]: %s", param, truncPayload))
		}

		req, err := http.NewRequest("GET", testURL, nil)
		if err != nil {
			if session != nil {
				e.addLog(session, "error", fmt.Sprintf("      ✗ Request failed: %v", err))
			}
			continue
		}

		// Add headers
		for k, v := range config.CustomHeaders {
			req.Header.Set(k, v)
		}
		if config.AuthToken != "" {
			req.Header.Set("Authorization", "Bearer "+config.AuthToken)
		}
		req.Header.Set("User-Agent", "DracoSearch/1.0 (Security Scanner)")

		start := time.Now()
		resp, err := e.client.Do(req)
		if err != nil {
			if session != nil {
				e.addLog(session, "error", fmt.Sprintf("      ✗ Connection error: %v", err))
			}
			continue
		}
		
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		
		elapsed := time.Since(start)
		bodyStr := string(body)

		// Log the response
		if session != nil {
			e.addLog(session, "response", fmt.Sprintf("      ← HTTP %d | %d bytes | %v", resp.StatusCode, len(body), elapsed.Round(time.Millisecond)))
		}

		// Analyze response for vulnerabilities
		if vuln := e.analyzeResponse(endpoint, payload, testType, resp, bodyStr, elapsed, param); vuln != nil {
			vuln.Request = fmt.Sprintf("GET %s", testURL)
			vuln.Response = fmt.Sprintf("Status: %d\nBody: %s", resp.StatusCode, truncate(bodyStr, 500))
			
			// Log the finding
			if session != nil {
				severity := string(vuln.Severity)
				if severity == "critical" {
					e.addLog(session, "error", fmt.Sprintf("      ██ CRITICAL ██ %s", vuln.Title))
				} else if severity == "high" {
					e.addLog(session, "warning", fmt.Sprintf("      ▓▓ HIGH ▓▓ %s", vuln.Title))
				} else if severity == "medium" {
					e.addLog(session, "warning", fmt.Sprintf("      ░░ MEDIUM ░░ %s", vuln.Title))
				} else {
					e.addLog(session, "info", fmt.Sprintf("      [%s] %s", strings.ToUpper(severity), vuln.Title))
				}
				e.addLog(session, "output", fmt.Sprintf("        Evidence: %s", truncate(vuln.Evidence, 100)))
			}
			
			return vuln
		}

		// Also test POST for some endpoints
		if shouldTestPost(endpoint) {
			if session != nil {
				e.addLog(session, "request", fmt.Sprintf("    → POST %s", truncateURL(endpoint, 100)))
				e.addLog(session, "payload", fmt.Sprintf("      Body [%s]: %s", param, truncate(payload, 80)))
			}
			
			postVuln := e.testPostPayloadWithLogging(endpoint, param, payload, testType, config, session)
			if postVuln != nil {
				return postVuln
			}
		}
	}

	return nil
}

func truncateURL(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func (e *Engine) testPostPayloadWithLogging(endpoint, param, payload string, testType models.VulnerabilityType, config models.FuzzConfig, session *models.FuzzingSession) *models.Vulnerability {
	formData := url.Values{}
	formData.Set(param, payload)

	req, err := http.NewRequest("POST", endpoint, strings.NewReader(formData.Encode()))
	if err != nil {
		return nil
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "DracoSearch/1.0 (Security Scanner)")

	for k, v := range config.CustomHeaders {
		req.Header.Set(k, v)
	}

	start := time.Now()
	resp, err := e.client.Do(req)
	if err != nil {
		if session != nil {
			e.addLog(session, "error", fmt.Sprintf("      ✗ POST failed: %v", err))
		}
		return nil
	}
	
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	
	elapsed := time.Since(start)
	bodyStr := string(body)

	if session != nil {
		e.addLog(session, "response", fmt.Sprintf("      ← HTTP %d | %d bytes | %v", resp.StatusCode, len(body), elapsed.Round(time.Millisecond)))
	}

	if vuln := e.analyzeResponse(endpoint, payload, testType, resp, bodyStr, elapsed, param); vuln != nil {
		vuln.Method = "POST"
		vuln.Request = fmt.Sprintf("POST %s\nBody: %s=%s", endpoint, param, payload)
		vuln.Response = fmt.Sprintf("Status: %d\nBody: %s", resp.StatusCode, truncate(bodyStr, 500))
		
		if session != nil {
			severity := string(vuln.Severity)
			if severity == "critical" {
				e.addLog(session, "error", fmt.Sprintf("      ██ CRITICAL ██ %s", vuln.Title))
			} else if severity == "high" {
				e.addLog(session, "warning", fmt.Sprintf("      ▓▓ HIGH ▓▓ %s", vuln.Title))
			} else {
				e.addLog(session, "warning", fmt.Sprintf("      [%s] %s", strings.ToUpper(severity), vuln.Title))
			}
		}
		
		return vuln
	}

	return nil
}

func (e *Engine) getParamsForEndpoint(endpoint string) []string {
	lowerEndpoint := strings.ToLower(endpoint)
	
	if strings.Contains(lowerEndpoint, "login") || strings.Contains(lowerEndpoint, "auth") {
		return []string{"username", "password", "user", "email"}
	}
	if strings.Contains(lowerEndpoint, "search") {
		return []string{"q", "query", "search", "term", "keyword"}
	}
	if strings.Contains(lowerEndpoint, "fetch") || strings.Contains(lowerEndpoint, "proxy") || strings.Contains(lowerEndpoint, "url") {
		return []string{"url", "target", "uri", "path", "link"}
	}
	if strings.Contains(lowerEndpoint, "exec") || strings.Contains(lowerEndpoint, "cmd") || strings.Contains(lowerEndpoint, "command") {
		return []string{"cmd", "command", "exec", "run"}
	}
	if strings.Contains(lowerEndpoint, "download") || strings.Contains(lowerEndpoint, "file") {
		return []string{"file", "path", "filename", "name", "doc"}
	}
	if strings.Contains(lowerEndpoint, "redirect") {
		return []string{"url", "next", "redirect", "return", "goto", "dest"}
	}
	if strings.Contains(lowerEndpoint, "profile") || strings.Contains(lowerEndpoint, "comment") {
		return []string{"name", "content", "text", "message", "body"}
	}
	
	// Default params
	return []string{"q", "id", "name", "value", "input", "data"}
}

func shouldTestPost(endpoint string) bool {
	lowerEndpoint := strings.ToLower(endpoint)
	return strings.Contains(lowerEndpoint, "login") ||
		strings.Contains(lowerEndpoint, "exec") ||
		strings.Contains(lowerEndpoint, "comment") ||
		strings.Contains(lowerEndpoint, "auth")
}

func (e *Engine) testPostPayload(endpoint, param, payload string, testType models.VulnerabilityType, config models.FuzzConfig) *models.Vulnerability {
	formData := url.Values{}
	formData.Set(param, payload)

	req, err := http.NewRequest("POST", endpoint, strings.NewReader(formData.Encode()))
	if err != nil {
		return nil
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "DracoSearch/1.0 (Security Scanner)")

	for k, v := range config.CustomHeaders {
		req.Header.Set(k, v)
	}

	start := time.Now()
	resp, err := e.client.Do(req)
	if err != nil {
		return nil
	}

	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	
	elapsed := time.Since(start)
	bodyStr := string(body)

	if vuln := e.analyzeResponse(endpoint, payload, testType, resp, bodyStr, elapsed, param); vuln != nil {
		vuln.Method = "POST"
		vuln.Request = fmt.Sprintf("POST %s\nBody: %s=%s", endpoint, param, payload)
		vuln.Response = fmt.Sprintf("Status: %d\nBody: %s", resp.StatusCode, truncate(bodyStr, 500))
		return vuln
	}

	return nil
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func (e *Engine) analyzeResponse(endpoint, payload string, testType models.VulnerabilityType, resp *http.Response, body string, elapsed time.Duration, param string) *models.Vulnerability {
	switch testType {
	case models.SQLInjection:
		return e.analyzeSQLi(endpoint, payload, body, elapsed, param)
	case models.XSS:
		return e.analyzeXSS(endpoint, payload, body, param)
	case models.SSRF:
		return e.analyzeSSRF(endpoint, payload, body, param)
	case models.CommandInjection:
		return e.analyzeCmdInjection(endpoint, payload, body, param)
	case models.PathTraversal:
		return e.analyzePathTraversal(endpoint, payload, body, param)
	case models.OpenRedirect:
		return e.analyzeOpenRedirect(endpoint, payload, resp, param)
	}
	return nil
}

func (e *Engine) analyzeSQLi(endpoint, payload, body string, elapsed time.Duration, param string) *models.Vulnerability {
	// SQL error patterns
	sqlErrors := []string{
		"SQL syntax",
		"mysql_fetch",
		"ORA-",
		"PostgreSQL",
		"SQLite",
		"SQLSTATE",
		"Microsoft SQL",
		"Unclosed quotation",
		"syntax error",
		"Database error",
		"SQL Error",
		"SQL error",
		"mysql_",
		"sqlite3",
		"pg_query",
		"odbc_",
		"Warning: mysql",
		"Warning: pg_",
		"Warning: sqlite",
	}

	bodyLower := strings.ToLower(body)
	for _, errPattern := range sqlErrors {
		if strings.Contains(body, errPattern) || strings.Contains(bodyLower, strings.ToLower(errPattern)) {
			return &models.Vulnerability{
				ID:           uuid.New().String(),
				Type:         models.SQLInjection,
				Severity:     models.SeverityCritical,
				Title:        "SQL Injection Detected",
				Description:  fmt.Sprintf("SQL injection vulnerability found at %s via parameter '%s'. The application is executing unsanitized user input in SQL queries.", endpoint, param),
				Endpoint:     endpoint,
				Method:       "GET",
				Payload:      payload,
				Evidence:     fmt.Sprintf("SQL error pattern found in response: %s", errPattern),
				Impact:       "An attacker could read, modify, or delete database contents. This could lead to complete database compromise, authentication bypass, and data theft.",
				Remediation:  "Use parameterized queries or prepared statements. Never concatenate user input directly into SQL queries.",
				DiscoveredAt: time.Now(),
				Status:       "new",
				CVSS:         9.8,
			}
		}
	}

	// Time-based detection
	if strings.Contains(payload, "SLEEP") || strings.Contains(payload, "WAITFOR") || strings.Contains(payload, "pg_sleep") {
		if elapsed > 4*time.Second {
			return &models.Vulnerability{
				ID:           uuid.New().String(),
				Type:         models.SQLInjection,
				Severity:     models.SeverityCritical,
				Title:        "Time-based Blind SQL Injection",
				Description:  fmt.Sprintf("Time-based blind SQL injection detected at %s via parameter '%s'", endpoint, param),
				Endpoint:     endpoint,
				Method:       "GET",
				Payload:      payload,
				Evidence:     fmt.Sprintf("Response delayed by %v, indicating SQL SLEEP command executed", elapsed),
				Impact:       "Attacker could extract database contents via time-based techniques",
				Remediation:  "Use parameterized queries",
				DiscoveredAt: time.Now(),
				Status:       "new",
				CVSS:         9.8,
			}
		}
	}

	// Boolean-based detection (login bypass)
	if strings.Contains(bodyLower, "success") || strings.Contains(bodyLower, "welcome") || strings.Contains(bodyLower, "authenticated") {
		if strings.Contains(payload, "' OR '") || strings.Contains(payload, "1=1") || strings.Contains(payload, "admin'--") {
			return &models.Vulnerability{
				ID:           uuid.New().String(),
				Type:         models.SQLInjection,
				Severity:     models.SeverityCritical,
				Title:        "Authentication Bypass via SQL Injection",
				Description:  fmt.Sprintf("Authentication can be bypassed using SQL injection at %s", endpoint),
				Endpoint:     endpoint,
				Method:       "GET",
				Payload:      payload,
				Evidence:     "Login succeeded with SQL injection payload",
				Impact:       "Complete authentication bypass - attacker can log in as any user",
				Remediation:  "Use parameterized queries for authentication",
				DiscoveredAt: time.Now(),
				Status:       "new",
				CVSS:         10.0,
			}
		}
	}

	return nil
}

func (e *Engine) analyzeXSS(endpoint, payload, body string, param string) *models.Vulnerability {
	// Check if our XSS payload appears in the response (reflected)
	dangerousPatterns := []string{
		"<script>alert",
		"<script>",
		"onerror=",
		"onload=",
		"onfocus=",
		"onclick=",
		"<img src=x",
		"<svg ",
		"javascript:",
	}

	bodyLower := strings.ToLower(body)
	payloadLower := strings.ToLower(payload)
	
	// Check if this is an XSS payload and it's reflected in response
	for _, pattern := range dangerousPatterns {
		if strings.Contains(payloadLower, pattern) && strings.Contains(bodyLower, pattern) {
			return &models.Vulnerability{
				ID:           uuid.New().String(),
				Type:         models.XSS,
				Severity:     models.SeverityHigh,
				Title:        "Reflected XSS Detected",
				Description:  fmt.Sprintf("Cross-site scripting vulnerability at %s via parameter '%s'. User input is reflected in the response without proper encoding.", endpoint, param),
				Endpoint:     endpoint,
				Method:       "GET",
				Payload:      payload,
				Evidence:     fmt.Sprintf("Dangerous pattern reflected in response: %s", pattern),
				Impact:       "Attacker could execute JavaScript in victim's browser, steal session cookies, or perform actions on behalf of the user.",
				Remediation:  "Implement proper output encoding (HTML entity encoding) and Content Security Policy headers.",
				DiscoveredAt: time.Now(),
				Status:       "new",
				CVSS:         6.1,
			}
		}
	}

	return nil
}

func (e *Engine) analyzeSSRF(endpoint, payload, body string, param string) *models.Vulnerability {
	// Check for internal service responses
	internalIndicators := []string{
		"root:x:0:0",
		"ami-id",
		"instance-id",
		"local-hostname",
		"meta-data",
		"169.254.169.254",
		"10.0.",
		"192.168.",
		"172.16.",
	}

	bodyLower := strings.ToLower(body)
	for _, indicator := range internalIndicators {
		if strings.Contains(bodyLower, strings.ToLower(indicator)) {
			return &models.Vulnerability{
				ID:           uuid.New().String(),
				Type:         models.SSRF,
				Severity:     models.SeverityCritical,
				Title:        "Server-Side Request Forgery (SSRF)",
				Description:  fmt.Sprintf("SSRF vulnerability detected at %s via parameter '%s'. The server can be tricked into making requests to internal services.", endpoint, param),
				Endpoint:     endpoint,
				Method:       "GET",
				Payload:      payload,
				Evidence:     fmt.Sprintf("Internal data indicator found in response: %s", indicator),
				Impact:       "Attacker could access internal services, cloud metadata endpoints (AWS/GCP/Azure), and potentially pivot to internal networks.",
				Remediation:  "Validate and whitelist allowed URLs, block requests to internal IP ranges and metadata endpoints.",
				DiscoveredAt: time.Now(),
				Status:       "new",
				CVSS:         9.1,
			}
		}
	}

	// Check if the server made a request and returned content (for fetch/proxy endpoints)
	lowerEndpoint := strings.ToLower(endpoint)
	if (strings.Contains(lowerEndpoint, "fetch") || strings.Contains(lowerEndpoint, "proxy")) &&
	   (strings.Contains(payload, "http://") || strings.Contains(payload, "file://")) &&
	   len(body) > 50 {
		return &models.Vulnerability{
			ID:           uuid.New().String(),
			Type:         models.SSRF,
			Severity:     models.SeverityHigh,
			Title:        "Server-Side Request Forgery (SSRF)",
			Description:  fmt.Sprintf("SSRF vulnerability detected at %s via parameter '%s'. The server made a request to the provided URL.", endpoint, param),
			Endpoint:     endpoint,
			Method:       "GET",
			Payload:      payload,
			Evidence:     "Server successfully fetched content from user-provided URL",
			Impact:       "Attacker could access internal services or make requests on behalf of the server.",
			Remediation:  "Validate and whitelist allowed URLs.",
			DiscoveredAt: time.Now(),
			Status:       "new",
			CVSS:         7.5,
		}
	}

	return nil
}

func (e *Engine) analyzeCmdInjection(endpoint, payload, body string, param string) *models.Vulnerability {
	// Check for command output indicators
	cmdIndicators := []string{
		"uid=",
		"gid=",
		"root:",
		"/bin/bash",
		"/bin/sh",
		"total ",
		"drwx",
		"-rw-",
		"-rwx",
		"Linux ",
		"Darwin ",
		"Windows",
		"Directory of",
		"Volume Serial",
		"www-data",
		"nobody",
	}

	for _, indicator := range cmdIndicators {
		if strings.Contains(body, indicator) {
			return &models.Vulnerability{
				ID:           uuid.New().String(),
				Type:         models.CommandInjection,
				Severity:     models.SeverityCritical,
				Title:        "Command Injection Detected",
				Description:  fmt.Sprintf("OS command injection vulnerability at %s via parameter '%s'. User input is executed as system commands.", endpoint, param),
				Endpoint:     endpoint,
				Method:       "GET",
				Payload:      payload,
				Evidence:     fmt.Sprintf("Command output indicator found: %s", indicator),
				Impact:       "Complete server compromise. Attacker can execute arbitrary commands, read/write files, and potentially pivot to other systems.",
				Remediation:  "Never pass user input to system commands. Use safe APIs and input validation.",
				DiscoveredAt: time.Now(),
				Status:       "new",
				CVSS:         10.0,
			}
		}
	}

	return nil
}

func (e *Engine) analyzePathTraversal(endpoint, payload, body string, param string) *models.Vulnerability {
	// Check for file content indicators
	fileIndicators := []string{
		"root:x:",
		"root:*:",
		"[boot loader]",
		"[extensions]",
		"<?php",
		"#!/bin/",
		"#!/usr/bin",
		"# /etc/",
		"daemon:",
		"nobody:",
		"[fonts]",
		"; for 16-bit",
	}

	for _, indicator := range fileIndicators {
		if strings.Contains(body, indicator) {
			return &models.Vulnerability{
				ID:           uuid.New().String(),
				Type:         models.PathTraversal,
				Severity:     models.SeverityHigh,
				Title:        "Path Traversal / Local File Inclusion",
				Description:  fmt.Sprintf("Path traversal vulnerability at %s via parameter '%s'. Attacker can read arbitrary files from the server.", endpoint, param),
				Endpoint:     endpoint,
				Method:       "GET",
				Payload:      payload,
				Evidence:     fmt.Sprintf("File content indicator found: %s", indicator),
				Impact:       "Attacker can read sensitive configuration files, source code, and credentials from the server.",
				Remediation:  "Validate file paths, use allowlists, and implement proper access controls.",
				DiscoveredAt: time.Now(),
				Status:       "new",
				CVSS:         7.5,
			}
		}
	}

	return nil
}

func (e *Engine) analyzeOpenRedirect(endpoint, payload string, resp *http.Response, param string) *models.Vulnerability {
	location := resp.Header.Get("Location")
	
	// Check if redirecting to our payload URL
	if location != "" {
		if strings.Contains(location, "evil.com") || 
		   strings.Contains(location, "attacker.com") || 
		   strings.HasPrefix(location, "//") ||
		   strings.HasPrefix(location, "http://evil") ||
		   strings.HasPrefix(location, "https://evil") {
			return &models.Vulnerability{
				ID:           uuid.New().String(),
				Type:         models.OpenRedirect,
				Severity:     models.SeverityMedium,
				Title:        "Open Redirect Vulnerability",
				Description:  fmt.Sprintf("Open redirect detected at %s via parameter '%s'. Users can be redirected to malicious sites.", endpoint, param),
				Endpoint:     endpoint,
				Method:       "GET",
				Payload:      payload,
				Evidence:     fmt.Sprintf("Redirect to external URL: %s", location),
				Impact:       "Attacker can redirect users to phishing sites or malware distribution pages using trusted domain.",
				Remediation:  "Validate redirect URLs against a whitelist of allowed domains.",
				DiscoveredAt: time.Now(),
				Status:       "new",
				CVSS:         4.7,
			}
		}
	}

	return nil
}
