package models

import (
	"time"
)

// Vulnerability types based on OWASP Top 10 2021
type VulnerabilityType string

const (
	SQLInjection          VulnerabilityType = "A03:2021-Injection-SQLi"
	BrokenAuth            VulnerabilityType = "A07:2021-Auth-Failures"
	SensitiveDataExposure VulnerabilityType = "A02:2021-Crypto-Failures"
	XXE                   VulnerabilityType = "A05:2021-Security-Misconfig-XXE"
	BrokenAccessControl   VulnerabilityType = "A01:2021-Broken-Access-Control"
	SecurityMisconfig     VulnerabilityType = "A05:2021-Security-Misconfig"
	XSS                   VulnerabilityType = "A03:2021-Injection-XSS"
	InsecureDeserial      VulnerabilityType = "A08:2021-Software-Data-Integrity"
	VulnComponents        VulnerabilityType = "A06:2021-Vuln-Outdated-Components"
	InsufficientLogging   VulnerabilityType = "A09:2021-Security-Logging-Failures"
	SSRF                  VulnerabilityType = "A10:2021-SSRF"
	CommandInjection      VulnerabilityType = "A03:2021-Injection-Cmd"
	PathTraversal         VulnerabilityType = "A01:2021-Path-Traversal"
	OpenRedirect          VulnerabilityType = "A01:2021-Open-Redirect"
)

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

type Target struct {
	ID                      string         `json:"id"`
	Name                    string         `json:"name"`
	URL                     string         `json:"url"`
	Program                 string         `json:"program"`
	Scope                   []string       `json:"scope"`
	Status                  string         `json:"status"`
	Source                  string         `json:"source"` // manual, hackerone
	H1ProgramID             string         `json:"h1_program_id,omitempty"`
	OffersBounty            bool           `json:"offers_bounty"`
	CreatedAt               time.Time      `json:"created_at"`
	LastScanned             *time.Time     `json:"last_scanned,omitempty"`
	ScanCount               int            `json:"scan_count"`
	FindingCount            int            `json:"finding_count"`
	// Policy analysis from AI
	PolicyAnalysis          *ParsedPolicy  `json:"policy_analysis,omitempty"`
	AllowsAutomatedScanning bool           `json:"allows_automated_scanning"`
	RiskLevel               string         `json:"risk_level"` // safe, caution, risky
}

// ParsedPolicy contains AI-analyzed policy information
type ParsedPolicy struct {
	AllowsAutomatedScanning bool     `json:"allows_automated_scanning"`
	RateLimit               string   `json:"rate_limit"`
	InScopeAssets           []string `json:"in_scope_assets"`
	OutOfScopeAssets        []string `json:"out_of_scope_assets"`
	AllowedTestTypes        []string `json:"allowed_test_types"`
	ProhibitedActions       []string `json:"prohibited_actions"`
	SafeHarborDetails       string   `json:"safe_harbor_details"`
	SpecialInstructions     string   `json:"special_instructions"`
	RiskLevel               string   `json:"risk_level"`
}

type Vulnerability struct {
	ID           string            `json:"id"`
	TargetID     string            `json:"target_id"`
	Type         VulnerabilityType `json:"type"`
	Severity     Severity          `json:"severity"`
	Title        string            `json:"title"`
	Description  string            `json:"description"`
	Endpoint     string            `json:"endpoint"`
	Method       string            `json:"method"`
	Payload      string            `json:"payload"`
	Evidence     string            `json:"evidence"`
	Impact       string            `json:"impact"`
	Remediation  string            `json:"remediation"`
	DiscoveredAt time.Time         `json:"discovered_at"`
	Status       string            `json:"status"` // new, confirmed, triaged, resolved, duplicate
	CVSS         float64           `json:"cvss,omitempty"`
	CVE          string            `json:"cve,omitempty"`
	Request      string            `json:"request,omitempty"`
	Response     string            `json:"response,omitempty"`
}

type FuzzConfig struct {
	TestTypes     []VulnerabilityType   `json:"test_types"`
	RateLimit     int                   `json:"rate_limit"`
	Timeout       int                   `json:"timeout"`
	MaxDepth      int                   `json:"max_depth"`
	AuthToken     string                `json:"auth_token,omitempty"`
	CustomHeaders map[string]string     `json:"custom_headers,omitempty"`
	ExcludePaths  []string              `json:"exclude_paths,omitempty"`
}

type FuzzingSession struct {
	ID            string          `json:"id"`
	TargetID      string          `json:"target_id"`
	TargetName    string          `json:"target_name"`
	TargetURL     string          `json:"target_url"`
	Status        string          `json:"status"` // pending, running, completed, cancelled, failed
	Progress      int             `json:"progress"`
	Config        FuzzConfig      `json:"config"`
	StartedAt     time.Time       `json:"started_at"`
	CompletedAt   *time.Time      `json:"completed_at,omitempty"`
	Findings      []Vulnerability `json:"findings"`
	TotalRequests int             `json:"total_requests"`
	TestedPaths   int             `json:"tested_paths"`
	ErrorCount    int             `json:"error_count"`
	Logs          []SessionLog    `json:"logs"`
}

type SessionLog struct {
	Timestamp time.Time `json:"timestamp"`
	Type      string    `json:"type"` // info, success, error, warning, request, response, payload, command
	Message   string    `json:"message"`
}

type Report struct {
	ID              string    `json:"id"`
	VulnerabilityID string    `json:"vulnerability_id"`
	TargetID        string    `json:"target_id"`
	Title           string    `json:"title"`
	Content         string    `json:"content"`
	LLMGenerated    string    `json:"llm_generated"`
	UserEdited      string    `json:"user_edited"`
	Status          string    `json:"status"` // draft, ready, submitted
	Feedback        string    `json:"feedback,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type DashboardMetrics struct {
	TotalScans           int                 `json:"total_scans"`
	ActiveScans          int                 `json:"active_scans"`
	TotalVulnerabilities int                 `json:"total_vulnerabilities"`
	BySeverity           map[string]int      `json:"by_severity"`
	ByType               map[string]int      `json:"by_type"`
	RecentFindings       []Vulnerability     `json:"recent_findings"`
	ScanHistory          []ScanMetric        `json:"scan_history"`
	TotalTargets         int                 `json:"total_targets"`
	CriticalCount        int                 `json:"critical_count"`
}

type ScanMetric struct {
	Date     string `json:"date"`
	Scans    int    `json:"scans"`
	Findings int    `json:"findings"`
}

type LLMFeedback struct {
	Section    string `json:"section"`
	Suggestion string `json:"suggestion"`
	Priority   string `json:"priority"`
}

type LLMResponse struct {
	Content  string        `json:"content"`
	Feedback []LLMFeedback `json:"feedback,omitempty"`
}
