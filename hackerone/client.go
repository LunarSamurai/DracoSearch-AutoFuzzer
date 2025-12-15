package hackerone

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"autofuzzer/models"

	"github.com/google/uuid"
)

type Client struct {
	username   string
	apiToken   string
	httpClient *http.Client
	baseURL    string
	ollamaURL  string
	ollamaModel string
}

// HackerOne API response structures
type H1ProgramsResponse struct {
	Data  []H1Program `json:"data"`
	Links H1Links     `json:"links"`
}

type H1Program struct {
	ID         string           `json:"id"`
	Type       string           `json:"type"`
	Attributes H1ProgramAttrs   `json:"attributes"`
}

type H1ProgramAttrs struct {
	Handle                  string    `json:"handle"`
	Name                    string    `json:"name"`
	Currency                string    `json:"currency"`
	SubmissionState         string    `json:"submission_state"`
	TriageActive            bool      `json:"triage_active"`
	State                   string    `json:"state"`
	StartedAcceptingAt      string    `json:"started_accepting_at"`
	OffersBounties          bool      `json:"offers_bounties"`
	OffersSwag              bool      `json:"offers_swag"`
	ResponseEfficiencyPct   float64   `json:"response_efficiency_percentage"`
	PolicyURL               string    `json:"policy_url"`
}

type H1Links struct {
	Self string `json:"self"`
	Next string `json:"next"`
	Prev string `json:"prev"`
}

// Scope structures
type H1ScopeResponse struct {
	Data []H1Scope `json:"data"`
}

type H1Scope struct {
	ID         string        `json:"id"`
	Type       string        `json:"type"`
	Attributes H1ScopeAttrs  `json:"attributes"`
}

type H1ScopeAttrs struct {
	AssetType             string `json:"asset_type"`
	AssetIdentifier       string `json:"asset_identifier"`
	EligibleForBounty     bool   `json:"eligible_for_bounty"`
	EligibleForSubmission bool   `json:"eligible_for_submission"`
	Instruction           string `json:"instruction"`
}

// Policy response
type H1PolicyResponse struct {
	Data H1Policy `json:"data"`
}

type H1Policy struct {
	ID         string          `json:"id"`
	Type       string          `json:"type"`
	Attributes H1PolicyAttrs   `json:"attributes"`
}

type H1PolicyAttrs struct {
	Policy string `json:"policy"`
}

// Parsed policy from AI
type ParsedPolicy struct {
	AllowsAutomatedScanning bool     `json:"allows_automated_scanning"`
	RateLimit               string   `json:"rate_limit"`
	InScopeAssets           []string `json:"in_scope_assets"`
	OutOfScopeAssets        []string `json:"out_of_scope_assets"`
	AllowedTestTypes        []string `json:"allowed_test_types"`
	ProhibitedActions       []string `json:"prohibited_actions"`
	SafeHarborDetails       string   `json:"safe_harbor_details"`
	SpecialInstructions     string   `json:"special_instructions"`
	RiskLevel               string   `json:"risk_level"` // safe, caution, risky
}

func NewClient(username, apiToken string) *Client {
	return &Client{
		username:    username,
		apiToken:    apiToken,
		baseURL:     "https://api.hackerone.com/v1",
		httpClient:  &http.Client{Timeout: 30 * time.Second},
		ollamaURL:   "http://localhost:11434",
		ollamaModel: "llama3.1",
	}
}

func (c *Client) SetOllama(url, model string) {
	c.ollamaURL = url
	c.ollamaModel = model
}

// GetPrograms fetches bug bounty programs with policy analysis
func (c *Client) GetPrograms() ([]models.Target, error) {
	if c.username == "" || c.apiToken == "" {
		return nil, fmt.Errorf("HackerOne credentials not configured")
	}

	req, err := http.NewRequest("GET", c.baseURL+"/hackers/programs", nil)
	if err != nil {
		return nil, err
	}

	req.SetBasicAuth(c.username, c.apiToken)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to HackerOne API: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode == 401 {
		return nil, fmt.Errorf("HackerOne authentication failed - check your username and API token")
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HackerOne API error (status %d): %s", resp.StatusCode, string(body))
	}

	var h1Response H1ProgramsResponse
	if err := json.Unmarshal(body, &h1Response); err != nil {
		return nil, fmt.Errorf("failed to parse HackerOne response: %w", err)
	}

	var targets []models.Target
	for _, prog := range h1Response.Data {
		if prog.Attributes.SubmissionState != "open" {
			continue
		}

		target := models.Target{
			ID:           uuid.New().String(),
			Name:         prog.Attributes.Name,
			Program:      prog.Attributes.Handle,
			URL:          fmt.Sprintf("https://hackerone.com/%s", prog.Attributes.Handle),
			Status:       "active",
			Source:       "hackerone",
			H1ProgramID:  prog.ID,
			OffersBounty: prog.Attributes.OffersBounties,
			CreatedAt:    time.Now(),
		}

		// Fetch scope for this program
		scope, err := c.GetProgramScope(prog.Attributes.Handle)
		if err == nil {
			target.Scope = scope
		}

		// Fetch and analyze policy
		policy, err := c.GetProgramPolicy(prog.Attributes.Handle)
		if err == nil && policy != "" {
			parsedPolicy := c.AnalyzePolicyWithAI(policy, prog.Attributes.Name)
			target.PolicyAnalysis = parsedPolicy
			target.AllowsAutomatedScanning = parsedPolicy.AllowsAutomatedScanning
			target.RiskLevel = parsedPolicy.RiskLevel
		}

		targets = append(targets, target)
	}

	return targets, nil
}

// GetProgramPolicy fetches the policy text for a program
func (c *Client) GetProgramPolicy(handle string) (string, error) {
	url := fmt.Sprintf("%s/hackers/programs/%s", c.baseURL, handle)
	
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", err
	}

	req.SetBasicAuth(c.username, c.apiToken)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("failed to fetch policy: status %d", resp.StatusCode)
	}

	var policyResp struct {
		Data struct {
			Attributes struct {
				Policy string `json:"policy"`
			} `json:"attributes"`
		} `json:"data"`
	}
	
	if err := json.NewDecoder(resp.Body).Decode(&policyResp); err != nil {
		return "", err
	}

	return policyResp.Data.Attributes.Policy, nil
}

// GetProgramScope fetches the in-scope assets for a program
func (c *Client) GetProgramScope(handle string) ([]string, error) {
	url := fmt.Sprintf("%s/hackers/programs/%s/structured_scopes", c.baseURL, handle)
	
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}

	req.SetBasicAuth(c.username, c.apiToken)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to fetch scope: status %d", resp.StatusCode)
	}

	var scopeResp H1ScopeResponse
	if err := json.NewDecoder(resp.Body).Decode(&scopeResp); err != nil {
		return nil, err
	}

	var scopes []string
	for _, s := range scopeResp.Data {
		if s.Attributes.EligibleForSubmission && 
		   (s.Attributes.AssetType == "URL" || s.Attributes.AssetType == "WILDCARD" || s.Attributes.AssetType == "DOMAIN") {
			scopes = append(scopes, s.Attributes.AssetIdentifier)
		}
	}

	return scopes, nil
}

// AnalyzePolicyWithAI uses Ollama to parse and understand the program policy
func (c *Client) AnalyzePolicyWithAI(policyText, programName string) *models.ParsedPolicy {
	prompt := fmt.Sprintf(`You are a security researcher assistant. Analyze this HackerOne bug bounty program policy and extract key information.

Program: %s

Policy:
%s

Respond with ONLY a valid JSON object (no markdown, no explanation) with these fields:
{
  "allows_automated_scanning": true/false,
  "rate_limit": "description of any rate limits mentioned, or 'not specified'",
  "in_scope_assets": ["list", "of", "in-scope", "domains/assets"],
  "out_of_scope_assets": ["list", "of", "out-of-scope", "items"],
  "allowed_test_types": ["sql injection", "xss", etc that are allowed],
  "prohibited_actions": ["list of things you cannot do"],
  "safe_harbor_details": "brief summary of safe harbor/legal protection",
  "special_instructions": "any special testing instructions",
  "risk_level": "safe" or "caution" or "risky"
}

Risk levels:
- "safe" = explicitly allows automated scanning, clear scope, good safe harbor
- "caution" = some restrictions, read carefully before testing
- "risky" = prohibits automated tools, very restrictive, or unclear rules`, programName, policyText)

	// Call Ollama
	reqBody := map[string]interface{}{
		"model":  c.ollamaModel,
		"prompt": prompt,
		"stream": false,
	}

	jsonBody, err := json.Marshal(reqBody)
	if err != nil {
		return c.defaultPolicy()
	}

	resp, err := c.httpClient.Post(
		c.ollamaURL+"/api/generate",
		"application/json",
		bytes.NewBuffer(jsonBody),
	)
	if err != nil {
		return c.defaultPolicy()
	}
	defer resp.Body.Close()

	var ollamaResp struct {
		Response string `json:"response"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&ollamaResp); err != nil {
		return c.defaultPolicy()
	}

	// Parse the AI response as JSON
	var parsed models.ParsedPolicy
	if err := json.Unmarshal([]byte(ollamaResp.Response), &parsed); err != nil {
		// Try to clean up the response (remove markdown code blocks if present)
		cleaned := ollamaResp.Response
		if len(cleaned) > 0 {
			// Remove ```json and ``` if present
			if idx := len("```json"); len(cleaned) > idx && cleaned[:idx] == "```json" {
				cleaned = cleaned[idx:]
			}
			if idx := len(cleaned) - 3; idx > 0 && cleaned[idx:] == "```" {
				cleaned = cleaned[:idx]
			}
		}
		if err := json.Unmarshal([]byte(cleaned), &parsed); err != nil {
			return c.defaultPolicy()
		}
	}

	return &parsed
}

func (c *Client) defaultPolicy() *models.ParsedPolicy {
	return &models.ParsedPolicy{
		AllowsAutomatedScanning: false,
		RateLimit:               "unknown - check policy manually",
		RiskLevel:               "caution",
		SpecialInstructions:     "Could not analyze policy automatically. Please review manually before testing.",
	}
}

// SearchPublicPrograms searches for public bug bounty programs (no auth needed)
func (c *Client) SearchPublicPrograms() ([]models.Target, error) {
	req, err := http.NewRequest("GET", "https://api.hackerone.com/v1/hackers/programs?filter[submission_state][]=open&page[size]=100", nil)
	if err != nil {
		return nil, err
	}

	if c.username != "" && c.apiToken != "" {
		req.SetBasicAuth(c.username, c.apiToken)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API error (%d): %s", resp.StatusCode, string(body))
	}

	var h1Response H1ProgramsResponse
	if err := json.NewDecoder(resp.Body).Decode(&h1Response); err != nil {
		return nil, err
	}

	var targets []models.Target
	for _, prog := range h1Response.Data {
		target := models.Target{
			ID:           uuid.New().String(),
			Name:         prog.Attributes.Name,
			Program:      prog.Attributes.Handle,
			URL:          fmt.Sprintf("https://hackerone.com/%s", prog.Attributes.Handle),
			Status:       "active",
			Source:       "hackerone",
			H1ProgramID:  prog.ID,
			OffersBounty: prog.Attributes.OffersBounties,
			CreatedAt:    time.Now(),
		}
		targets = append(targets, target)
	}

	return targets, nil
}

// SubmitReport submits a vulnerability report to HackerOne
func (c *Client) SubmitReport(programHandle string, report *models.Report) error {
	return fmt.Errorf("report submission not yet implemented - use HackerOne web interface")
}
