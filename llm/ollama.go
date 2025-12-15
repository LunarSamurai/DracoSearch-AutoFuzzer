package llm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"autofuzzer/models"
)

type OllamaClient struct {
	baseURL    string
	model      string
	httpClient *http.Client
}

type ollamaRequest struct {
	Model  string `json:"model"`
	Prompt string `json:"prompt"`
	Stream bool   `json:"stream"`
}

type ollamaResponse struct {
	Response string `json:"response"`
	Done     bool   `json:"done"`
}

func NewOllamaClient(baseURL, model string) *OllamaClient {
	if baseURL == "" {
		baseURL = "http://localhost:11434"
	}
	if model == "" {
		model = "llama3.1"
	}

	return &OllamaClient{
		baseURL: baseURL,
		model:   model,
		httpClient: &http.Client{
			Timeout: 120 * time.Second,
		},
	}
}

func (c *OllamaClient) GenerateReport(vuln *models.Vulnerability) (string, error) {
	prompt := fmt.Sprintf(`You are a professional security researcher writing a bug bounty report. Generate a detailed vulnerability report for:

Title: %s
Type: %s
Severity: %s
Endpoint: %s
Payload: %s
Evidence: %s

Write a professional report with these sections:
1. Summary
2. Vulnerability Details
3. Steps to Reproduce
4. Impact
5. Remediation

Use markdown formatting.`, vuln.Title, vuln.Type, vuln.Severity, vuln.Endpoint, vuln.Payload, vuln.Evidence)

	return c.generate(prompt)
}

func (c *OllamaClient) GetFeedback(reportContent string) (string, error) {
	prompt := fmt.Sprintf(`You are reviewing a bug bounty report. Analyze this report and provide specific feedback to improve it:

%s

Provide 3-5 specific suggestions to improve the report quality. Focus on:
- Clarity and completeness
- Technical accuracy
- Impact description
- Proof of concept quality

Format as a JSON array with fields: section, suggestion, priority (high/medium/low)`, reportContent)

	response, err := c.generate(prompt)
	if err != nil {
		return "", err
	}

	return response, nil
}

func (c *OllamaClient) ParseFeedback(response string) ([]models.LLMFeedback, error) {
	var feedback []models.LLMFeedback
	err := json.Unmarshal([]byte(response), &feedback)
	if err != nil {
		// Return default feedback if parsing fails
		return []models.LLMFeedback{
			{Section: "Impact", Suggestion: "Add more specific business impact details", Priority: "high"},
			{Section: "PoC", Suggestion: "Include request/response examples", Priority: "medium"},
			{Section: "Remediation", Suggestion: "Add code examples for fixes", Priority: "medium"},
		}, nil
	}
	return feedback, nil
}

func (c *OllamaClient) ImproveSection(section, currentContent, instruction string) (string, error) {
	prompt := fmt.Sprintf(`Improve this section of a security report based on the instruction.

Current content:
%s

Section to improve: %s

Instruction: %s

Write an improved version of the section. Keep the same markdown format.`, currentContent, section, instruction)

	return c.generate(prompt)
}

func (c *OllamaClient) generate(prompt string) (string, error) {
	reqBody := ollamaRequest{
		Model:  c.model,
		Prompt: prompt,
		Stream: false,
	}

	jsonBody, err := json.Marshal(reqBody)
	if err != nil {
		return "", err
	}

	resp, err := c.httpClient.Post(
		c.baseURL+"/api/generate",
		"application/json",
		bytes.NewBuffer(jsonBody),
	)
	if err != nil {
		return "", fmt.Errorf("failed to connect to Ollama: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("Ollama error (%d): %s", resp.StatusCode, string(body))
	}

	var result ollamaResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", err
	}

	return result.Response, nil
}
