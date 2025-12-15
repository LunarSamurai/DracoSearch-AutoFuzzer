package owasp

import (
	"autofuzzer/models"
)

type OWASPTester struct {
	tests map[string]bool
}

func NewOWASPTester() *OWASPTester {
	return &OWASPTester{
		tests: map[string]bool{
			"A01": true,  // Broken Access Control
			"A02": true,  // Cryptographic Failures
			"A03": true,  // Injection
			"A04": false, // Insecure Design
			"A05": true,  // Security Misconfiguration
			"A06": true,  // Vulnerable Components
			"A07": true,  // Auth Failures
			"A08": false, // Data Integrity Failures
			"A09": false, // Logging Failures
			"A10": true,  // SSRF
		},
	}
}

func (t *OWASPTester) GetEnabledTests() []models.VulnerabilityType {
	var tests []models.VulnerabilityType

	if t.tests["A01"] {
		tests = append(tests, models.BrokenAccessControl)
		tests = append(tests, models.PathTraversal)
		tests = append(tests, models.OpenRedirect)
	}
	if t.tests["A02"] {
		tests = append(tests, models.SensitiveDataExposure)
	}
	if t.tests["A03"] {
		tests = append(tests, models.SQLInjection)
		tests = append(tests, models.XSS)
		tests = append(tests, models.CommandInjection)
	}
	if t.tests["A05"] {
		tests = append(tests, models.SecurityMisconfig)
		tests = append(tests, models.XXE)
	}
	if t.tests["A06"] {
		tests = append(tests, models.VulnComponents)
	}
	if t.tests["A07"] {
		tests = append(tests, models.BrokenAuth)
	}
	if t.tests["A08"] {
		tests = append(tests, models.InsecureDeserial)
	}
	if t.tests["A09"] {
		tests = append(tests, models.InsufficientLogging)
	}
	if t.tests["A10"] {
		tests = append(tests, models.SSRF)
	}

	return tests
}

func (t *OWASPTester) EnableTest(id string) {
	t.tests[id] = true
}

func (t *OWASPTester) DisableTest(id string) {
	t.tests[id] = false
}

func (t *OWASPTester) IsEnabled(id string) bool {
	return t.tests[id]
}
