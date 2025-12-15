package storage

import (
	"encoding/json"
	"os"
	"sync"
	"time"

	"autofuzzer/models"
)

type Store struct {
	mu              sync.RWMutex
	dataFile        string
	Targets         map[string]*models.Target         `json:"targets"`
	Vulnerabilities map[string]*models.Vulnerability  `json:"vulnerabilities"`
	Sessions        map[string]*models.FuzzingSession `json:"sessions"`
	Reports         map[string]*models.Report         `json:"reports"`
	ScanHistory     []models.ScanMetric               `json:"scan_history"`
}

func NewStore(dataFile string) *Store {
	s := &Store{
		dataFile:        dataFile,
		Targets:         make(map[string]*models.Target),
		Vulnerabilities: make(map[string]*models.Vulnerability),
		Sessions:        make(map[string]*models.FuzzingSession),
		Reports:         make(map[string]*models.Report),
		ScanHistory:     []models.ScanMetric{},
	}
	s.Load()
	
	// Fix any sessions that were left in "running" state (from previous crash/restart)
	s.fixStaleRunningSessions()
	
	return s
}

// Fix sessions that are stuck in "running" state from previous runs
func (s *Store) fixStaleRunningSessions() {
	s.mu.Lock()
	defer s.mu.Unlock()
	
	for _, sess := range s.Sessions {
		if sess.Status == "running" {
			// Mark as cancelled since it was interrupted
			sess.Status = "cancelled"
			now := time.Now()
			sess.CompletedAt = &now
		}
	}
	
	// Save the fixed sessions
	s.saveInternal()
}

// Load data from file
func (s *Store) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	data, err := os.ReadFile(s.dataFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // Fresh start
		}
		return err
	}

	// Create a temporary struct to unmarshal into
	var loaded struct {
		Targets         map[string]*models.Target         `json:"targets"`
		Vulnerabilities map[string]*models.Vulnerability  `json:"vulnerabilities"`
		Sessions        map[string]*models.FuzzingSession `json:"sessions"`
		Reports         map[string]*models.Report         `json:"reports"`
		ScanHistory     []models.ScanMetric               `json:"scan_history"`
	}
	
	if err := json.Unmarshal(data, &loaded); err != nil {
		return err
	}
	
	// Merge loaded data into existing maps (don't overwrite with nil)
	if loaded.Targets != nil {
		s.Targets = loaded.Targets
	}
	if loaded.Vulnerabilities != nil {
		s.Vulnerabilities = loaded.Vulnerabilities
	}
	if loaded.Sessions != nil {
		s.Sessions = loaded.Sessions
	}
	if loaded.Reports != nil {
		s.Reports = loaded.Reports
	}
	if loaded.ScanHistory != nil {
		s.ScanHistory = loaded.ScanHistory
	}
	
	return nil
}

// Internal save without locking (caller must hold lock)
func (s *Store) saveInternal() error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.dataFile, data, 0644)
}

// Save data to file
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveInternal()
}

// Target operations
func (s *Store) AddTarget(t *models.Target) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Targets[t.ID] = t
	s.saveInternal()
}

func (s *Store) GetTarget(id string) *models.Target {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.Targets[id]
}

func (s *Store) GetAllTargets() []*models.Target {
	s.mu.RLock()
	defer s.mu.RUnlock()
	
	targets := make([]*models.Target, 0, len(s.Targets))
	for _, t := range s.Targets {
		targets = append(targets, t)
	}
	return targets
}

func (s *Store) DeleteTarget(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.Targets, id)
	s.saveInternal()
}

func (s *Store) ClearAllTargets() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Targets = make(map[string]*models.Target)
	s.saveInternal()
}

func (s *Store) ClearAllVulnerabilities() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Vulnerabilities = make(map[string]*models.Vulnerability)
	s.saveInternal()
}

// Vulnerability operations
func (s *Store) AddVulnerability(v *models.Vulnerability) {
	s.mu.Lock()
	defer s.mu.Unlock()
	
	// Check for duplicates based on type + endpoint
	for _, existing := range s.Vulnerabilities {
		if existing.Type == v.Type && existing.Endpoint == v.Endpoint {
			// Already have this vulnerability, skip
			return
		}
	}
	
	s.Vulnerabilities[v.ID] = v
	s.saveInternal()
}

func (s *Store) GetVulnerability(id string) *models.Vulnerability {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.Vulnerabilities[id]
}

func (s *Store) GetAllVulnerabilities() []*models.Vulnerability {
	s.mu.RLock()
	defer s.mu.RUnlock()
	
	vulns := make([]*models.Vulnerability, 0, len(s.Vulnerabilities))
	for _, v := range s.Vulnerabilities {
		vulns = append(vulns, v)
	}
	return vulns
}

func (s *Store) GetRecentVulnerabilities(limit int) []models.Vulnerability {
	s.mu.RLock()
	defer s.mu.RUnlock()
	
	vulns := make([]models.Vulnerability, 0, len(s.Vulnerabilities))
	for _, v := range s.Vulnerabilities {
		vulns = append(vulns, *v)
	}
	
	// Sort by discovery time (newest first)
	for i := 0; i < len(vulns)-1; i++ {
		for j := i + 1; j < len(vulns); j++ {
			if vulns[j].DiscoveredAt.After(vulns[i].DiscoveredAt) {
				vulns[i], vulns[j] = vulns[j], vulns[i]
			}
		}
	}
	
	if len(vulns) > limit {
		vulns = vulns[:limit]
	}
	
	return vulns
}

// Session operations
func (s *Store) AddSession(sess *models.FuzzingSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Sessions[sess.ID] = sess
	s.saveInternal()
}

func (s *Store) GetSession(id string) *models.FuzzingSession {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.Sessions[id]
}

func (s *Store) GetAllSessions() []*models.FuzzingSession {
	s.mu.RLock()
	defer s.mu.RUnlock()
	
	sessions := make([]*models.FuzzingSession, 0, len(s.Sessions))
	for _, sess := range s.Sessions {
		sessions = append(sessions, sess)
	}
	return sessions
}

func (s *Store) UpdateSession(sess *models.FuzzingSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Sessions[sess.ID] = sess
	s.saveInternal()
}

// Report operations
func (s *Store) AddReport(r *models.Report) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Reports[r.ID] = r
	s.saveInternal()
}

func (s *Store) GetReport(id string) *models.Report {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.Reports[id]
}

func (s *Store) GetAllReports() []*models.Report {
	s.mu.RLock()
	defer s.mu.RUnlock()
	
	reports := make([]*models.Report, 0, len(s.Reports))
	for _, r := range s.Reports {
		reports = append(reports, r)
	}
	return reports
}

func (s *Store) UpdateReport(r *models.Report) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Reports[r.ID] = r
	s.saveInternal()
}

func (s *Store) DeleteReport(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.Reports, id)
	s.saveInternal()
}

// Metrics
func (s *Store) GetDashboardMetrics() models.DashboardMetrics {
	s.mu.RLock()
	defer s.mu.RUnlock()

	metrics := models.DashboardMetrics{
		TotalScans:           len(s.Sessions),
		ActiveScans:          0,
		TotalVulnerabilities: len(s.Vulnerabilities),
		BySeverity:           map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
		ByType:               make(map[string]int),
		TotalTargets:         len(s.Targets),
	}

	// Count active scans
	for _, sess := range s.Sessions {
		if sess.Status == "running" {
			metrics.ActiveScans++
		}
	}

	// Count by severity
	for _, v := range s.Vulnerabilities {
		metrics.BySeverity[string(v.Severity)]++
		metrics.ByType[string(v.Type)]++
		if v.Severity == models.SeverityCritical {
			metrics.CriticalCount++
		}
	}

	// Recent findings
	metrics.RecentFindings = s.GetRecentVulnerabilities(10)

	// Scan history (last 7 days)
	metrics.ScanHistory = s.GetScanHistory(7)

	return metrics
}

func (s *Store) GetScanHistory(days int) []models.ScanMetric {
	s.mu.RLock()
	defer s.mu.RUnlock()

	dayNames := []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}
	history := make([]models.ScanMetric, days)
	
	now := time.Now()
	
	for i := 0; i < days; i++ {
		day := now.AddDate(0, 0, -(days-1-i))
		dayStart := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, day.Location())
		dayEnd := dayStart.AddDate(0, 0, 1)
		
		scans := 0
		findings := 0
		
		for _, sess := range s.Sessions {
			if sess.StartedAt.After(dayStart) && sess.StartedAt.Before(dayEnd) {
				scans++
				findings += len(sess.Findings)
			}
		}
		
		history[i] = models.ScanMetric{
			Date:     dayNames[day.Weekday()],
			Scans:    scans,
			Findings: findings,
		}
	}
	
	return history
}

// Record a scan completion
func (s *Store) RecordScan(targetID string, findingsCount int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if target, ok := s.Targets[targetID]; ok {
		now := time.Now()
		target.LastScanned = &now
		target.ScanCount++
		target.FindingCount += findingsCount
	}
	s.saveInternal()
}
