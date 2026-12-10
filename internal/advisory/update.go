package advisory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const nvdEndpoint = "https://services.nvd.nist.gov/rest/json/cves/2.0"

type DiscoveredRecord struct {
	CVSS      *CVSSRating `json:"cvss,omitempty"`
	ID        string      `json:"id"`
	Summary   string      `json:"summary"`
	Published string      `json:"published"`
	Modified  string      `json:"last_modified"`
	Status    string      `json:"status"`
	// AffectedRanges are vulnerable php:php CPE ranges from NVD. Empty means
	// NVD gave no usable range and the CVE stays "review only".
	AffectedRanges []VersionRange `json:"affected_ranges,omitempty"`
}

// NVD timestamps are UTC; accept both explicit RFC3339 and the NVD local-looking format.
func advisoryTimestamp(value string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return t, nil
	}
	return time.Parse("2006-01-02T15:04:05", value)
}

func validateDiscovered(db Database) error {
	if db.LastSuccessfulRefresh != "" {
		if _, err := time.Parse(time.RFC3339, db.LastSuccessfulRefresh); err != nil {
			return err
		}
	}
	for id, rating := range db.PublishedCVSS {
		if !cveRE.MatchString(id) || rating.Source != "https://nvd.nist.gov/vuln/detail/"+id ||
			rating.Score < 0 || rating.Score > 10 || (rating.Version != "3.1" && rating.Version != "4.0") ||
			!strings.HasPrefix(rating.Vector, "CVSS:"+rating.Version+"/") {
			return fmt.Errorf("invalid published CVSS for %s", id)
		}
	}
	seen := map[string]bool{}
	for _, a := range db.Advisories {
		seen[a.ID] = true
	}
	for _, a := range db.Discovered {
		if !cveRE.MatchString(a.ID) || seen[a.ID] || a.Summary == "" || a.Status == "" || a.Modified == "" || a.Published == "" {
			return fmt.Errorf("invalid or duplicate discovered CVE %q", a.ID)
		}
		published, pe := advisoryTimestamp(a.Published)
		modified, me := advisoryTimestamp(a.Modified)
		if pe != nil || me != nil || modified.Before(published) {
			return fmt.Errorf("invalid discovered CVE chronology %q", a.ID)
		}
		seen[a.ID] = true
	}
	return nil
}

type nvdCVSSMetric struct {
	Type string `json:"type"`
	CVSS struct {
		Version string  `json:"version"`
		Vector  string  `json:"vectorString"`
		Score   float64 `json:"baseScore"`
	} `json:"cvssData"`
}

func nvdPublishedRating(id string, v40, v31 []nvdCVSSMetric) *CVSSRating {
	for _, family := range []struct {
		version string
		items   []nvdCVSSMetric
	}{{"4.0", v40}, {"3.1", v31}} {
		for _, metric := range family.items {
			if metric.Type != "Primary" {
				continue
			}
			if rating := validatedNVDRating(id, family.version, metric); rating != nil {
				return rating
			}
		}
		for _, metric := range family.items {
			if rating := validatedNVDRating(id, family.version, metric); rating != nil {
				return rating
			}
		}
	}
	return nil
}
func validatedNVDRating(id, version string, metric nvdCVSSMetric) *CVSSRating {
	if metric.CVSS.Version != version || metric.CVSS.Score < 0 || metric.CVSS.Score > 10 {
		return nil
	}
	if !strings.HasPrefix(metric.CVSS.Vector, "CVSS:"+version+"/") {
		return nil
	}
	return &CVSSRating{Version: version, Vector: metric.CVSS.Vector, Score: metric.CVSS.Score, Source: "https://nvd.nist.gov/vuln/detail/" + id}
}

type nvdPage struct {
	Total           int `json:"totalResults"`
	Start           int `json:"startIndex"`
	Size            int `json:"resultsPerPage"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Published    string `json:"published"`
			Modified     string `json:"lastModified"`
			Status       string `json:"vulnStatus"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				V40 []nvdCVSSMetric `json:"cvssMetricV40"`
				V31 []nvdCVSSMetric `json:"cvssMetricV31"`
			} `json:"metrics"`
			Configurations []nvdConfiguration `json:"configurations"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

// Refresh retrieves public advisory metadata only; no assessment target is contacted.
// A bounded single-page query fails closed if truncated. Curated records are never overwritten.
// The baseline database is read from readPath and the refreshed database is written to
// writePath. The two differ when the installed catalog is read-only (e.g. a Program Files
// install) so refreshes land in a per-user writable overlay instead of failing.
func Refresh(ctx context.Context, readPath, writePath string, force bool) (Database, bool, error) {
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("advisory redirects disabled") }}
	return refresh(ctx, readPath, writePath, force, time.Now().UTC(), client, nvdEndpoint)
}

func refresh(ctx context.Context, readPath, writePath string, force bool, now time.Time, client *http.Client, endpoint string) (Database, bool, error) {
	now = now.UTC()
	if writePath == "" {
		writePath = readPath
	}
	db, err := Load(readPath)
	if err != nil {
		return db, false, err
	}
	if last, e := time.Parse(time.RFC3339, db.LastSuccessfulRefresh); !force && e == nil && !last.After(now) && now.Sub(last) < 24*time.Hour {
		return db, false, nil
	}
	q := url.Values{"virtualMatchString": {"cpe:2.3:a:php:php"}, "resultsPerPage": {"2000"}, "startIndex": {"0"}, "lastModStartDate": {now.AddDate(0, 0, -90).Format("2006-01-02T15:04:05.000Z")}, "lastModEndDate": {now.Format("2006-01-02T15:04:05.000Z")}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+q.Encode(), nil)
	if err != nil {
		return db, false, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return db, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return db, false, fmt.Errorf("NVD HTTP status %s", strconv.Itoa(resp.StatusCode))
	}
	const limit = 32 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return db, false, err
	}
	if len(b) > limit {
		return db, false, errors.New("NVD response exceeds size limit")
	}
	var page nvdPage
	if err = json.Unmarshal(b, &page); err != nil {
		return db, false, err
	}
	if page.Vulnerabilities == nil || page.Start != 0 || page.Total != len(page.Vulnerabilities) || page.Total < 0 || page.Size < len(page.Vulnerabilities) {
		return db, false, errors.New("incomplete or invalid NVD response; database unchanged")
	}
	records := map[string]DiscoveredRecord{}
	curated := map[string]bool{}
	incoming := map[string]bool{}
	for _, a := range db.Advisories {
		curated[a.ID] = true
	}
	for _, a := range db.Discovered {
		records[a.ID] = a
	}
	for _, item := range page.Vulnerabilities {
		c := item.CVE
		if !cveRE.MatchString(c.ID) || incoming[c.ID] {
			return db, false, errors.New("invalid or duplicate NVD ID")
		}
		incoming[c.ID] = true
		if published := nvdPublishedRating(c.ID, c.Metrics.V40, c.Metrics.V31); published != nil {
			if db.PublishedCVSS == nil {
				db.PublishedCVSS = map[string]CVSSRating{}
			}
			db.PublishedCVSS[c.ID] = *published
		}
		if curated[c.ID] {
			continue
		}
		summary := ""
		for _, d := range c.Descriptions {
			if d.Lang == "en" {
				summary = strings.TrimSpace(d.Value)
				break
			}
		}
		candidate := DiscoveredRecord{ID: c.ID, Summary: summary, Published: c.Published, Modified: c.Modified, Status: c.Status, CVSS: nvdPublishedRating(c.ID, c.Metrics.V40, c.Metrics.V31), AffectedRanges: phpRanges(c.Configurations)}
		if err := validateDiscovered(Database{Discovered: []DiscoveredRecord{candidate}}); err != nil {
			return db, false, err
		}
		if previous, exists := records[c.ID]; exists {
			oldTime, _ := advisoryTimestamp(previous.Modified)
			newTime, _ := advisoryTimestamp(candidate.Modified)
			if newTime.Before(oldTime) {
				return db, false, fmt.Errorf("older NVD record for %s; database unchanged", c.ID)
			}
		}
		records[c.ID] = candidate
	}
	db.Discovered = nil
	for _, a := range records {
		db.Discovered = append(db.Discovered, a)
	}
	sort.Slice(db.Discovered, func(i, j int) bool { return db.Discovered[i].ID < db.Discovered[j].ID })
	db.LastSuccessfulRefresh = now.Format(time.RFC3339)
	if err = validateDiscovered(db); err != nil {
		return db, false, err
	}
	if err = writeDatabase(db, writePath); err != nil {
		return db, false, err
	}
	return db, true, nil
}

// writeDatabase validates and atomically replaces writePath.
func writeDatabase(db Database, writePath string) error {
	data, err := json.MarshalIndent(db, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(writePath); dir != "" {
		if err = os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(filepath.Dir(writePath), ".advisories-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(append(data, '\n')); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if _, err = Load(f.Name()); err != nil {
		return err
	}
	return os.Rename(f.Name(), writePath)
}

// SyncCuratedOverlay brings a per-user refreshed overlay up to date with the
// curated advisories shipped in a newer release. A refresh only rewrites NVD
// data, so without this an old overlay would hide new curated records. The
// overlay keeps its NVD discoveries and refresh time; curated records and any
// missing published ratings come from the shipped catalog. It reports whether
// the overlay was rewritten.
func SyncCuratedOverlay(overlayPath, shippedPath string) (bool, error) {
	shipped, err := Load(shippedPath)
	if err != nil {
		return false, err
	}
	overlay, err := Load(overlayPath)
	if err != nil {
		return false, err
	}
	if shipped.UpdatedAt <= overlay.UpdatedAt {
		return false, nil
	}
	curated := map[string]bool{}
	for _, a := range shipped.Advisories {
		curated[a.ID] = true
	}
	merged := overlay
	merged.Advisories = shipped.Advisories
	merged.UpdatedAt = shipped.UpdatedAt
	merged.Discovered = nil
	for _, d := range overlay.Discovered {
		if !curated[d.ID] {
			merged.Discovered = append(merged.Discovered, d)
		}
	}
	merged.PublishedCVSS = map[string]CVSSRating{}
	for id, r := range shipped.PublishedCVSS {
		merged.PublishedCVSS[id] = r
	}
	for id, r := range overlay.PublishedCVSS {
		merged.PublishedCVSS[id] = r // refreshed NVD data wins
	}
	if err = writeDatabase(merged, overlayPath); err != nil {
		return false, err
	}
	return true, nil
}
