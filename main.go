package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ==================== Data Models ====================

type AuditInput struct {
	Packages           []string `json:"packages"`
	PackageJsonText    string   `json:"packageJsonText"`
	RequirementsTxt    string   `json:"requirementsTxt"`
	ResolveTransitive  *bool    `json:"resolveTransitive"`
	IncludeCleanNodes  bool     `json:"includeCleanNodes"`
	MaxNodesPerPackage int      `json:"maxNodesPerPackage"`
	FailOnKev          *bool    `json:"failOnKev"`
	FailOnEpssAbove    *float64 `json:"failOnEpssAbove"`
}

type PackageSpec struct {
	System  string // NPM, PYPI, CARGO, GO, MAVEN
	OsvEco  string // npm, PyPI, crates.io, Go, Maven
	Name    string
	Version string
}

type ResolvedNode struct {
	Key            string
	Spec           PackageSpec
	RootKey        string
	HopDepth       int
	DependencyPath []string
	Licenses       []string
	IsCopyleft     bool
	CopyleftList   []string
}

type VulnFinding struct {
	ID              string   `json:"id"`
	Aliases         []string `json:"aliases"`
	CVE             string   `json:"cve,omitempty"`
	Summary         string   `json:"summary"`
	Severity        string   `json:"severity"`
	FixedVersion    string   `json:"fixedVersion,omitempty"`
	IsCisaKev       bool     `json:"isCisaKev"`
	KevDateAdded    string   `json:"kevDateAdded,omitempty"`
	KevRansomware   string   `json:"kevRansomware,omitempty"`
	EpssScore       float64  `json:"epssScore"`
	EpssPercentile  float64  `json:"epssPercentile"`
	AdvisoryURL     string   `json:"advisoryUrl"`
}

type NodeAuditRecord struct {
	RecordType        string        `json:"recordType"`
	Ecosystem         string        `json:"ecosystem"`
	PackageName       string        `json:"packageName"`
	Version           string        `json:"version"`
	RootPackage       string        `json:"rootPackage"`
	Relation          string        `json:"relation"` // direct | transitive
	HopDepth          int           `json:"hopDepth"`
	DependencyPath    []string      `json:"dependencyPath"`
	Licenses          []string      `json:"licenses"`
	CopyleftRisk      bool          `json:"copyleftRisk"`
	CopyleftLicenses  []string      `json:"copyleftLicenses,omitempty"`
	VulnerabilityCount int          `json:"vulnerabilityCount"`
	KevCount          int           `json:"kevCount"`
	MaxEpss           float64       `json:"maxEpss"`
	RiskScore         int           `json:"riskScore"`
	RiskLevel         string        `json:"riskLevel"`
	Vulnerabilities   []VulnFinding `json:"vulnerabilities,omitempty"`
	AuditedAt         string        `json:"auditedAt"`
}

type AuditSummary struct {
	GateStatus           string         `json:"gateStatus"` // PASS | WARN | FAIL
	GateReasons          []string       `json:"gateReasons"`
	DirectPackagesInput  int            `json:"directPackagesInput"`
	TotalNodesResolved   int            `json:"totalNodesResolved"`
	TransitiveNodesCount int            `json:"transitiveNodesCount"`
	VulnerableNodesCount int            `json:"vulnerableNodesCount"`
	TotalVulnerabilities int            `json:"totalVulnerabilities"`
	CisaKevHits          int            `json:"cisaKevHits"`
	MaxEpssObserved      float64        `json:"maxEpssObserved"`
	CopyleftNodesCount   int            `json:"copyleftNodesCount"`
	CisaKevCatalogDate   string         `json:"cisaKevCatalogDate"`
	DurationMs           int64          `json:"durationMs"`
	AuditedAt            string         `json:"auditedAt"`
	TopCriticalFindings  []NodeAuditRecord `json:"topCriticalFindings"`
}

type AuditResult struct {
	Summary  AuditSummary      `json:"summary"`
	Records  []NodeAuditRecord `json:"records"`
	SbomCdx  map[string]any    `json:"cyclonedxSbom"`
}

// ==================== Upstream Caches & HTTP Client ====================

var httpClient = &http.Client{
	Timeout: 15 * time.Second,
	Transport: &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     60 * time.Second,
	},
}

type kevEntry struct {
	CveID                      string `json:"cveID"`
	DateAdded                  string `json:"dateAdded"`
	KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
}

var (
	kevMu          sync.RWMutex
	kevCache       map[string]kevEntry
	kevCatalogDate string
	kevFetchedAt   time.Time
)

func loadCisaKev(ctx context.Context) (map[string]kevEntry, string) {
	kevMu.RLock()
	if kevCache != nil && time.Since(kevFetchedAt) < 6*time.Hour {
		defer kevMu.RUnlock()
		return kevCache, kevCatalogDate
	}
	kevMu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", nil)
	if err != nil {
		return map[string]kevEntry{}, "unavailable"
	}
	req.Header.Set("User-Agent", "SBOMTransitiveAuditor/1.0")
	resp, err := httpClient.Do(req)
	if err != nil {
		return map[string]kevEntry{}, "unavailable"
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return map[string]kevEntry{}, "unavailable"
	}

	var feed struct {
		CatalogVersion  string     `json:"catalogVersion"`
		Vulnerabilities []kevEntry `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&feed); err != nil {
		return map[string]kevEntry{}, "unavailable"
	}

	m := make(map[string]kevEntry, len(feed.Vulnerabilities))
	for _, v := range feed.Vulnerabilities {
		m[strings.ToUpper(strings.TrimSpace(v.CveID))] = v
	}
	kevMu.Lock()
	kevCache = m
	kevCatalogDate = feed.CatalogVersion
	kevFetchedAt = time.Now()
	kevMu.Unlock()
	return m, feed.CatalogVersion
}

// ==================== Input Parsing ====================

func normalizeEco(raw string) (string, string) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "npm", "node", "js":
		return "NPM", "npm"
	case "pypi", "pip", "python", "py":
		return "PYPI", "PyPI"
	case "cargo", "rust", "crates", "crates.io":
		return "CARGO", "crates.io"
	case "go", "golang":
		return "GO", "Go"
	case "maven", "java":
		return "MAVEN", "Maven"
	default:
		return "NPM", "npm"
	}
}

var semverCleanRe = regexp.MustCompile(`^[~^=<>!\s]+`)

func cleanVersion(v string) string {
	v = strings.TrimSpace(v)
	v = semverCleanRe.ReplaceAllString(v, "")
	if idx := strings.IndexAny(v, " ,|"); idx > 0 {
		v = v[:idx]
	}
	return strings.TrimSpace(v)
}

func parsePackageString(raw string) (PackageSpec, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return PackageSpec{}, false
	}
	ecoRaw := "npm"
	rest := s
	if idx := strings.Index(s, ":"); idx > 0 {
		prefix := strings.ToLower(s[:idx])
		if prefix == "npm" || prefix == "pypi" || prefix == "pip" || prefix == "cargo" || prefix == "go" || prefix == "maven" {
			ecoRaw = prefix
			rest = s[idx+1:]
		}
	}
	sys, osvEco := normalizeEco(ecoRaw)

	// Handle scoped npm packages like @babel/core@7.24.0
	lastAt := strings.LastIndex(rest, "@")
	var name, ver string
	if lastAt > 0 {
		name = strings.TrimSpace(rest[:lastAt])
		ver = cleanVersion(rest[lastAt+1:])
	} else {
		name = strings.TrimSpace(rest)
	}
	if name == "" {
		return PackageSpec{}, false
	}
	return PackageSpec{System: sys, OsvEco: osvEco, Name: name, Version: ver}, true
}

func collectInputSpecs(in AuditInput) []PackageSpec {
	var specs []PackageSpec
	seen := map[string]bool{}
	add := func(sp PackageSpec) {
		k := sp.System + ":" + sp.Name + "@" + sp.Version
		if !seen[k] {
			seen[k] = true
			specs = append(specs, sp)
		}
	}

	for _, raw := range in.Packages {
		if sp, ok := parsePackageString(raw); ok {
			add(sp)
		}
	}

	if strings.TrimSpace(in.PackageJsonText) != "" {
		var pkg struct {
			Dependencies         map[string]string `json:"dependencies"`
			OptionalDependencies map[string]string `json:"optionalDependencies"`
		}
		if err := json.Unmarshal([]byte(in.PackageJsonText), &pkg); err == nil {
			for name, ver := range pkg.Dependencies {
				add(PackageSpec{System: "NPM", OsvEco: "npm", Name: name, Version: cleanVersion(ver)})
			}
			for name, ver := range pkg.OptionalDependencies {
				add(PackageSpec{System: "NPM", OsvEco: "npm", Name: name, Version: cleanVersion(ver)})
			}
		}
	}

	if strings.TrimSpace(in.RequirementsTxt) != "" {
		reqRe := regexp.MustCompile(`^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:===|==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9._+-]*)`)
		for _, line := range strings.Split(in.RequirementsTxt, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
				continue
			}
			if idx := strings.Index(line, ";"); idx > 0 {
				line = strings.TrimSpace(line[:idx])
			}
			if m := reqRe.FindStringSubmatch(line); len(m) >= 2 {
				add(PackageSpec{System: "PYPI", OsvEco: "PyPI", Name: m[1], Version: cleanVersion(m[2])})
			}
		}
	}

	return specs
}

// ==================== deps.dev Graph & License Resolution ====================

func resolveLatestVersionIfMissing(ctx context.Context, sp PackageSpec) PackageSpec {
	if sp.Version != "" && sp.Version != "*" && sp.Version != "latest" {
		return sp
	}
	u := fmt.Sprintf("https://api.deps.dev/v3/systems/%s/packages/%s",
		strings.ToLower(sp.System), url.PathEscape(sp.Name))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return sp
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return sp
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return sp
	}
	var data struct {
		Versions []struct {
			VersionKey struct {
				Version string `json:"version"`
			} `json:"versionKey"`
			IsDefault bool `json:"isDefault"`
		} `json:"versions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return sp
	}
	for _, v := range data.Versions {
		if v.IsDefault {
			sp.Version = v.VersionKey.Version
			return sp
		}
	}
	if len(data.Versions) > 0 {
		sp.Version = data.Versions[len(data.Versions)-1].VersionKey.Version
	}
	return sp
}

func resolveTransitiveGraph(ctx context.Context, root PackageSpec, resolveTrans bool, maxNodes int) []ResolvedNode {
	root = resolveLatestVersionIfMissing(ctx, root)
	rootKey := fmt.Sprintf("%s:%s@%s", root.System, root.Name, root.Version)
	rootOnly := []ResolvedNode{{
		Key:            rootKey,
		Spec:           root,
		RootKey:        rootKey,
		HopDepth:       0,
		DependencyPath: []string{root.Name + "@" + root.Version},
	}}
	if !resolveTrans || root.Version == "" {
		return rootOnly
	}

	u := fmt.Sprintf("https://api.deps.dev/v3/systems/%s/packages/%s/versions/%s:dependencies",
		strings.ToLower(root.System), url.PathEscape(root.Name), url.PathEscape(root.Version))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return rootOnly
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return rootOnly
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return rootOnly
	}

	var graph struct {
		Nodes []struct {
			VersionKey struct {
				System  string `json:"system"`
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"versionKey"`
			Relation string `json:"relation"`
		} `json:"nodes"`
		Edges []struct {
			FromNode int `json:"fromNode"`
			ToNode   int `json:"toNode"`
		} `json:"edges"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&graph); err != nil || len(graph.Nodes) == 0 {
		return rootOnly
	}

	// BFS shortest path from node 0 (root) to every transitive dependency node
	adj := make([][]int, len(graph.Nodes))
	for _, e := range graph.Edges {
		if e.FromNode >= 0 && e.FromNode < len(graph.Nodes) && e.ToNode >= 0 && e.ToNode < len(graph.Nodes) {
			adj[e.FromNode] = append(adj[e.FromNode], e.ToNode)
		}
	}
	parent := make([]int, len(graph.Nodes))
	depth := make([]int, len(graph.Nodes))
	for i := range parent {
		parent[i] = -1
		depth[i] = -1
	}
	depth[0] = 0
	queue := []int{0}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nxt := range adj[cur] {
			if depth[nxt] == -1 {
				depth[nxt] = depth[cur] + 1
				parent[nxt] = cur
				queue = append(queue, nxt)
			}
		}
	}

	var result []ResolvedNode
	limit := len(graph.Nodes)
	if maxNodes > 0 && limit > maxNodes {
		limit = maxNodes
	}
	for i := 0; i < limit; i++ {
		n := graph.Nodes[i]
		if n.VersionKey.Name == "" || n.VersionKey.Version == "" {
			continue
		}
		sys, osvEco := normalizeEco(n.VersionKey.System)
		// Reconstruct shortest path
		var pathRev []string
		curr := i
		guard := 0
		for curr != -1 && guard < 20 {
			gn := graph.Nodes[curr].VersionKey
			pathRev = append(pathRev, gn.Name+"@"+gn.Version)
			curr = parent[curr]
			guard++
		}
		depPath := make([]string, len(pathRev))
		for j := range pathRev {
			depPath[j] = pathRev[len(pathRev)-1-j]
		}
		d := depth[i]
		if d < 0 {
			d = 1
		}
		sp := PackageSpec{
			System:  sys,
			OsvEco:  osvEco,
			Name:    n.VersionKey.Name,
			Version: n.VersionKey.Version,
		}
		result = append(result, ResolvedNode{
			Key:            fmt.Sprintf("%s:%s@%s", sp.System, sp.Name, sp.Version),
			Spec:           sp,
			RootKey:        rootKey,
			HopDepth:       d,
			DependencyPath: depPath,
		})
	}
	if len(result) == 0 {
		return rootOnly
	}
	return result
}

func isCopyleftLicense(lic string) bool {
	u := strings.ToUpper(lic)
	return strings.Contains(u, "GPL") || strings.Contains(u, "AGPL") || strings.Contains(u, "SSPL") || strings.Contains(u, "EUPL") || strings.Contains(u, "MPL-1")
}

func enrichLicensesConcurrently(ctx context.Context, nodes []ResolvedNode) {
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for i := range nodes {
		if nodes[i].Spec.Version == "" {
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			sp := nodes[idx].Spec
			u := fmt.Sprintf("https://api.deps.dev/v3/systems/%s/packages/%s/versions/%s",
				strings.ToLower(sp.System), url.PathEscape(sp.Name), url.PathEscape(sp.Version))
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				return
			}
			resp, err := httpClient.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != 200 {
				return
			}
			var verMeta struct {
				Licenses []string `json:"licenses"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&verMeta); err != nil {
				return
			}
			nodes[idx].Licenses = verMeta.Licenses
			for _, lic := range verMeta.Licenses {
				if isCopyleftLicense(lic) {
					nodes[idx].IsCopyleft = true
					nodes[idx].CopyleftList = append(nodes[idx].CopyleftList, lic)
				}
			}
		}(i)
	}
	wg.Wait()
}

// ==================== OSV.dev Batch + Detail Enrichment ====================

type osvBatchQuery struct {
	Queries []map[string]any `json:"queries"`
}

type osvBatchResp struct {
	Results []struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
	} `json:"results"`
}

type osvVulnDetail struct {
	ID               string   `json:"id"`
	Summary          string   `json:"summary"`
	Aliases          []string `json:"aliases"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

func queryOsvBatch(ctx context.Context, nodes []ResolvedNode) map[int][]string {
	nodeVulnIDs := make(map[int][]string)
	const chunkSize = 200
	for start := 0; start < len(nodes); start += chunkSize {
		end := start + chunkSize
		if end > len(nodes) {
			end = len(nodes)
		}
		queries := make([]map[string]any, 0, end-start)
		for i := start; i < end; i++ {
			q := map[string]any{
				"package": map[string]string{
					"name":      nodes[i].Spec.Name,
					"ecosystem": nodes[i].Spec.OsvEco,
				},
			}
			if nodes[i].Spec.Version != "" {
				q["version"] = nodes[i].Spec.Version
			}
			queries = append(queries, q)
		}
		body, _ := json.Marshal(osvBatchQuery{Queries: queries})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.osv.dev/v1/querybatch", bytes.NewReader(body))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := httpClient.Do(req)
		if err != nil {
			continue
		}
		var out osvBatchResp
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		for j, r := range out.Results {
			for _, v := range r.Vulns {
				if v.ID != "" {
					nodeVulnIDs[start+j] = append(nodeVulnIDs[start+j], v.ID)
				}
			}
		}
	}
	return nodeVulnIDs
}

func fetchOsvDetails(ctx context.Context, ids []string) map[string]osvVulnDetail {
	details := make(map[string]osvVulnDetail)
	var mu sync.Mutex
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func(vid string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.osv.dev/v1/vulns/"+url.PathEscape(vid), nil)
			if err != nil {
				return
			}
			resp, err := httpClient.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != 200 {
				return
			}
			var d osvVulnDetail
			if err := json.NewDecoder(resp.Body).Decode(&d); err == nil && d.ID != "" {
				mu.Lock()
				details[vid] = d
				mu.Unlock()
			}
		}(id)
	}
	wg.Wait()
	return details
}

// ==================== FIRST.org EPSS Live Batch Lookup ====================

type epssPair struct {
	Score      float64
	Percentile float64
}

func fetchEpssScores(ctx context.Context, cves []string) map[string]epssPair {
	out := make(map[string]epssPair)
	if len(cves) == 0 {
		return out
	}
	const chunk = 50
	for start := 0; start < len(cves); start += chunk {
		end := start + chunk
		if end > len(cves) {
			end = len(cves)
		}
		u := "https://api.first.org/data/v1/epss?cve=" + url.QueryEscape(strings.Join(cves[start:end], ","))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			continue
		}
		var payload struct {
			Data []struct {
				CVE        string `json:"cve"`
				EPSS       string `json:"epss"`
				Percentile string `json:"percentile"`
			} `json:"data"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&payload)
		resp.Body.Close()
		for _, row := range payload.Data {
			sc, _ := strconv.ParseFloat(row.EPSS, 64)
			pct, _ := strconv.ParseFloat(row.Percentile, 64)
			out[strings.ToUpper(row.CVE)] = epssPair{Score: sc, Percentile: pct}
		}
	}
	return out
}

// ==================== Core Audit Pipeline ====================

func runAudit(ctx context.Context, in AuditInput) AuditResult {
	started := time.Now()
	resolveTrans := true
	if in.ResolveTransitive != nil {
		resolveTrans = *in.ResolveTransitive
	}
	maxNodes := in.MaxNodesPerPackage
	if maxNodes <= 0 {
		maxNodes = 150
	}
	failOnKev := true
	if in.FailOnKev != nil {
		failOnKev = *in.FailOnKev
	}
	epssThreshold := 0.5
	if in.FailOnEpssAbove != nil {
		epssThreshold = *in.FailOnEpssAbove
	}

	directSpecs := collectInputSpecs(in)
	if len(directSpecs) == 0 {
		directSpecs = []PackageSpec{
			{System: "NPM", OsvEco: "npm", Name: "express", Version: "4.18.2"},
			{System: "NPM", OsvEco: "npm", Name: "lodash", Version: "4.17.20"},
			{System: "PYPI", OsvEco: "PyPI", Name: "urllib3", Version: "1.26.5"},
		}
	}

	// Parallel: load CISA KEV catalog while resolving transitive dependency graphs
	var (
		kevMap     map[string]kevEntry
		kevDate    string
		allNodes   []ResolvedNode
		nodeMu     sync.Mutex
		wg         sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		kevMap, kevDate = loadCisaKev(ctx)
	}()

	graphSem := make(chan struct{}, 8)
	for _, sp := range directSpecs {
		wg.Add(1)
		go func(spec PackageSpec) {
			defer wg.Done()
			graphSem <- struct{}{}
			defer func() { <-graphSem }()
			nodes := resolveTransitiveGraph(ctx, spec, resolveTrans, maxNodes)
			nodeMu.Lock()
			allNodes = append(allNodes, nodes...)
			nodeMu.Unlock()
		}(sp)
	}
	wg.Wait()

	// Deduplicate resolved nodes keeping shortest hopDepth
	dedup := make(map[string]ResolvedNode, len(allNodes))
	for _, n := range allNodes {
		if prev, exists := dedup[n.Key]; !exists || n.HopDepth < prev.HopDepth {
			dedup[n.Key] = n
		}
	}
	nodes := make([]ResolvedNode, 0, len(dedup))
	for _, n := range dedup {
		nodes = append(nodes, n)
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].HopDepth != nodes[j].HopDepth {
			return nodes[i].HopDepth < nodes[j].HopDepth
		}
		return nodes[i].Key < nodes[j].Key
	})

	// Parallel: batch OSV lookup + license metadata enrichment
	var (
		nodeVulns map[int][]string
		wg2       sync.WaitGroup
	)
	wg2.Add(2)
	go func() {
		defer wg2.Done()
		nodeVulns = queryOsvBatch(ctx, nodes)
	}()
	go func() {
		defer wg2.Done()
		enrichLicensesConcurrently(ctx, nodes)
	}()
	wg2.Wait()

	// Gather unique OSV vulnerability IDs
	uniqueVulnMap := map[string]bool{}
	for _, list := range nodeVulns {
		for _, id := range list {
			uniqueVulnMap[id] = true
		}
	}
	uniqueVulnIDs := make([]string, 0, len(uniqueVulnMap))
	for id := range uniqueVulnMap {
		uniqueVulnIDs = append(uniqueVulnIDs, id)
	}
	vulnDetails := fetchOsvDetails(ctx, uniqueVulnIDs)

	// Extract CVE IDs for live FIRST.org EPSS batch scoring
	uniqueCveMap := map[string]bool{}
	extractCVE := func(d osvVulnDetail) string {
		if strings.HasPrefix(strings.ToUpper(d.ID), "CVE-") {
			return strings.ToUpper(d.ID)
		}
		for _, a := range d.Aliases {
			if strings.HasPrefix(strings.ToUpper(a), "CVE-") {
				return strings.ToUpper(a)
			}
		}
		return ""
	}
	for _, d := range vulnDetails {
		if cve := extractCVE(d); cve != "" {
			uniqueCveMap[cve] = true
		}
	}
	uniqueCves := make([]string, 0, len(uniqueCveMap))
	for c := range uniqueCveMap {
		uniqueCves = append(uniqueCves, c)
	}
	epssMap := fetchEpssScores(ctx, uniqueCves)

	nowIso := time.Now().UTC().Format(time.RFC3339)
	var (
		records           []NodeAuditRecord
		allEvaluated      []NodeAuditRecord
		transitiveCount   int
		vulnNodesCount    int
		totalVulns        int
		totalKevHits      int
		maxEpssOverall    float64
		copyleftNodes     int
		cdxComponents     []map[string]any
	)

	for idx, n := range nodes {
		if n.HopDepth > 0 {
			transitiveCount++
		}
		if n.IsCopyleft {
			copyleftNodes++
		}
		cdxComponents = append(cdxComponents, map[string]any{
			"type":     "library",
			"name":     n.Spec.Name,
			"version":  n.Spec.Version,
			"purl":     fmt.Sprintf("pkg:%s/%s@%s", strings.ToLower(n.Spec.System), n.Spec.Name, n.Spec.Version),
			"licenses": n.Licenses,
		})

		vids := nodeVulns[idx]
		var findings []VulnFinding
		nodeKev := 0
		nodeMaxEpss := 0.0
		sevBonus := 0

		for _, vid := range vids {
			d, ok := vulnDetails[vid]
			if !ok {
				d = osvVulnDetail{ID: vid, Summary: "OSV advisory " + vid}
			}
			cve := extractCVE(d)
			sev := strings.ToUpper(strings.TrimSpace(d.DatabaseSpecific.Severity))
			if sev == "" {
				sev = "MEDIUM"
			}
			switch sev {
			case "CRITICAL":
				sevBonus = maxInt(sevBonus, 45)
			case "HIGH":
				sevBonus = maxInt(sevBonus, 32)
			case "MODERATE", "MEDIUM":
				sevBonus = maxInt(sevBonus, 18)
			default:
				sevBonus = maxInt(sevBonus, 10)
			}

			var fixed string
			for _, aff := range d.Affected {
				for _, rng := range aff.Ranges {
					for _, ev := range rng.Events {
						if ev.Fixed != "" {
							fixed = ev.Fixed
						}
					}
				}
			}

			isKev := false
			kevDateAdded := ""
			kevRansom := ""
			if cve != "" {
				if ke, found := kevMap[cve]; found {
					isKev = true
					kevDateAdded = ke.DateAdded
					kevRansom = ke.KnownRansomwareCampaignUse
					nodeKev++
					totalKevHits++
				}
			}

			ep := epssMap[cve]
			if ep.Score > nodeMaxEpss {
				nodeMaxEpss = ep.Score
			}
			if ep.Score > maxEpssOverall {
				maxEpssOverall = ep.Score
			}

			findings = append(findings, VulnFinding{
				ID:             d.ID,
				Aliases:        d.Aliases,
				CVE:            cve,
				Summary:        d.Summary,
				Severity:       sev,
				FixedVersion:   fixed,
				IsCisaKev:      isKev,
				KevDateAdded:   kevDateAdded,
				KevRansomware:  kevRansom,
				EpssScore:      round4(ep.Score),
				EpssPercentile: round4(ep.Percentile),
				AdvisoryURL:    "https://osv.dev/vulnerability/" + d.ID,
			})
		}

		if len(findings) > 0 {
			vulnNodesCount++
			totalVulns += len(findings)
		}

		riskScore := 0
		if len(findings) > 0 {
			riskScore += sevBonus + minInt(20, len(findings)*5)
			riskScore += int(math.Round(nodeMaxEpss * 25))
			if nodeKev > 0 {
				riskScore += 35
			}
		}
		if n.IsCopyleft {
			riskScore += 15
		}
		if riskScore > 100 {
			riskScore = 100
		}

		riskLevel := "clean"
		switch {
		case riskScore >= 80 || nodeKev > 0:
			riskLevel = "critical"
		case riskScore >= 55:
			riskLevel = "high"
		case riskScore >= 30:
			riskLevel = "medium"
		case riskScore > 0:
			riskLevel = "low"
		}

		rel := "direct"
		if n.HopDepth > 0 {
			rel = "transitive"
		}

		rec := NodeAuditRecord{
			RecordType:         "package_audit",
			Ecosystem:          n.Spec.OsvEco,
			PackageName:        n.Spec.Name,
			Version:            n.Spec.Version,
			RootPackage:        n.RootKey,
			Relation:           rel,
			HopDepth:           n.HopDepth,
			DependencyPath:     n.DependencyPath,
			Licenses:           n.Licenses,
			CopyleftRisk:       n.IsCopyleft,
			CopyleftLicenses:   n.CopyleftList,
			VulnerabilityCount: len(findings),
			KevCount:           nodeKev,
			MaxEpss:            round4(nodeMaxEpss),
			RiskScore:          riskScore,
			RiskLevel:          riskLevel,
			Vulnerabilities:    findings,
			AuditedAt:          nowIso,
		}
		allEvaluated = append(allEvaluated, rec)
		if in.IncludeCleanNodes || len(findings) > 0 || n.IsCopyleft {
			records = append(records, rec)
		}
	}

	sort.Slice(records, func(i, j int) bool {
		if records[i].RiskScore != records[j].RiskScore {
			return records[i].RiskScore > records[j].RiskScore
		}
		return records[i].HopDepth < records[j].HopDepth
	})

	gateStatus := "PASS"
	var gateReasons []string
	if failOnKev && totalKevHits > 0 {
		gateStatus = "FAIL"
		gateReasons = append(gateReasons, fmt.Sprintf("CISA KEV actively exploited vulnerabilities detected (%d hits)", totalKevHits))
	}
	if maxEpssOverall >= epssThreshold {
		gateStatus = "FAIL"
		gateReasons = append(gateReasons, fmt.Sprintf("EPSS 30-day exploit probability %.2f%% exceeds threshold %.0f%%", maxEpssOverall*100, epssThreshold*100))
	}
	if gateStatus == "PASS" && (vulnNodesCount > 0 || copyleftNodes > 0) {
		gateStatus = "WARN"
		if vulnNodesCount > 0 {
			gateReasons = append(gateReasons, fmt.Sprintf("%d packages have non-KEV OSV vulnerabilities", vulnNodesCount))
		}
		if copyleftNodes > 0 {
			gateReasons = append(gateReasons, fmt.Sprintf("%d packages carry copyleft licenses (GPL/AGPL/SSPL)", copyleftNodes))
		}
	}
	if len(gateReasons) == 0 {
		gateReasons = []string{"No CISA KEV, high-EPSS CVEs, or copyleft license risks detected across resolved dependency graph."}
	}

	topCrit := records
	if len(topCrit) > 5 {
		topCrit = topCrit[:5]
	}

	sbom := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"version":     1,
		"metadata": map[string]any{
			"timestamp": nowIso,
			"tools":     []map[string]string{{"name": "sbom-transitive-kev-auditor", "version": "1.0.0"}},
		},
		"components": cdxComponents,
	}

	return AuditResult{
		Summary: AuditSummary{
			GateStatus:           gateStatus,
			GateReasons:          gateReasons,
			DirectPackagesInput:  len(directSpecs),
			TotalNodesResolved:   len(allEvaluated),
			TransitiveNodesCount: transitiveCount,
			VulnerableNodesCount: vulnNodesCount,
			TotalVulnerabilities: totalVulns,
			CisaKevHits:          totalKevHits,
			MaxEpssObserved:      round4(maxEpssOverall),
			CopyleftNodesCount:   copyleftNodes,
			CisaKevCatalogDate:   kevDate,
			DurationMs:           time.Since(started).Milliseconds(),
			AuditedAt:            nowIso,
			TopCriticalFindings:  topCrit,
		},
		Records: records,
		SbomCdx: sbom,
	}
}

func round4(v float64) float64 { return math.Round(v*10000) / 10000 }
func maxInt(a, b int) int      { if a > b { return a }; return b }
func minInt(a, b int) int      { if a < b { return a }; return b }

// ==================== Apify Cloud REST Storage Integration ====================

func apifyRequest(method, rawURL string, payload any) ([]byte, int, error) {
	token := os.Getenv("APIFY_TOKEN")
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, 0, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, rawURL, bodyReader)
	if err != nil {
		return nil, 0, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
		if m, ok := payload.(map[string]any); ok {
			if ik, ok2 := m["idempotencyKey"].(string); ok2 && ik != "" {
				req.Header.Set("idempotency-key", ik)
			}
		}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return data, resp.StatusCode, nil
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func runApifyBatchMode() {
	apiBase := firstEnv("APIFY_API_BASE_URL", "ACTOR_API_BASE_URL")
	if apiBase == "" {
		apiBase = "https://api.apify.com"
	}
	apiBase = strings.TrimRight(apiBase, "/")
	apiBase = strings.TrimSuffix(apiBase, "/v2")

	kvID := firstEnv("ACTOR_DEFAULT_KEY_VALUE_STORE_ID", "APIFY_DEFAULT_KEY_VALUE_STORE_ID")
	dsID := firstEnv("ACTOR_DEFAULT_DATASET_ID", "APIFY_DEFAULT_DATASET_ID")
	runID := firstEnv("ACTOR_RUN_ID", "APIFY_ACTOR_RUN_ID")
	log.Printf("Apify runtime context: apiBase=%s kvID=%s dsID=%s runID=%s hasToken=%v",
		apiBase, kvID, dsID, runID, os.Getenv("APIFY_TOKEN") != "")

	var input AuditInput
	if kvID != "" {
		raw, code, err := apifyRequest(http.MethodGet, fmt.Sprintf("%s/v2/key-value-stores/%s/records/INPUT", apiBase, kvID), nil)
		if err != nil {
			log.Printf("INPUT fetch error: %v", err)
		} else if code == 200 {
			if uErr := json.Unmarshal(raw, &input); uErr != nil {
				log.Printf("INPUT JSON parse error: %v", uErr)
			} else {
				log.Printf("Loaded INPUT from KVS: %d packages", len(input.Packages))
			}
		} else {
			log.Printf("INPUT fetch HTTP %d: %s", code, string(raw))
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	res := runAudit(ctx, input)

	log.Printf("Audit finished in %dms: gate=%s totalNodes=%d transitive=%d vulns=%d kev=%d copyleft=%d",
		res.Summary.DurationMs, res.Summary.GateStatus, res.Summary.TotalNodesResolved,
		res.Summary.TransitiveNodesCount, res.Summary.TotalVulnerabilities, res.Summary.CisaKevHits, res.Summary.CopyleftNodesCount)

	if dsID != "" {
		if len(res.Records) > 0 {
			body, code, err := apifyRequest(http.MethodPost, fmt.Sprintf("%s/v2/datasets/%s/items", apiBase, dsID), res.Records)
			if err != nil || code >= 300 {
				log.Printf("Dataset push records failed (HTTP %d, err=%v): %s", code, err, string(body))
			}
		}
		summaryItem := map[string]any{
			"recordType": "audit_summary",
			"summary":    res.Summary,
		}
		body, code, err := apifyRequest(http.MethodPost, fmt.Sprintf("%s/v2/datasets/%s/items", apiBase, dsID), summaryItem)
		if err != nil || code >= 300 {
			log.Printf("Dataset push summary failed (HTTP %d, err=%v): %s", code, err, string(body))
		}
	}

	if kvID != "" {
		if body, code, err := apifyRequest(http.MethodPut, fmt.Sprintf("%s/v2/key-value-stores/%s/records/OUTPUT_SUMMARY", apiBase, kvID), res.Summary); err != nil || code >= 300 {
			log.Printf("KVS PUT OUTPUT_SUMMARY failed (HTTP %d, err=%v): %s", code, err, string(body))
		}
		if body, code, err := apifyRequest(http.MethodPut, fmt.Sprintf("%s/v2/key-value-stores/%s/records/CYCLONEDX_SBOM", apiBase, kvID), res.SbomCdx); err != nil || code >= 300 {
			log.Printf("KVS PUT CYCLONEDX_SBOM failed (HTTP %d, err=%v): %s", code, err, string(body))
		}
	}

	// Charge Pay-Per-Event if running under Apify PPE billing
	if runID != "" && res.Summary.TotalNodesResolved > 0 {
		chargeCount := maxInt(1, len(res.Records))
		idempKey := fmt.Sprintf("%s-package-node-audited-%d", runID, chargeCount)
		body, code, err := apifyRequest(http.MethodPost, fmt.Sprintf("%s/v2/actor-runs/%s/charge", apiBase, runID), map[string]any{
			"eventName":      "package-node-audited",
			"count":          chargeCount,
			"idempotencyKey": idempKey,
		})
		log.Printf("PPE charge event=package-node-audited count=%d HTTP=%d err=%v body=%s", chargeCount, code, err, string(body))
	}
}

// ==================== Standby HTTP & MCP Server Mode ====================

func runStandbyServer() {
	port := os.Getenv("ACTOR_STANDBY_PORT")
	if port == "" {
		port = os.Getenv("PORT")
	}
	if port == "" {
		port = "8080"
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "service": "sbom-transitive-kev-auditor", "runtime": "go1.24"})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-apify-container-server-readiness-probe") != "" || r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ready", "endpoints": []string{"/health", "/audit", "/mcp"}})
			return
		}
		handleAuditHTTP(w, r)
	})
	mux.HandleFunc("/audit", handleAuditHTTP)
	mux.HandleFunc("/mcp", handleMcpHTTP)

	log.Printf("SBOM Transitive KEV Auditor listening on :%s", port)
	log.Fatal(http.ListenAndServe(":"+port, mux))
}

func handleAuditHTTP(w http.ResponseWriter, r *http.Request) {
	var in AuditInput
	_ = json.NewDecoder(r.Body).Decode(&in)
	res := runAudit(r.Context(), in)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

func handleMcpHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var req struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      any             `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid json-rpc payload"})
		return
	}
	reply := func(result any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}
	switch req.Method {
	case "initialize":
		reply(map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]string{"name": "sbom-transitive-kev-auditor", "version": "1.0.0"},
		})
	case "tools/list":
		reply(map[string]any{
			"tools": []map[string]any{
				{
					"name":        "audit_transitive_sbom",
					"description": "Resolve full transitive dependency graphs (npm/PyPI/Cargo/Go/Maven) via deps.dev and audit against OSV.dev, live CISA KEV active exploits, FIRST.org EPSS probabilities, and copyleft license contamination.",
					"inputSchema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"packages":          map[string]any{"type": "array", "items": map[string]string{"type": "string"}},
							"resolveTransitive": map[string]any{"type": "boolean", "default": true},
						},
					},
				},
			},
		})
	case "tools/call":
		var call struct {
			Name      string     `json:"name"`
			Arguments AuditInput `json:"arguments"`
		}
		_ = json.Unmarshal(req.Params, &call)
		res := runAudit(r.Context(), call.Arguments)
		textBytes, _ := json.Marshal(res.Summary)
		reply(map[string]any{
			"content": []map[string]any{{"type": "text", "text": string(textBytes)}},
		})
	default:
		reply(map[string]any{})
	}
}

func main() {
	localFlag := flag.Bool("local", false, "Run local CLI benchmark and print JSON result")
	serveFlag := flag.Bool("serve", false, "Run Standby HTTP/MCP server locally")
	pkgsFlag := flag.String("packages", "npm:express@4.18.2,npm:lodash@4.17.20,pypi:urllib3@1.26.5", "Comma-separated ecosystem:name@version list for --local")
	flag.Parse()

	if *localFlag {
		var pkgs []string
		for _, p := range strings.Split(*pkgsFlag, ",") {
			if strings.TrimSpace(p) != "" {
				pkgs = append(pkgs, strings.TrimSpace(p))
			}
		}
		res := runAudit(context.Background(), AuditInput{Packages: pkgs})
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res.Summary)
		return
	}

	if *serveFlag || os.Getenv("APIFY_META_ORIGIN") == "STANDBY" {
		runStandbyServer()
		return
	}
	runApifyBatchMode()
}
