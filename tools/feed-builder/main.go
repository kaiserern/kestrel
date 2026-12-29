// feed-builder converts a Trivy vulnerability database into the compact
// per-distro feeds consumed by the alderson-vuln scanner (Rust).
//
// Usage:
//
//	feed-builder --db /root/.cache/trivy/db/trivy.db --out /var/lib/alderson-fleet/feeds
//
// The Go module only depends on bbolt; no part of Trivy is linked in.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

const schemaVersion = 1

var severityNames = []string{"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

func sevName(rank int) string {
	if rank >= 0 && rank < len(severityNames) {
		return severityNames[rank]
	}
	return "UNKNOWN"
}

// entry is one advisory match candidate. Compact JSON keys keep the feed small.
type entry struct {
	I  string   `json:"i"`            // vulnerability id (CVE or vendor id)
	F  string   `json:"f,omitempty"`  // fixed version, empty = unfixed / n/a
	A  []string `json:"a,omitempty"`  // arch restriction
	S  int      `json:"s,omitempty"`  // package-specific severity override rank
	ST int      `json:"st,omitempty"` // Red Hat status code
	AV string   `json:"av,omitempty"` // affected (introduced) version, Alpine
}

type vulnInfo struct {
	S string  `json:"s"`
	T string  `json:"t,omitempty"`
	C float64 `json:"c,omitempty"`
}

type feed struct {
	Schema  int                 `json:"schema"`
	Bucket  string              `json:"bucket"`
	Engine  string              `json:"engine"`
	Release string              `json:"release,omitempty"`
	BuiltAt string              `json:"built_at"`
	Pkgs    map[string][]entry  `json:"pkgs"`
	Vulns   map[string]vulnInfo `json:"vulns"`
}

type feedMeta struct {
	Bucket     string `json:"bucket"`
	Name       string `json:"name"`
	Engine     string `json:"engine"`
	Release    string `json:"release,omitempty"`
	File       string `json:"file"`
	SHA256     string `json:"sha256"`
	Size       int    `json:"size"`
	Packages   int    `json:"packages"`
	Advisories int    `json:"advisories"`
}

type manifest struct {
	Schema int        `json:"schema"`
	Feeds  []feedMeta `json:"feeds"`
}

type rawEntry struct {
	FixedVersion string   `json:"FixedVersion"`
	Arches       []string `json:"Arches"`
	Severity     *int     `json:"Severity"`
	Status       *int     `json:"Status"`
	Affected     []int    `json:"Affected"`
	Cves         []rawCve `json:"Cves"`
}

type rawCve struct {
	ID       string `json:"ID"`
	Severity int    `json:"Severity"`
}

type rawAdvisory struct {
	FixedVersion    string     `json:"FixedVersion"`
	Severity        *int       `json:"Severity"`
	Status          *int       `json:"Status"`
	AffectedVersion string     `json:"AffectedVersion"`
	Arches          []string   `json:"Arches"`
	Entries         []rawEntry `json:"Entries"`
}

type rawDetail struct {
	Title          string             `json:"Title"`
	Severity       string             `json:"Severity"`
	VendorSeverity map[string]int     `json:"VendorSeverity"`
	CVSS           map[string]cvssDet `json:"CVSS"`
}

type cvssDet struct {
	V2Score float64 `json:"V2Score"`
	V3Score float64 `json:"V3Score"`
}

type builder struct {
	tx      *bolt.Tx
	vdetail *bolt.Bucket
	details map[string]*rawDetail // nil = looked up, absent
}

func (b *builder) detail(id string) *rawDetail {
	if d, ok := b.details[id]; ok {
		return d
	}
	var d *rawDetail
	if raw := b.vdetail.Get([]byte(id)); raw != nil {
		var parsed rawDetail
		if json.Unmarshal(raw, &parsed) == nil {
			d = &parsed
		}
	}
	b.details[id] = d
	return d
}

func (b *builder) vulnInfo(id string, source string) vulnInfo {
	d := b.detail(id)
	if d == nil {
		return vulnInfo{S: "UNKNOWN"}
	}
	sev := "UNKNOWN"
	if rank, ok := d.VendorSeverity[source]; ok {
		sev = sevName(rank)
	} else if rank, ok := d.VendorSeverity["nvd"]; ok {
		sev = sevName(rank)
	} else if d.Severity != "" {
		sev = strings.ToUpper(d.Severity)
	}
	cvss := 0.0
	if c, ok := d.CVSS[source]; ok && c.V3Score > 0 {
		cvss = c.V3Score
	} else if c, ok := d.CVSS["nvd"]; ok && c.V3Score > 0 {
		cvss = c.V3Score
	} else {
		keys := make([]string, 0, len(d.CVSS))
		for k := range d.CVSS {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if d.CVSS[k].V3Score > 0 {
				cvss = d.CVSS[k].V3Score
				break
			}
		}
		if cvss == 0 {
			if c, ok := d.CVSS["nvd"]; ok && c.V2Score > 0 {
				cvss = c.V2Score
			}
		}
	}
	return vulnInfo{S: sev, T: d.Title, C: cvss}
}

// rpmVersion mirrors knqyf263/go-rpm-version parsing/formatting.
type rpmVersion struct {
	epoch   int
	version string
	release string
}

func parseRpmVersion(v string) rpmVersion {
	var out rpmVersion
	if i := strings.Index(v, ":"); i >= 0 {
		if n, err := strconv.Atoi(strings.TrimSpace(v[:i])); err == nil {
			out.epoch = n
		}
		v = v[i+1:]
	}
	if i := strings.Index(v, "-"); i >= 0 {
		out.version = v[:i]
		out.release = v[i+1:]
	} else {
		out.version = v
	}
	return out
}

func (v rpmVersion) String() string {
	s := ""
	if v.epoch > 0 {
		s = strconv.Itoa(v.epoch) + ":"
	}
	s += v.version
	if v.release != "" {
		s += "-" + v.release
	}
	return s
}

// classify decides if a Trivy root bucket is a Linux distro we ship a feed for.
// It returns canonical bucket key, engine, release, feed file slug.
func classify(name string) (key, engine, release, slug string, ok bool) {
	trim := func(prefix string) (string, bool) {
		if strings.HasPrefix(name, prefix) {
			return strings.TrimPrefix(name, prefix), true
		}
		return "", false
	}
	if v, yes := trim("ubuntu "); yes {
		return name, "deb", v, "ubuntu-" + v, true
	}
	if v, yes := trim("debian "); yes {
		return name, "deb", v, "debian-" + v, true
	}
	if v, yes := trim("alpine "); yes {
		return name, "apk", v, "alpine-" + v, true
	}
	switch name {
	case "wolfi":
		return name, "apk-fixed", "", "wolfi", true
	case "chainguard":
		return name, "apk-fixed", "", "chainguard", true
	case "minimos":
		return name, "apk-fixed", "", "minimos", true
	case "echo":
		return name, "echo", "", "echo", true
	case "bottlerocket":
		return name, "bottlerocket", "", "bottlerocket", true
	case "openSUSE Tumbleweed":
		return name, "suse", "", "opensuse-tumbleweed", true
	}
	for _, p := range []struct{ prefix, engine, slug string }{
		{"rocky ", "rocky", "rocky-"},
		{"alma ", "alma", "alma-"},
		{"Oracle Linux ", "oracle", "oracle-"},
		{"amazon linux ", "amazon", "amazon-"},
		{"Azure Linux ", "azure", "azurelinux-"},
		{"CBL-Mariner ", "azure", "cbl-mariner-"},
		{"Photon OS ", "photon", "photon-"},
		{"SUSE Linux Enterprise Micro ", "suse", "sles-micro-"},
		{"SUSE Linux Enterprise ", "suse", "sles-"},
		{"openSUSE Leap Micro ", "suse", "opensuse-leap-micro-"},
		{"openSUSE Leap ", "suse", "opensuse-leap-"},
	} {
		if v, yes := trim(p.prefix); yes {
			return name, p.engine, v, p.slug + strings.ToLower(strings.ReplaceAll(v, " ", "")), true
		}
	}
	return "", "", "", "", false
}

var genericSuffix = regexp.MustCompile(`__\d+$`)

// normalise turns a raw advisory JSON into feed entries. For simple buckets
// (one advisory per bucket key) it emits one entry; Entries arrays (rocky,
// oracle) keep their per-arch entries.
func normalise(vulnID, engine string, raw rawAdvisory) []entry {
	if len(raw.Entries) == 0 {
		e := entry{I: vulnID, F: raw.FixedVersion, AV: raw.AffectedVersion}
		if raw.Severity != nil && *raw.Severity > 0 {
			e.S = *raw.Severity
		}
		if len(raw.Arches) > 0 {
			e.A = raw.Arches
		}
		if raw.Status != nil {
			e.ST = *raw.Status
		}
		return []entry{e}
	}
	out := make([]entry, 0, len(raw.Entries))
	for _, re := range raw.Entries {
		// Trivy checks slices.Contains(entry.Arches, pkg.Arch) for Rocky/Oracle
		// entries, so an entry without arches never matches; drop it here.
		if (engine == "rocky" || engine == "oracle") && len(re.Arches) == 0 {
			continue
		}
		fixed := re.FixedVersion
		e := entry{I: vulnID, F: fixed, A: re.Arches}
		if re.Severity != nil && *re.Severity > 0 {
			e.S = *re.Severity
		}
		if re.Status != nil {
			e.ST = *re.Status
		}
		if e.F == "" {
			e.F = raw.FixedVersion
		}
		out = append(out, e)
	}
	return out
}

func (b *builder) buildSimple(bucket, key, engine, release, source string) (*feed, error) {
	root := b.tx.Bucket([]byte(bucket))
	if root == nil {
		return nil, fmt.Errorf("bucket %q not found", bucket)
	}
	out := &feed{Schema: schemaVersion, Bucket: key, Engine: engine, Release: release,
		BuiltAt: time.Now().UTC().Format(time.RFC3339), Pkgs: map[string][]entry{}, Vulns: map[string]vulnInfo{}}
	ids := map[string]bool{}
	err := root.ForEach(func(pkgName, v []byte) error {
		if v != nil {
			return nil
		}
		pb := root.Bucket(pkgName)
		if pb == nil {
			return nil
		}
		var list []entry
		c := pb.Cursor()
		for vid, raw := c.First(); vid != nil; vid, raw = c.Next() {
			if len(raw) == 0 {
				continue
			}
			var adv rawAdvisory
			if err := json.Unmarshal(raw, &adv); err != nil {
				return fmt.Errorf("pkg %q vuln %q: %w", pkgName, vid, err)
			}
			for _, e := range normalise(string(vid), engine, adv) {
				list = append(list, e)
				ids[e.I] = true
			}
		}
		if len(list) > 0 {
			out.Pkgs[string(pkgName)] = list
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for id := range ids {
		out.Vulns[id] = b.vulnInfo(id, source)
	}
	return out, nil
}

var redhatMajors = []string{"6", "7", "8", "9"}

var redhatDefaultRepos = map[string][]string{
	"6": {"rhel-6-server-rpms", "rhel-6-server-extras-rpms"},
	"7": {"rhel-7-server-rpms", "rhel-7-server-extras-rpms"},
	"8": {"rhel-8-for-x86_64-baseos-rpms", "rhel-8-for-x86_64-appstream-rpms"},
	"9": {"rhel-9-for-x86_64-baseos-rpms", "rhel-9-for-x86_64-appstream-rpms"},
}

func parseIndexList(raw []byte) []int {
	var out []int
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

func intSet(list []int) map[int]bool {
	m := make(map[int]bool, len(list))
	for _, v := range list {
		m[v] = true
	}
	return m
}

// buildRedHat emits one feed per RHEL major. Trivy's Red Hat bucket stores
// advisories with lists of affected CPE indices; the default content sets per
// major decide which entries apply (this mirrors trivy's redhat-oval Get with
// default content sets, which is what host scans use when the rpm db has no
// repository build info).
func (b *builder) buildRedHat(major, source string) (*feed, error) {
	root := b.tx.Bucket([]byte("Red Hat"))
	cpeRoot := b.tx.Bucket([]byte("Red Hat CPE"))
	if root == nil || cpeRoot == nil {
		return nil, fmt.Errorf("Red Hat bucket missing")
	}
	repos := cpeRoot.Bucket([]byte("repository"))
	if repos == nil {
		return nil, fmt.Errorf("Red Hat repository bucket missing")
	}
	applicable := map[int]bool{}
	for _, repo := range redhatDefaultRepos[major] {
		clean := genericSuffix.ReplaceAllString(repo, "")
		for _, idx := range parseIndexList(repos.Get([]byte(clean))) {
			applicable[idx] = true
		}
	}
	if len(applicable) == 0 {
		return nil, fmt.Errorf("no CPE indices for major %s", major)
	}
	out := &feed{Schema: schemaVersion, Bucket: "red hat " + major, Engine: "redhat", Release: major,
		BuiltAt: time.Now().UTC().Format(time.RFC3339), Pkgs: map[string][]entry{}, Vulns: map[string]vulnInfo{}}
	ids := map[string]bool{}
	err := root.ForEach(func(pkgName, v []byte) error {
		if v != nil {
			return nil
		}
		pb := root.Bucket(pkgName)
		if pb == nil {
			return nil
		}
		var list []entry
		c := pb.Cursor()
		for vid, raw := c.First(); vid != nil; vid, raw = c.Next() {
			if len(raw) == 0 {
				continue
			}
			var adv rawAdvisory
			if err := json.Unmarshal(raw, &adv); err != nil {
				return fmt.Errorf("redhat pkg %q vuln %q: %w", pkgName, vid, err)
			}
			key := string(vid)
			for _, re := range adv.Entries {
				hit := false
				for _, idx := range re.Affected {
					if applicable[idx] {
						hit = true
						break
					}
				}
				if !hit {
					continue
				}
				for _, cve := range re.Cves {
					id := cve.ID
					if strings.HasPrefix(key, "CVE-") {
						id = key
					} else if id == "" {
						id = key
					}
					e := entry{I: id, F: re.FixedVersion, A: re.Arches}
					if re.Status != nil {
						e.ST = *re.Status
					}
					if cve.Severity > 0 {
						e.S = cve.Severity
					}
					list = append(list, e)
					ids[id] = true
				}
			}
		}
		if len(list) > 0 {
			out.Pkgs[string(pkgName)] = list
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for id := range ids {
		out.Vulns[id] = b.vulnInfo(id, source)
	}
	return out, nil
}

func writeFeed(outDir string, f *feed, slug string) (feedMeta, error) {
	raw, err := json.Marshal(f)
	if err != nil {
		return feedMeta{}, err
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(raw); err != nil {
		return feedMeta{}, err
	}
	if err := gz.Close(); err != nil {
		return feedMeta{}, err
	}
	file := slug + ".json.gz"
	if err := os.WriteFile(filepath.Join(outDir, file), buf.Bytes(), 0o644); err != nil {
		return feedMeta{}, err
	}
	sum := sha256.Sum256(buf.Bytes())
	advisories := 0
	for _, ents := range f.Pkgs {
		advisories += len(ents)
	}
	return feedMeta{
		Bucket: f.Bucket, Name: slug, Engine: f.Engine, Release: f.Release, File: file,
		SHA256: hex.EncodeToString(sum[:]), Size: buf.Len(),
		Packages: len(f.Pkgs), Advisories: advisories,
	}, nil
}

// fetchTrivyDB downloads the latest Trivy vulnerability DB OCI artifact
// (ghcr.io/aquasecurity/trivy-db:2) straight from the registry, so refreshing
// feeds does not require the trivy binary anywhere.
func fetchTrivyDB(cacheDir string) error {
	const registry, repo, ref = "ghcr.io", "aquasecurity/trivy-db", "2"
	client := &http.Client{Timeout: 10 * time.Minute}
	httpGet := func(rawURL, accept, token string) ([]byte, error) {
		req, err := http.NewRequest("GET", rawURL, nil)
		if err != nil {
			return nil, err
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
			return nil, fmt.Errorf("GET %s: %s: %s", rawURL, resp.Status, strings.TrimSpace(string(body)))
		}
		return io.ReadAll(resp.Body)
	}
	tokRaw, err := httpGet("https://ghcr.io/token?service=ghcr.io&scope=repository:"+url.PathEscape(repo)+":pull", "", "")
	if err != nil {
		return err
	}
	var tok struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(tokRaw, &tok); err != nil || tok.Token == "" {
		return fmt.Errorf("registry token: %w", err)
	}
	manURL := fmt.Sprintf("https://%s/v2/%s/manifests/%s", registry, repo, ref)
	raw, err := httpGet(manURL, "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json", tok.Token)
	if err != nil {
		return err
	}
	var man struct {
		MediaType string `json:"mediaType"`
		Manifests []struct {
			MediaType string            `json:"mediaType"`
			Digest    string            `json:"digest"`
			Platform  map[string]string `json:"platform"`
		} `json:"manifests"`
		Layers []struct {
			MediaType   string            `json:"mediaType"`
			Digest      string            `json:"digest"`
			Annotations map[string]string `json:"annotations"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(raw, &man); err != nil {
		return fmt.Errorf("manifest json: %w", err)
	}
	if len(man.Layers) == 0 && len(man.Manifests) > 0 {
		// image index (multi-platform): pick the first amd64 manifest
		digest := man.Manifests[0].Digest
		for _, m := range man.Manifests {
			if m.Platform["architecture"] == "amd64" {
				digest = m.Digest
				break
			}
		}
		raw, err = httpGet(fmt.Sprintf("https://%s/v2/%s/manifests/%s", registry, repo, digest), "application/vnd.oci.image.manifest.v1+json", tok.Token)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &man); err != nil {
			return fmt.Errorf("manifest json: %w", err)
		}
	}
	if len(man.Layers) == 0 {
		return fmt.Errorf("artifact has no layers")
	}
	layer := man.Layers[0]
	for _, l := range man.Layers {
		if strings.Contains(l.MediaType, "trivy.db.layer") || l.Annotations["org.opencontainers.image.title"] == "db.tar.gz" {
			layer = l
			break
		}
	}
	blobURL := fmt.Sprintf("https://%s/v2/%s/blobs/%s", registry, repo, layer.Digest)
	req, _ := http.NewRequest("GET", blobURL, nil)
	req.Header.Set("Authorization", "Bearer "+tok.Token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("blob GET: %s", resp.Status)
	}
	hash := sha256.New()
	gz, err := gzip.NewReader(io.TeeReader(resp.Body, hash))
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	want := strings.TrimPrefix(layer.Digest, "sha256:")
	dir := filepath.Join(cacheDir, "db")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	written := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("tar: %w", err)
		}
		base := filepath.Base(hdr.Name)
		if base != "trivy.db" && base != "metadata.json" {
			continue
		}
		tmp := filepath.Join(dir, base+".download")
		f, err := os.Create(tmp)
		if err != nil {
			return err
		}
		size, err := io.Copy(f, tr)
		cerr := f.Close()
		if err != nil {
			os.Remove(tmp)
			return err
		}
		if cerr != nil {
			return cerr
		}
		if err := os.Rename(tmp, filepath.Join(dir, base)); err != nil {
			return err
		}
		written[base] = true
		fmt.Printf("downloaded %s (%d bytes)\n", base, size)
	}
	if !written["trivy.db"] {
		return fmt.Errorf("artifact did not contain trivy.db")
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != want {
		return fmt.Errorf("layer digest mismatch: got %s want %s", got, want)
	}
	// metadata.json is rewritten with a DownloadedAt timestamp so feed and trivy
	// cache readers see a fresh DB snapshot.
	if written["metadata.json"] {
		path := filepath.Join(dir, "metadata.json")
		var meta map[string]any
		if raw, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(raw, &meta)
		}
		if meta == nil {
			meta = map[string]any{"Version": 2}
		}
		now := time.Now().UTC().Format(time.RFC3339Nano)
		if _, ok := meta["DownloadedAt"]; !ok {
			meta["DownloadedAt"] = now
		}
		if out, err := json.Marshal(meta); err == nil {
			_ = os.WriteFile(path, out, 0644)
		}
	}
	return nil
}

func main() {
	dbPath := flag.String("db", "", "path to trivy.db (default: <cache-dir>/db/trivy.db)")
	cacheDir := flag.String("cache-dir", "", "cache dir for the Trivy DB (default /root/.cache/trivy)")
	fetchDB := flag.Bool("fetch-db", false, "download the latest Trivy DB artifact from ghcr.io before building")
	outDir := flag.String("out", "", "output directory for feeds (required)")
	only := flag.String("only", "", "comma separated canonical bucket keys to build (default: all)")
	flag.Parse()
	if *outDir == "" {
		fmt.Fprintln(os.Stderr, "--out is required")
		os.Exit(2)
	}
	if *cacheDir == "" {
		home, _ := os.UserHomeDir()
		*cacheDir = filepath.Join(home, ".cache", "trivy")
	}
	if *fetchDB {
		fmt.Printf("fetching Trivy DB from ghcr.io into %s\n", *cacheDir)
		if err := fetchTrivyDB(*cacheDir); err != nil {
			fmt.Fprintf(os.Stderr, "fetch-db failed: %v\n", err)
			os.Exit(1)
		}
		if *dbPath == "" {
			*dbPath = filepath.Join(*cacheDir, "db", "trivy.db")
		}
	}
	if *dbPath == "" {
		*dbPath = filepath.Join(*cacheDir, "db", "trivy.db")
	}
	onlySet := map[string]bool{}
	for _, s := range strings.Split(*only, ",") {
		if s = strings.TrimSpace(s); s != "" {
			onlySet[s] = true
		}
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		panic(err)
	}
	db, err := bolt.Open(*dbPath, 0600, &bolt.Options{ReadOnly: true, Timeout: 5 * time.Second})
	if err != nil {
		panic(err)
	}
	defer db.Close()

	sources := map[string]string{}
	var rootNames []string
	err = db.View(func(tx *bolt.Tx) error {
		ds := tx.Bucket([]byte("data-source"))
		if ds != nil {
			c := ds.Cursor()
			for k, v := c.First(); k != nil; k, v = c.Next() {
				var src struct {
					ID string `json:"ID"`
				}
				if json.Unmarshal(v, &src) == nil {
					sources[string(k)] = src.ID
				}
			}
		}
		return tx.ForEach(func(name []byte, _ *bolt.Bucket) error {
			rootNames = append(rootNames, string(name))
			return nil
		})
	})
	if err != nil {
		panic(err)
	}
	sort.Strings(rootNames)

	b := &builder{details: map[string]*rawDetail{}}
	manifestFeeds := []feedMeta{}
	for _, name := range rootNames {
		if name == "Red Hat" {
			for _, major := range redhatMajors {
				keyMaj := "red hat " + major
				if len(onlySet) > 0 && !onlySet[keyMaj] {
					continue
				}
				major := major
				func() {
					var f *feed
					err := db.View(func(tx *bolt.Tx) error {
						b.tx = tx
						b.vdetail = tx.Bucket([]byte("vulnerability"))
						b.details = map[string]*rawDetail{}
						var err error
						f, err = b.buildRedHat(major, sources[name])
						return err
					})
					if err != nil {
						fmt.Fprintf(os.Stderr, "skip %s: %v\n", keyMaj, err)
						return
					}
					meta, err := writeFeed(*outDir, f, "redhat-"+major)
					if err != nil {
						fmt.Fprintf(os.Stderr, "write %s: %v\n", keyMaj, err)
						return
					}
					manifestFeeds = append(manifestFeeds, meta)
					fmt.Printf("feed %-22s %-10s packages=%d advisories=%d size=%d\n", meta.Bucket, meta.Engine, meta.Packages, meta.Advisories, meta.Size)
				}()
			}
			continue
		}
		key, engine, release, slug, ok := classify(name)
		if !ok {
			continue
		}
		if len(onlySet) > 0 && !onlySet[key] {
			continue
		}
		var f *feed
		err := db.View(func(tx *bolt.Tx) error {
			b.tx = tx
			b.vdetail = tx.Bucket([]byte("vulnerability"))
			b.details = map[string]*rawDetail{}
			var err error
			f, err = b.buildSimple(name, key, engine, release, sources[name])
			return err
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "skip %s: %v\n", name, err)
			continue
		}
		meta, err := writeFeed(*outDir, f, slug)
		if err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", name, err)
			continue
		}
		manifestFeeds = append(manifestFeeds, meta)
		fmt.Printf("feed %-22s %-10s packages=%d advisories=%d size=%d\n", meta.Bucket, meta.Engine, meta.Packages, meta.Advisories, meta.Size)
	}
	sort.Slice(manifestFeeds, func(i, j int) bool { return manifestFeeds[i].Bucket < manifestFeeds[j].Bucket })
	man := manifest{Schema: schemaVersion, Feeds: manifestFeeds}
	raw, _ := json.MarshalIndent(man, "", " ")
	if err := os.WriteFile(filepath.Join(*outDir, "manifest.json"), raw, 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("manifest: %d feeds in %s\n", len(manifestFeeds), *outDir)
}
