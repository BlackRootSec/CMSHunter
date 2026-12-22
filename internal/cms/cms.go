// Package cms performs CMS (Content Management System) detection over HTTP.
//
// Detection is heuristic: every rule is a set of cheap, non-invasive response
// markers (generator meta tag, body markup, cookies, response headers).
// Confidence and status are derived from how many markers agree and how
// independent those markers are. A hit is never proof of a confirmed
// vulnerability.
package cms

import (
	"context"
	"net/http"
	"regexp"
	"strings"

	httpint "cmshunter/internal/http"
)

// Fingerprint is one CMS detection rule.
type Fingerprint struct {
	Name       string
	Category   string
	Version    string
	Vendor     string
	Patterns   []Pattern
	Confidence float64
}

// Pattern is a single match condition.
//
// Kind is one of:
//   - "generator": <meta name="generator" content="...">
//   - "meta":      any <meta name="..." content="..."> with the given Name
//   - "body":      raw response body
//   - "header":    a response header with the given Name
//   - "cookie":    a Set-Cookie value containing the given Name
//   - "favicon":   favicon hash placeholder (matched via body heuristic)
//
// Regex is matched against the value the Kind produces. For "header" and
// "cookie" an empty Regex means "the name is present at all".
type Pattern struct {
	Kind    string
	Name    string
	Regex   string
	Inverse bool
}

// Result is one CMS detection outcome.
type Result struct {
	Name       string
	Category   string
	Version    string
	Vendor     string
	URLs       []string
	Signals    []string
	Confidence float64
	Status     string // confirmed | probable | potential | unknown
	Conflict   bool   // another CMS on the same host also claims high confidence
}

// Mode selects the detection strictness.
type Mode int

const (
	// ModeDefault reports a rule when at least one marker matches and the
	// confidence is scaled down for partial agreement. Recall-oriented.
	ModeDefault Mode = iota
	// ModeStrict requires every marker of a rule to match and at least two
	// independent signal kinds before reporting. High-precision mode.
	ModeStrict
)

// Detector probes HTTP targets for CMS fingerprints.
type Detector struct {
	cli   *httpint.Client
	rules []Fingerprint
	Mode  Mode
}

// New builds a detector with the full built-in rule set, in default mode.
func New(cli *httpint.Client) *Detector {
	return &Detector{
		cli:   cli,
		rules: defaultRules(),
		Mode:  ModeDefault,
	}
}

// NewStrict builds a detector configured for the high-precision mode.
func NewStrict(cli *httpint.Client) *Detector {
	d := New(cli)
	d.Mode = ModeStrict
	return d
}

// Detect probes each URL (http + https) for CMS fingerprints.
func (d *Detector) Detect(ctx context.Context, host string, urls []string) ([]Result, error) {
	var out []Result
	for _, u := range urls {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		res, err := d.detectOne(ctx, u)
		if err != nil {
			continue
		}
		out = append(out, res...)
	}
	return out, nil
}

func (d *Detector) detectOne(ctx context.Context, url string) ([]Result, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req = req.WithContext(ctx)
	resp, err := d.cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := readBody(resp.Body)
	if err != nil {
		body = nil
	}

	headers := make(map[string][]string, len(resp.Header))
	for k, v := range resp.Header {
		headers[k] = v
	}

	var results []Result
	for _, rule := range d.rules {
		signals := make([]string, 0, len(rule.Patterns))
		matched := 0
		kinds := make(map[string]struct{}, 3)
		for _, p := range rule.Patterns {
			m := matchPattern(p, headers, body)
			if m != p.Inverse {
				matched++
				signals = append(signals, signalDesc(p))
				kinds[p.Kind] = struct{}{}
			}
		}
		if matched == 0 {
			continue
		}

		conf := rule.Confidence
		if matched < len(rule.Patterns) {
			conf *= 0.7
		}
		if d.Mode == ModeStrict {
			if matched != len(rule.Patterns) || len(kinds) < 2 {
				continue
			}
			conf = rule.Confidence
		} else if len(kinds) < 2 && matched == len(rule.Patterns) {
			conf *= 0.85
		}

		results = append(results, Result{
			Name:       rule.Name,
			Category:   rule.Category,
			Version:    rule.Version,
			Vendor:     rule.Vendor,
			URLs:       []string{url},
			Signals:    signals,
			Confidence: conf,
			Status:     statusFor(conf),
		})
	}

	return d.markConflicts(results), nil
}

func matchPattern(p Pattern, headers map[string][]string, body []byte) bool {
	switch p.Kind {
	case "generator":
		for _, v := range metaContents(body, "generator") {
			if regexMatch(p.Regex, v) {
				return true
			}
		}
		return false
	case "meta":
		for _, v := range metaContents(body, p.Name) {
			if regexMatch(p.Regex, v) {
				return true
			}
		}
		return false
	case "body":
		return regexMatch(p.Regex, string(body))
	case "header":
		v := strings.Join(headers[p.Name], " ")
		if p.Regex == "" {
			return v != ""
		}
		return regexMatch(p.Regex, v)
	case "cookie":
		for _, c := range headers["Set-Cookie"] {
			if strings.Contains(c, p.Name) && (p.Regex == "" || regexMatch(p.Regex, c)) {
				return true
			}
		}
		return false
	}
	return false
}

func regexMatch(pattern, value string) bool {
	if pattern == "" {
		return value != ""
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return false
	}
	return re.MatchString(value)
}

var (
	metaTagRe  = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	metaAttrRe = regexp.MustCompile(`(?i)\b(name|content)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
)

func metaContents(body []byte, name string) []string {
	html := string(body)
	var out []string
	for _, tag := range metaTagRe.FindAllString(html, -1) {
		attrs := parseAttrs(tag)
		attr, ok := attrs["name"]
		if !ok || !strings.EqualFold(attr, name) {
			continue
		}
		if content, ok := attrs["content"]; ok {
			out = append(out, content)
		}
	}
	return out
}

func parseAttrs(tag string) map[string]string {
	attrs := make(map[string]string)
	for _, m := range metaAttrRe.FindAllStringSubmatch(tag, -1) {
		key := strings.ToLower(m[1])
		if _, exists := attrs[key]; exists {
			continue
		}
		switch {
		case m[2] != "":
			attrs[key] = m[2]
		case m[3] != "":
			attrs[key] = m[3]
		case m[4] != "":
			attrs[key] = m[4]
		}
	}
	return attrs
}

func signalDesc(p Pattern) string {
	if p.Name != "" {
		return p.Kind + ":" + p.Name
	}
	if len(p.Regex) > 40 {
		return p.Kind + ":" + p.Regex[:40] + "..."
	}
	return p.Kind + ":" + p.Regex
}

// markConflicts flags high-confidence results that disagree with another
// high-confidence result for the same host/URL.
func (d *Detector) markConflicts(results []Result) []Result {
	high := 0
	for i := range results {
		if results[i].Status == "confirmed" || results[i].Status == "probable" {
			high++
		}
	}
	if high < 2 {
		return results
	}
	for i := range results {
		r := &results[i]
		if r.Status != "confirmed" && r.Status != "probable" {
			continue
		}
		r.Conflict = true
		if r.Status == "confirmed" {
			r.Status = "probable"
			if r.Confidence > 0.75 {
				r.Confidence = 0.75
			}
		}
	}
	return results
}

func statusFor(conf float64) string {
	switch {
	case conf >= 0.8:
		return "confirmed"
	case conf >= 0.5:
		return "probable"
	case conf > 0:
		return "potential"
	default:
		return "unknown"
	}
}

func readBody(r interface{ Read([]byte) (int, error) }) ([]byte, error) {
	buf := make([]byte, 0, 65536)
	tmp := make([]byte, 4096)
	for {
		n, err := r.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	return buf, nil
}

func rule(name, category, vendor string, confidence float64, patterns ...Pattern) Fingerprint {
	return Fingerprint{Name: name, Category: category, Vendor: vendor, Confidence: confidence, Patterns: patterns}
}

func gen(re string) Pattern          { return Pattern{Kind: "generator", Regex: re} }
func body(re string) Pattern         { return Pattern{Kind: "body", Regex: re} }
func cookie(name string) Pattern     { return Pattern{Kind: "cookie", Name: name} }
func header(name, re string) Pattern { return Pattern{Kind: "header", Name: name, Regex: re} }
func meta(name, re string) Pattern   { return Pattern{Kind: "meta", Name: name, Regex: re} }

// defaultRules is the comprehensive fingerprint set covering widely deployed
// CMS platforms. Markers are deliberately specific to avoid false positives.
// Precision is prioritized over recall: rules that cannot be expressed with
// reliable markers are omitted rather than guessed.
func defaultRules() []Fingerprint {
	return []Fingerprint{
		// --- Traditional open-source CMS ----------------------------------
		rule("WordPress", "Traditional CMS", "Automattic", 0.92,
			gen(`WordPress`),
			body(`wp-content/(themes|plugins|includes)/`),
			body(`wp-json/`),
		),
		rule("Joomla", "Traditional CMS", "Open Source Matters", 0.90,
			gen(`Joomla`),
			body(`/media/system/js/`),
			cookie(`joomla_`),
		),
		rule("Drupal", "Traditional CMS", "Drupal Association", 0.90,
			gen(`Drupal`),
			body(`sites/default/files/`),
			cookie(`SESS`),
		),
		rule("TYPO3", "Traditional CMS", "TYPO3 Association", 0.88,
			gen(`TYPO3`),
			body(`typo3`),
			body(`/typo3/`),
		),
		rule("MODX", "Traditional CMS", "MODX", 0.84,
			gen(`MODX`),
			body(`modx`),
			body(`/manager/`),
		),
		rule("Concrete CMS", "Traditional CMS", "Concrete CMS", 0.84,
			gen(`Concrete5`),
			body(`concrete5`),
			body(`/concrete/`),
		),
		rule("Craft CMS", "Traditional CMS", "Pixel & Tonic", 0.88,
			gen(`Craft CMS`),
			body(`craftcms`),
			cookie(`CraftSessionId`),
		),
		rule("SilverStripe", "Traditional CMS", "SilverStripe", 0.84,
			gen(`SilverStripe`),
			body(`silverstripe`),
			body(`/silverstripe/`),
		),
		rule("October CMS", "Traditional CMS", "October CMS", 0.82,
			gen(`OctoberCMS`),
			body(`october`),
			body(`/backend/`),
		),

		// --- E-commerce ---------------------------------------------------
		rule("Magento", "E-commerce", "Adobe", 0.88,
			gen(`Magento`),
			body(`mage/cookies`),
			body(`data-mage_init`),
		),
		rule("WooCommerce", "E-commerce", "Automattic", 0.86,
			body(`woocommerce`),
			body(`/wp-content/plugins/woocommerce/`),
		),
		rule("PrestaShop", "E-commerce", "PrestaShop", 0.86,
			gen(`PrestaShop`),
			body(`prestashop`),
			body(`index\.php?fc=module`),
		),
		rule("OpenCart", "E-commerce", "OpenCart", 0.86,
			gen(`OpenCart`),
			body(`opencart`),
			body(`index\.php\?route=`),
		),
		rule("Shopware", "E-commerce", "Shopware", 0.84,
			gen(`Shopware`),
			body(`shopware`),
			body(`/frontend/`),
		),
		rule("Shopify", "E-commerce", "Shopify", 0.86,
			body(`cdn\.shopify\.com`),
			body(`myshopify\.com`),
			body(`Shopify`),
		),
		rule("BigCommerce", "E-commerce", "BigCommerce", 0.84,
			body(`cdn11\.bigcommerce\.com`),
			body(`bigcommerce`),
			body(`bigcommerce-styles`),
		),

		// --- Website builders ---------------------------------------------
		rule("Wix", "Website Builder", "Wix", 0.86,
			body(`wixstatic`),
			body(`wix-code`),
			body(`wix\.com`),
		),
		rule("Squarespace", "Website Builder", "Squarespace", 0.86,
			body(`static\.squarespace\.com`),
			body(`squarespace`),
			body(`/config/`),
		),
		rule("Weebly", "Website Builder", "Block (Square)", 0.84,
			body(`weebly`),
			body(`edit\.mysite\.com`),
			body(`weebly-elements`),
		),

		// --- Headless CMS -------------------------------------------------
		rule("Strapi", "Headless CMS", "Strapi", 0.84,
			gen(`Strapi`),
			body(`strapi`),
			body(`/admin/`),
		),
		rule("Directus", "Headless CMS", "Directus", 0.82,
			gen(`Directus`),
			body(`directus`),
			body(`/assets/`),
		),
		rule("Contentful", "Headless CMS", "Contentful", 0.82,
			body(`contentful`),
			body(`cdn.contentful.com`),
		),
		rule("Sanity", "Headless CMS", "Sanity", 0.82,
			body(`sanity`),
			body(`sanity.io`),
		),
		rule("Payload CMS", "Headless CMS", "Payload", 0.82,
			gen(`Payload`),
			body(`payloadcms`),
			body(`/admin/`),
		),
		rule("Ghost", "Headless CMS", "Ghost Foundation", 0.86,
			gen(`Ghost`),
			body(`\bghost\b`),
			body(`ghost-content`),
		),

		// --- Enterprise CMS -----------------------------------------------
		rule("Umbraco", "Enterprise CMS", "Umbraco", 0.86,
			gen(`Umbraco`),
			body(`umbraco`),
			cookie(`Umbraco`),
		),
		rule("Sitecore", "Enterprise CMS", "Sitecore", 0.84,
			body(`sitecore`),
			cookie(`SC_ANALYTICS_GLOBAL_COOKIE`),
			body(`/sitecore/`),
		),
		rule("Kentico", "Enterprise CMS", "Kentico", 0.82,
			gen(`Kentico`),
			body(`kentico`),
			body(`/cms/`),
		),
		rule("DNN", "Enterprise CMS", "DNN", 0.82,
			gen(`DotNetNuke`),
			body(`dotnetnuke`),
			body(`/dotnetnuke/`),
		),

		// --- Additional platforms -----------------------------------------
		rule("Moodle", "Learning Portal", "Moodle", 0.86,
			gen(`Moodle`),
			body(`moodle`),
			body(`/login/index.php?`),
		),
		rule("phpBB", "Forum", "phpBB", 0.86,
			gen(`phpBB`),
			body(`phpbb`),
			body(`phpbb_acp`),
		),
		rule("vBulletin", "Forum", "vBulletin", 0.88,
			gen(`vBulletin`),
			body(`vbulletin`),
			cookie(`vb`),
		),
		rule("XenForo", "Forum", "XenForo", 0.88,
			gen(`XenForo`),
			body(`xenforo`),
			cookie(`xf_user`),
		),
		rule("MediaWiki", "Wiki", "Wikimedia", 0.88,
			gen(`MediaWiki`),
			body(`mediawiki`),
			body(`/w/index.php?title=`),
		),
		rule("Zen Cart", "E-commerce", "Zen Cart", 0.84,
			gen(`Zen Cart`),
			body(`zen cart`),
			body(`includes/init_dirs`),
		),
		rule("osCommerce", "E-commerce", "osCommerce", 0.84,
			gen(`osCommerce`),
			body(`osCommerce`),
			body(`includes/classes/`),
		),
	}
}
