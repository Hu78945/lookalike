// Package detect scores a registered domain against a tenant's brand list and
// explains every verdict with the signals that fired.
package detect

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/unicode/norm"
)

// Threshold is the score at or above which a match becomes a verdict.
const Threshold = 0.6

// Brand is one protected brand: its label ("paypal") and the domains it owns.
type Brand struct {
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
}

// Evidence is one signal that fired, in words a human analyst can check.
type Evidence struct {
	Signal string  `json:"signal"`
	Detail string  `json:"detail"`
	Score  float64 `json:"score"`
}

// Match is a verdict: domain looks like brand, with the evidence behind it.
type Match struct {
	Brand    string     `json:"brand"`
	Score    float64    `json:"score"`
	Evidence []Evidence `json:"evidence"`
}

// Keywords seen around brand names in phishing registrations
// ("paypal-login-secure"). A label stripped of these is compared to the brand.
var Keywords = []string{
	"account", "accounts", "alert", "app", "auth", "billing", "bonus", "center",
	"confirm", "customer", "delivery", "desk", "gift", "help", "helpdesk", "id",
	"login", "mail", "my", "official", "online", "parcel", "payment", "portal",
	"promo", "recovery", "refund", "secure", "security", "service", "services",
	"signin", "support", "team", "tracking", "unlock", "update", "verify",
	"verification", "wallet", "web",
}

// Longest first, so "services" is stripped before "service".
var keywordsByLen = func() []string {
	k := append([]string(nil), Keywords...)
	sort.Slice(k, func(i, j int) bool { return len(k[i]) > len(k[j]) })
	return k
}()

// Single characters that render like a Latin letter. Accents are handled
// separately by NFD decomposition. ponytail: a hand-picked subset of Unicode
// confusables.txt (Cyrillic, Greek, a few Latin); load the full table if
// recall on other scripts matters.
var confusable = map[rune]rune{
	'а': 'a', 'в': 'b', 'е': 'e', 'ё': 'e', 'һ': 'h', 'і': 'i', 'ї': 'i', 'ј': 'j',
	'к': 'k', 'ӏ': 'l', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c', 'ԁ': 'd',
	'ѕ': 's', 'т': 't', 'у': 'y', 'х': 'x', 'ԛ': 'q', 'ԝ': 'w', 'ь': 'b', 'п': 'n',
	'α': 'a', 'β': 'b', 'ε': 'e', 'η': 'n', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o',
	'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'ω': 'w',
	'ı': 'i', 'ł': 'l', 'ɑ': 'a', 'ɡ': 'g', 'ø': 'o', 'ß': 's', 'đ': 'd', 'ħ': 'h',
}

// ASCII lookalikes, folded on both sides before comparing skeletons.
var asciiFold = strings.NewReplacer("rn", "m", "vv", "w", "0", "o", "1", "l", "i", "l", "3", "e", "5", "s", "$", "s", "@", "a")

// Skeleton maps a Unicode label to the ASCII string it visually resembles.
func Skeleton(s string) string {
	var b strings.Builder
	for _, r := range norm.NFD.String(strings.ToLower(s)) {
		if unicode.Is(unicode.Mn, r) {
			continue // combining accent: "é" -> "e"
		}
		if c, ok := confusable[r]; ok {
			r = c
		}
		b.WriteRune(r)
	}
	return asciiFold.Replace(b.String())
}

// Distance is the Damerau-Levenshtein distance in its optimal string
// alignment form: insertions, deletions, substitutions and adjacent
// transpositions, each costing 1.
func Distance(a, b string) int {
	x, y := []rune(a), []rune(b)
	d := make([][]int, len(x)+1)
	for i := range d {
		d[i] = make([]int, len(y)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(x); i++ {
		for j := 1; j <= len(y); j++ {
			cost := 1
			if x[i-1] == y[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && x[i-1] == y[j-2] && x[i-2] == y[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(x)][len(y)]
}

// Domain is a normalized registered domain split into its parts.
type Domain struct {
	ASCII   string // registrable domain, punycode: "xn--pypal-4ve.com"
	Label   string // registrable label decoded to Unicode: "pаypal"
	Suffix  string // public suffix: "com"
	Unicode string // whole registrable domain in Unicode
}

// Parse normalizes a raw feed line (any case, Unicode or punycode, with or
// without subdomains or a trailing dot) to its registrable domain.
func Parse(raw string) (Domain, error) {
	s := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	ascii, err := idna.Punycode.ToASCII(s)
	if err != nil {
		return Domain{}, fmt.Errorf("%q: %w", raw, err)
	}
	reg, err := publicsuffix.EffectiveTLDPlusOne(ascii)
	if err != nil {
		return Domain{}, fmt.Errorf("%q: %w", raw, err)
	}
	dot := strings.IndexByte(reg, '.')
	label, _ := idna.Punycode.ToUnicode(reg[:dot])
	uni, _ := idna.Punycode.ToUnicode(reg)
	return Domain{ASCII: reg, Label: label, Suffix: reg[dot+1:], Unicode: uni}, nil
}

type prepared struct {
	Brand
	label, skel string
	official    map[string]bool
}

// Detector checks domains against one brand list. Safe for concurrent use.
type Detector struct{ brands []prepared }

// New prepares a brand list. Brand names are lowercased labels without a suffix.
func New(brands []Brand) *Detector {
	d := &Detector{}
	for _, b := range brands {
		p := prepared{Brand: b, label: strings.ToLower(b.Name), official: map[string]bool{}}
		p.skel = Skeleton(p.label)
		for _, o := range b.Domains {
			if od, err := Parse(o); err == nil {
				p.official[od.ASCII] = true
			}
		}
		d.brands = append(d.brands, p)
	}
	return d
}

// stripKeywords peels phishing keywords (and hyphens) off both ends of a label:
// "secure-paypal-login" -> "paypal", [secure login].
func stripKeywords(label string) (core string, kws []string) {
	core = label
	for changed := true; changed; {
		changed = false
		core = strings.Trim(core, "-")
		for _, k := range keywordsByLen {
			if len(core) > len(k)+2 && strings.HasPrefix(core, k) {
				core, kws, changed = core[len(k):], append(kws, k), true
				break
			}
			if len(core) > len(k)+2 && strings.HasSuffix(core, k) {
				core, kws, changed = core[:len(core)-len(k)], append(kws, k), true
				break
			}
		}
	}
	return strings.Trim(core, "-"), kws
}

func isASCII(s string) bool {
	for _, r := range s {
		if r > unicode.MaxASCII {
			return false
		}
	}
	return true
}

// compare scores one candidate string (and its skeleton) against a brand label.
func compare(cand, sk string, p prepared) (float64, string, string) {
	if cand == p.label {
		return 1, "exact", fmt.Sprintf("%q is the brand label", cand)
	}
	if sk == p.skel {
		if !isASCII(cand) {
			return 0.95, "homoglyph", fmt.Sprintf("%q uses non-Latin lookalike characters; skeleton %q equals brand %q", cand, sk, p.label)
		}
		return 0.85, "homoglyph", fmt.Sprintf("%q uses ASCII lookalike characters (0/o, 1/l, rn/m, ...); skeleton equals brand %q", cand, p.label)
	}
	if len(p.label) < 4 {
		return 0, "", "" // a short brand is one typo away from thousands of real words
	}
	if diff := utf8.RuneCountInString(sk) - utf8.RuneCountInString(p.skel); diff > 2 || diff < -2 {
		return 0, "", "" // distance is at least the length difference
	}
	switch dist := Distance(sk, p.skel); {
	case dist == 1:
		return 0.8, "edit_distance", fmt.Sprintf("%q is 1 edit (insert/delete/substitute/transpose) from %q", cand, p.label)
	case dist == 2 && len(p.label) >= 8:
		return 0.65, "edit_distance", fmt.Sprintf("%q is 2 edits from %q", cand, p.label)
	}
	return 0, "", ""
}

// Check returns every brand the domain imitates with a score >= Threshold.
// Official brand domains never match their own brand.
func (d *Detector) Check(dom Domain) []Match {
	var out []Match
	core, kws := stripKeywords(dom.Label)
	labelSk, coreSk := Skeleton(dom.Label), Skeleton(core)
	for _, p := range d.brands {
		if p.official[dom.ASCII] {
			continue
		}
		var ev []Evidence
		add := func(sig, detail string, score float64) {
			ev = append(ev, Evidence{sig, detail, score})
		}
		if s, sig, why := compare(dom.Label, labelSk, p); s > 0 {
			if sig == "exact" {
				add("tld_swap", fmt.Sprintf("brand label %q registered under .%s, which is not an official brand domain", p.label, dom.Suffix), 0.9)
			} else {
				add(sig, why, s)
			}
		}
		if len(kws) > 0 {
			if s, sig, why := compare(core, coreSk, p); s > 0 {
				score := 0.85
				if sig != "exact" {
					score = min(s+0.05, 0.99)
					add(sig, why, s)
				}
				add("keyword_combo", fmt.Sprintf("brand %q combined with phishing keywords %v", p.label, kws), score)
			}
		}
		if len(p.label) >= 4 && len(ev) == 0 {
			for _, tok := range strings.Split(dom.Label, "-") {
				if tok == p.label && tok != dom.Label {
					add("brand_token", fmt.Sprintf("brand %q appears as a hyphen-separated token of %q", p.label, dom.Label), 0.7)
					break
				}
			}
		}
		if len(ev) == 0 {
			continue
		}
		m := Match{Brand: p.Name, Evidence: ev}
		for _, e := range ev {
			m.Score = max(m.Score, e.Score)
		}
		if m.Score >= Threshold {
			out = append(out, m)
		}
	}
	return out
}
