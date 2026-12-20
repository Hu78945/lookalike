package detect

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

func TestDistance(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"paypal", "paypal", 0}, {"paypal", "paypa", 1}, {"paypal", "pyapal", 1}, // transposition costs 1
		{"paypal", "paypall", 1}, {"paypal", "qaypal", 1}, {"ca", "abc", 3}, {"", "abc", 3},
	} {
		if got := Distance(c.a, c.b); got != c.want {
			t.Errorf("Distance(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestParse(t *testing.T) {
	d, err := Parse("  Login.XN--PYPAL-4VE.com. ")
	if err != nil {
		t.Fatal(err)
	}
	if d.ASCII != "xn--pypal-4ve.com" || d.Label != "pаypal" || d.Suffix != "com" {
		t.Fatalf("got %+v", d)
	}
	if d, _ := Parse("evil.paypal.co.uk"); d.ASCII != "paypal.co.uk" || d.Suffix != "co.uk" {
		t.Fatalf("multi-label suffix: %+v", d)
	}
}

func check(t *testing.T, domain string) []Match {
	t.Helper()
	d, err := Parse(domain)
	if err != nil {
		t.Fatal(err)
	}
	return New([]Brand{{Name: "paypal", Domains: []string{"paypal.com"}}, {Name: "dhl", Domains: []string{"dhl.com"}}}).Check(d)
}

func TestSignals(t *testing.T) {
	for domain, signal := range map[string]string{
		"xn--pypal-4ve.com":       "homoglyph",     // Cyrillic а
		"paypa1.com":              "homoglyph",     // digit 1 for l
		"paypai.net":              "homoglyph",     // i folded with l
		"paypall.com":             "edit_distance", // insertion
		"pyapal.com":              "edit_distance", // transposition
		"paypal.xyz":              "tld_swap",
		"secure-paypal-login.com": "keyword_combo",
		"paypalverify.net":        "keyword_combo",
		"paypa1-login.com":        "keyword_combo",
		"paypal-fans.org":         "brand_token",
		"dhl-tracking.com":        "keyword_combo",
	} {
		m := check(t, domain)
		if len(m) != 1 {
			t.Errorf("%s: want 1 match, got %+v", domain, m)
			continue
		}
		var sigs []string
		for _, e := range m[0].Evidence {
			sigs = append(sigs, e.Signal)
		}
		if !strings.Contains(strings.Join(sigs, ","), signal) {
			t.Errorf("%s: want signal %s, got %v", domain, signal, sigs)
		}
	}
}

func TestNoMatch(t *testing.T) {
	for _, d := range []string{"paypal.com", "www.paypal.com", "dhl.com", "dhe.com", "dhlx.com", "bluegarden.net", "pal.com"} {
		if m := check(t, d); len(m) != 0 {
			t.Errorf("%s: want no match, got %+v", d, m)
		}
	}
}

// TestLabelledSet measures precision and recall on detect/testdata/labelled.tsv
// (see cmd/genlabels for how it was built) and fails if they regress.
func TestLabelledSet(t *testing.T) {
	var brands []Brand
	b, err := os.ReadFile("testdata/brands.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &brands); err != nil {
		t.Fatal(err)
	}
	det := New(brands)
	f, err := os.Open("testdata/labelled.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	type tally struct{ n, hit int }
	cats := map[string]*tally{}
	var tp, fp, fn, tn int
	var fps []string
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		col := strings.Split(sc.Text(), "\t")
		dom, label, cat, brand := col[0], col[1], col[2], col[3]
		d, err := Parse(dom)
		if err != nil {
			t.Fatalf("%s: %v", dom, err)
		}
		ms := det.Check(d)
		hit := false
		for _, m := range ms {
			hit = hit || label == "benign" || m.Brand == brand
		}
		if cats[cat] == nil {
			cats[cat] = &tally{}
		}
		cats[cat].n++
		if hit {
			cats[cat].hit++
		}
		switch {
		case label == "phish" && hit:
			tp++
		case label == "phish":
			fn++
		case hit:
			fp++
			fps = append(fps, fmt.Sprintf("%s->%s", dom, ms[0].Brand))
		default:
			tn++
		}
	}
	precision, recall := float64(tp)/float64(tp+fp), float64(tp)/float64(tp+fn)
	t.Logf("rows=%d phish=%d benign=%d  TP=%d FP=%d FN=%d TN=%d  precision=%.3f recall=%.3f",
		tp+fp+fn+tn, tp+fn, fp+tn, tp, fp, fn, tn, precision, recall)
	names := make([]string, 0, len(cats))
	for c := range cats {
		names = append(names, c)
	}
	sort.Strings(names)
	for _, c := range names {
		t.Logf("  %-16s flagged %4d / %4d", c, cats[c].hit, cats[c].n)
	}
	t.Logf("  false positives: %v", fps)
	if precision < 0.95 || recall < 0.85 {
		t.Errorf("regression: precision %.3f recall %.3f", precision, recall)
	}
}
