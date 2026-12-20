// genlabels writes the labelled evaluation set detect/testdata/labelled.tsv.
//
// Positives are synthetic variants of the brands in brands.json, generated
// by the mutation types phishers use (and a few the detector does not model,
// category out_of_model). Negatives are benign-looking domains built from a
// word list plus a hand-written list of real words that sit close to a brand.
// Deterministic: a fixed seed, so the file only changes when this code does.
//
//	go run ./cmd/genlabels > detect/testdata/labelled.tsv
package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/rand"
	"os"
	"slices"
	"strings"

	"golang.org/x/net/idna"
)

var tlds = []string{"com", "com", "com", "net", "org", "info", "xyz", "top", "online", "site", "shop", "co"}

var keywords = []string{"login", "secure", "verify", "account", "support", "update", "billing", "signin", "help", "wallet", "recovery", "service", "online", "my", "app"}

var neighbors = map[byte]string{
	'a': "qwsz", 'b': "vghn", 'c': "xdfv", 'd': "serfcx", 'e': "wsdr", 'f': "drtgvc", 'g': "ftyhbv",
	'h': "gyujnb", 'i': "ujko", 'j': "huikmn", 'k': "jiolm", 'l': "kop", 'm': "njk", 'n': "bhjm",
	'o': "iklp", 'p': "ol", 'q': "wa", 'r': "edft", 's': "awedxz", 't': "rfgy", 'u': "yhji",
	'v': "cfgb", 'w': "qase", 'x': "zsdc", 'y': "tghu", 'z': "asx", '3': "24", '6': "57", '5': "46",
}

var idnSwap = map[byte]string{'a': "а", 'e': "е", 'o': "о", 'p': "р", 'c': "с", 'x': "х", 'y': "у", 'i': "і", 's': "ѕ", 'd': "ԁ"}
var asciiSwap = map[string]string{"o": "0", "l": "1", "i": "1", "m": "rn", "w": "vv", "e": "3", "s": "5"}

// Abbreviations and brand-in-subdomain tricks the detector does not model.
var abbrev = map[string]string{"bankofamerica": "bofa", "americanexpress": "amex", "microsoft": "msft", "facebook": "fb", "wellsfargo": "wf", "instagram": "insta", "linkedin": "lnkd"}

var words = strings.Fields(`blue green red river stone oak pine maple cedar valley hill lake bay harbor
north south east west summit peak ridge meadow field garden farm market bakery cafe kitchen table
studio design media labs works group partners solutions systems digital cloud data smart bright
clear quick swift true prime first city urban metro local family home house build craft wood metal
glass paper print press book story word song music art photo film travel tour trip road path way
bridge tower castle forest island ocean coast sun moon star sky cloudy rain snow winter summer
spring autumn gold silver copper iron plumbing roofing dental legal health care pet dog cat horse
fresh organic natural pure simple happy lucky golden royal grand little big tiny mega super ultra
alpha beta delta omega nova vista terra aqua solar lunar coffee tea wine brew grill pizza taco sushi`)

// Real words and businesses a brand detector is likely to trip on.
var hardNegatives = strings.Fields(`purchase.com chaste.com chased.net chaser.org apples.com applet.dev
grapple.com pineapple.shop applied.com apple-pie-recipes.com appleton.org steamboat.org stream.com steak.com
steampunk.net team.com goggle.com googol.org abode.com adore.com adobo.com adobe-bricks.com outlooks.com
lookout.com dropbear.com amazonas.org amazonia.net chasecreek.com fedexpressions.com federal.com
binary.com coinbag.com coinbank.com spotlight.com netfix.com netlify.com
docusafe.com linkedlist.dev whatsup.com whatsapp-stickers.fan office.com office365tips.net
wellsfarm.com dhlaw.com outlook-weather.com 
chasebaker.com steamer.com steamed.net dropboxes.org apples-farm.com google-fonts-mirror.org
amazonbasics-review.net banking.com bank-of-america-history.org americanexpressway.com`)

type brand struct {
	Name string `json:"name"`
}

func main() {
	f, err := os.ReadFile("detect/testdata/brands.json")
	if err != nil {
		panic(err)
	}
	var brands []brand
	if err := json.Unmarshal(f, &brands); err != nil {
		panic(err)
	}
	r := rand.New(rand.NewSource(42))
	seen := map[string]bool{}
	fmt.Println("domain\tlabel\tcategory\tbrand")
	emit := func(dom, label, cat, b string) {
		ascii, err := idna.Punycode.ToASCII(dom)
		if err != nil || seen[ascii] {
			return
		}
		seen[ascii] = true
		fmt.Printf("%s\t%s\t%s\t%s\n", ascii, label, cat, b)
	}
	tld := func() string { return tlds[r.Intn(len(tlds))] }

	for _, b := range brands {
		n := b.Name
		pos := func(label, cat string) { emit(label+"."+tld(), "phish", cat, n) }
		for range 5 {
			i := r.Intn(len(n))
			c := neighbors[n[i]]
			if c == "" {
				continue
			}
			pos(n[:i]+string(c[r.Intn(len(c))])+n[i+1:], "typo_substitute")
			pos(n[:i]+string(c[r.Intn(len(c))])+n[i:], "typo_insert")
			pos(n[:i]+n[i+1:], "typo_delete")
			if i < len(n)-1 {
				pos(n[:i]+string(n[i+1])+string(n[i])+n[i+2:], "typo_transpose")
			}
		}
		for range 3 {
			i, j := r.Intn(len(n)), r.Intn(len(n))
			s := []byte(n)
			s[i], s[j] = 'x', 'q'
			if i != j {
				pos(string(s), "typo_double")
			}
		}
		for range 5 {
			s := n
			for range 1 + r.Intn(2) {
				i := r.Intn(len(s))
				if sw, ok := idnSwap[s[i]]; ok {
					s = s[:i] + sw + s[i+1:]
				}
			}
			if s != n {
				pos(s, "homoglyph_idn")
			}
		}
		for _, from := range slices.Sorted(maps.Keys(asciiSwap)) { // sorted: map order would make the file nondeterministic
			if strings.Contains(n, from) {
				pos(strings.Replace(n, from, asciiSwap[from], 1), "homoglyph_ascii")
			}
		}
		for range 8 {
			k := keywords[r.Intn(len(keywords))]
			sep := []string{"", "-"}[r.Intn(2)]
			switch r.Intn(3) {
			case 0:
				pos(n+sep+k, "keyword_combo")
			case 1:
				pos(k+sep+n, "keyword_combo")
			default:
				pos(k+"-"+n+"-"+keywords[r.Intn(len(keywords))], "keyword_combo")
			}
		}
		for _, t := range []string{"net", "xyz", "co", "info"} {
			emit(n+"."+t, "phish", "tld_swap", n)
		}
		// out_of_model: things this detector is not built to catch.
		if a, ok := abbrev[n]; ok {
			pos(a+"-"+keywords[r.Intn(len(keywords))], "out_of_model")
		}
		emit(n+".com."+keywords[r.Intn(len(keywords))]+"-"+words[r.Intn(len(words))]+".net", "phish", "out_of_model", n)
		pos(n+words[r.Intn(len(words))], "out_of_model")
	}

	for len(seen) < 4200 {
		a, b := words[r.Intn(len(words))], words[r.Intn(len(words))]
		label := a + b
		switch r.Intn(4) {
		case 0:
			label = a + "-" + b
		case 1:
			label = fmt.Sprintf("%s%s%d", a, b, r.Intn(100))
		}
		emit(label+"."+tld(), "benign", "benign_random", "")
	}
	for _, d := range hardNegatives {
		emit(d, "benign", "benign_hard", "")
	}
}
