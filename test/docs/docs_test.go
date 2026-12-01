// Package docs checks docs/*.md, which getreel.dev/docs/vex publishes as written:
// each doc opens with a "# " title and a lead paragraph, every relative link and
// #anchor resolves the way it does on GitHub, and nothing private is in the text.
package docs

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

const docsDir = "../../docs"

var (
	heading  = regexp.MustCompile(`(?m)^#{1,6}\s+(.*?)\s*#*\s*$`)
	link     = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	mdLink   = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
	htmlTag  = regexp.MustCompile(`<[^>]+>`)
	privateA = regexp.MustCompile(`\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b`)
	homeDir  = regexp.MustCompile(`(/Users/|/home/|C:\\Users\\)[A-Za-z0-9._-]+`)
	email    = regexp.MustCompile(`(?:^|[^/:\w.%+-])([A-Za-z0-9._%+-]+@[A-Za-z][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b`) // not a PURL's name@version
)

// Addresses a public doc may show.
var allowedEmail = regexp.MustCompile(`@(getreel\.dev|example\.(com|org|net))$`)

func loadDocs(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(docsDir, "*.md"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no docs in %s: %v", docsDir, err)
	}
	docs := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		docs[filepath.Base(f)] = string(b)
	}
	return docs
}

// prose is the doc with fenced code blocks blanked, so code is not read as links or headings.
func prose(md string) string {
	var out []string
	in := ""
	for _, line := range strings.Split(md, "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case in == "" && (strings.HasPrefix(trim, "```") || strings.HasPrefix(trim, "~~~")):
			in = trim[:3]
			out = append(out, "")
		case in != "" && strings.HasPrefix(trim, in):
			in = ""
			out = append(out, "")
		case in != "":
			out = append(out, "")
		default:
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// slugs are the ids GitHub gives a doc's headings: lower case, punctuation other than
// '-' and '_' dropped, spaces to '-', and "-1", "-2"… on a repeat.
func slugs(md string) map[string]bool {
	seen := map[string]int{}
	ids := map[string]bool{}
	for _, m := range heading.FindAllStringSubmatch(prose(md), -1) {
		text := mdLink.ReplaceAllString(m[1], "$1")
		text = htmlTag.ReplaceAllString(text, "")
		var b strings.Builder
		for _, r := range strings.ToLower(text) {
			switch {
			case r == ' ':
				b.WriteRune('-')
			case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r):
				b.WriteRune(r)
			}
		}
		id := b.String()
		if n := seen[id]; n > 0 {
			ids[fmt.Sprintf("%s-%d", id, n)] = true
		} else {
			ids[id] = true
		}
		seen[id]++
	}
	return ids
}

func TestDocsOpenWithTitleAndLead(t *testing.T) {
	for file, md := range loadDocs(t) {
		if !strings.HasPrefix(md, "# ") {
			t.Errorf("%s: must open with a \"# \" title", file)
			continue
		}
		rest := strings.TrimLeft(md[strings.Index(md, "\n")+1:], "\n")
		if rest == "" || strings.HasPrefix(rest, "#") || strings.HasPrefix(rest, "|") || strings.HasPrefix(rest, "```") {
			t.Errorf("%s: the title must be followed by a lead paragraph", file)
		}
	}
}

func TestDocsLinksResolve(t *testing.T) {
	docs := loadDocs(t)
	ids := map[string]map[string]bool{}
	for file, md := range docs {
		ids[file] = slugs(md)
	}
	for file, md := range docs {
		for _, m := range link.FindAllStringSubmatch(prose(md), -1) {
			target := m[1]
			if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			path, anchor, _ := strings.Cut(target, "#")
			doc := file
			if path != "" {
				rel := filepath.Clean(filepath.Join(docsDir, path))
				if _, err := os.Stat(rel); err != nil {
					t.Errorf("%s: links to %s, which does not exist", file, target)
					continue
				}
				if filepath.Dir(rel) != filepath.Clean(docsDir) || filepath.Ext(rel) != ".md" {
					continue // a path in the repository; only another doc has anchors to check
				}
				doc = filepath.Base(rel)
			}
			if anchor != "" && !ids[doc][anchor] {
				t.Errorf("%s: links to %s, but %s has no heading #%s", file, target, doc, anchor)
			}
		}
	}
}

func TestDocsHoldNothingPrivate(t *testing.T) {
	for file, md := range loadDocs(t) {
		for i, line := range strings.Split(md, "\n") {
			if m := privateA.FindString(line); m != "" {
				t.Errorf("%s:%d: private network address %s", file, i+1, m)
			}
			if m := homeDir.FindString(line); m != "" {
				t.Errorf("%s:%d: a home directory, %s", file, i+1, m)
			}
			for _, m := range email.FindAllStringSubmatch(line, -1) {
				if !allowedEmail.MatchString(m[1]) {
					t.Errorf("%s:%d: an email address, %s", file, i+1, m[1])
				}
			}
		}
	}
}
