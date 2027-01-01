package output

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestPaginateRedactsAndSplits(t *testing.T) {
	line := "INFO line with key=AKIAIOSFODNN7EXAMPLE\n"
	raw := "\x1b[32m" + strings.Repeat(line, 150) + "\x1b[0m"
	p := Paginate(raw)

	if !p.NeedsAttachment || len(p.Pages) < 2 {
		t.Fatalf("expected multiple pages and attachment flag, got %d pages", len(p.Pages))
	}
	if strings.Contains(p.FullText, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(p.FullText, "\x1b[") {
		t.Fatalf("expected secret and ANSI removed")
	}
	for i, page := range p.Pages {
		if utf8.RuneCountInString(page) > MaxPageRunes || len(page) > MaxPageBytes {
			t.Fatalf("page %d exceeded budget: runes=%d bytes=%d", i, utf8.RuneCountInString(page), len(page))
		}
	}
}

func TestPaginateSingleGiantUTF8Line(t *testing.T) {
	raw := strings.Repeat("سلام", 2000)
	p := Paginate(raw)
	if len(p.Pages) < 2 {
		t.Fatalf("expected split pages for giant UTF-8 line")
	}
	for i, page := range p.Pages {
		if !utf8.ValidString(page) {
			t.Fatalf("page %d contains invalid UTF-8", i)
		}
		if utf8.RuneCountInString(page) > MaxPageRunes || len(page) > MaxPageBytes {
			t.Fatalf("page %d exceeded budget: runes=%d bytes=%d", i, utf8.RuneCountInString(page), len(page))
		}
	}
}
