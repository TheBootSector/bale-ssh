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

func TestClampBudgetAndFenceClosing(t *testing.T) {
	fenced := "header\n```\n" + strings.Repeat("x", 100) + "\n```"
	got := Clamp(fenced, 40)
	if utf8.RuneCountInString(got) > 40 {
		t.Fatalf("Clamp exceeded maxRunes: %d > 40", utf8.RuneCountInString(got))
	}
	if strings.Count(got, "```")%2 != 0 {
		t.Fatalf("expected balanced triple-backtick fences, got %q", got)
	}

	multibyte := strings.Repeat("سلام", 1500)
	mbGot := Clamp(multibyte, 4000)
	if len(mbGot) > 4096 || !utf8.ValidString(mbGot) {
		t.Fatalf("multibyte Clamp failed: len=%d valid=%v", len(mbGot), utf8.ValidString(mbGot))
	}

	tiny := Clamp("abcdefghijkl", 5)
	if utf8.RuneCountInString(tiny) != 5 {
		t.Fatalf("tiny Clamp = %q", tiny)
	}
}
