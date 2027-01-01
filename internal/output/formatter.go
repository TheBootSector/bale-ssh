package output

import (
	"strings"
	"unicode/utf8"

	"github.com/TheBootSector/bale-ssh/internal/redact"
)

const (
	// MaxPageRunes leaves headroom for headers/footers under Bale's 4096-char cap.
	MaxPageRunes = 3400
	// MaxPageBytes guards against multibyte UTF-8 expansion.
	MaxPageBytes = 3800
)

// Paginated holds sanitized, page-split text safe for Bale's 4096-character limit.
type Paginated struct {
	FullText        string
	Pages           []string
	NeedsAttachment bool
}

// Paginate sanitizes raw text (ANSI strip + RE2 secret redaction) and splits it
// cleanly on line boundaries into pages fitting under Bale's message size limit.
func Paginate(raw string) Paginated {
	clean := redact.Sanitize(raw)
	if clean == "" {
		return Paginated{FullText: "", Pages: []string{""}}
	}

	pages := splitPages(clean, MaxPageRunes, MaxPageBytes)
	return Paginated{
		FullText:        clean,
		Pages:           pages,
		NeedsAttachment: len(pages) > 1,
	}
}

// Clamp truncates a single formatted message safely beneath 4096 characters/bytes.
func Clamp(s string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = 4000
	}
	if utf8.RuneCountInString(s) <= maxRunes && len(s) <= 4096 {
		return s
	}
	runes := []rune(s)
	if len(runes) > maxRunes {
		runes = runes[:maxRunes]
	}
	out := string(runes)
	for len(out) > 4000 && len(runes) > 0 {
		runes = runes[:len(runes)-1]
		out = string(runes)
	}
	return out + "\n..."
}

func splitPages(text string, maxRunes, maxBytes int) []string {
	if utf8.RuneCountInString(text) <= maxRunes && len(text) <= maxBytes {
		return []string{text}
	}

	lines := strings.Split(text, "\n")
	var pages []string
	var cur strings.Builder
	curRunes := 0

	flush := func() {
		if cur.Len() > 0 {
			pages = append(pages, strings.TrimSuffix(cur.String(), "\n"))
			cur.Reset()
			curRunes = 0
		}
	}

	for i, line := range lines {
		piece := line
		if i < len(lines)-1 {
			piece += "\n"
		}
		pRunes := utf8.RuneCountInString(piece)
		pBytes := len(piece)

		if cur.Len() > 0 && (curRunes+pRunes > maxRunes || cur.Len()+pBytes > maxBytes) {
			flush()
		}

		// Split oversized single lines safely on rune boundaries.
		if pRunes > maxRunes || pBytes > maxBytes {
			for len(piece) > 0 {
				chunk, rest := takeChunk(piece, maxRunes, maxBytes)
				pages = append(pages, chunk)
				piece = rest
			}
			continue
		}

		cur.WriteString(piece)
		curRunes += pRunes
	}
	flush()
	if len(pages) == 0 {
		return []string{""}
	}
	return pages
}

func takeChunk(s string, maxRunes, maxBytes int) (string, string) {
	runes := 0
	bytes := 0
	splitAt := 0
	for i, r := range s {
		rLen := utf8.RuneLen(r)
		if runes+1 > maxRunes || bytes+rLen > maxBytes {
			break
		}
		runes++
		bytes += rLen
		splitAt = i + rLen
	}
	if splitAt == 0 && len(s) > 0 {
		_, size := utf8.DecodeRuneInString(s)
		splitAt = size
	}
	return s[:splitAt], s[splitAt:]
}
