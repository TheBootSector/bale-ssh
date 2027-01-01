package output

import (
	"strings"
	"unicode/utf8"

	"github.com/TheBootSector/bale-ssh/internal/redact"
)

const (
	// MaxPageRunes leaves headroom for headers/footers under Bale's 4096-char cap.
	MaxPageRunes = 3400
	// MaxPageBytes guards against multibyte UTF-8 expansion and header overhead.
	MaxPageBytes = 3600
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

// Clamp truncates a single formatted message safely beneath maxRunes and 4096 bytes,
// closing an unclosed triple-backtick code fence if truncation cut one open.
func Clamp(s string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = 4000
	}
	if utf8.RuneCountInString(s) <= maxRunes && len(s) <= 4096 {
		return s
	}
	const plainSuffix = "\n..."
	const fenceSuffix = "\n...\n```"
	maxBytes := 4096

	runes := []rune(s)
	suffix := plainSuffix
	if maxRunes <= utf8.RuneCountInString(fenceSuffix) {
		if len(runes) > maxRunes {
			runes = runes[:maxRunes]
		}
		for len(string(runes)) > maxBytes && len(runes) > 0 {
			runes = runes[:len(runes)-1]
		}
		return string(runes)
	}

	// Reserve room for fenceSuffix if needed, or plainSuffix otherwise.
	for attempt := 0; attempt < 2; attempt++ {
		sRunes := utf8.RuneCountInString(suffix)
		limitRunes := maxRunes - sRunes
		limitBytes := maxBytes - len(suffix)
		trimmed := runes
		if len(trimmed) > limitRunes {
			trimmed = trimmed[:limitRunes]
		}
		out := string(trimmed)
		for len(out) > limitBytes && len(trimmed) > 0 {
			trimmed = trimmed[:len(trimmed)-1]
			out = string(trimmed)
		}
		if strings.Count(out, "```")%2 == 1 && suffix != fenceSuffix {
			suffix = fenceSuffix
			continue
		}
		return out + suffix
	}
	return ""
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
