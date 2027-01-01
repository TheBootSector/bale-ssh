package sshx

import (
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
)

// SortMode controls file browser entry ordering.
type SortMode string

const (
	SortName SortMode = "n"
	SortSize SortMode = "s"
	SortTime SortMode = "t"

	DefaultPageSize = 8
	maxTokenEntries = 512
)

// Next cycles the sort mode in order: name -> size -> mtime -> name.
func (m SortMode) Next() SortMode {
	switch m {
	case SortName:
		return SortSize
	case SortSize:
		return SortTime
	default:
		return SortName
	}
}

// Label returns a human-readable label for UI display.
func (m SortMode) Label() string {
	switch m {
	case SortSize:
		return "Size"
	case SortTime:
		return "Modified"
	default:
		return "Name"
	}
}

// DirEntry describes one file or directory in the inline SFTP browser.
type DirEntry struct {
	Token    int
	Name     string
	FullPath string
	IsDir    bool
	Size     int64
	ModTime  time.Time
	Mode     os.FileMode
}

// DirPage holds a sorted, paginated directory slice.
type DirPage struct {
	Dir        string
	Sort       SortMode
	Page       int
	TotalPages int
	TotalItems int
	Entries    []DirEntry
}

// BrowserState keeps session-scoped opaque path tokens so callback_data stays <= 64 bytes.
type BrowserState struct {
	mu       sync.Mutex
	nextID   int
	idToPath map[int]string
	pathToID map[string]int
	sortMode SortMode
	page     int
}

// NewBrowserState constructs a new browser token registry for a session.
func NewBrowserState() *BrowserState {
	return &BrowserState{
		nextID:   1,
		idToPath: make(map[int]string),
		pathToID: make(map[string]int),
		sortMode: SortName,
	}
}

// TokenFor returns a short session-scoped integer token for fullPath.
func (b *BrowserState) TokenFor(fullPath string) int {
	b.mu.Lock()
	defer b.mu.Unlock()

	if id, ok := b.pathToID[fullPath]; ok {
		return id
	}
	if len(b.idToPath) >= maxTokenEntries {
		b.idToPath = make(map[int]string)
		b.pathToID = make(map[string]int)
	}
	id := b.nextID
	b.nextID++
	b.idToPath[id] = fullPath
	b.pathToID[fullPath] = id
	return id
}

// ResetAndTokenize resets old directory tokens and maps the provided paths cleanly.
func (b *BrowserState) ResetAndTokenize(paths []string) []int {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.idToPath = make(map[int]string, len(paths))
	b.pathToID = make(map[string]int, len(paths))
	tokens := make([]int, len(paths))
	for i, p := range paths {
		id := b.nextID
		b.nextID++
		b.idToPath[id] = p
		b.pathToID[p] = id
		tokens[i] = id
	}
	return tokens
}

// PathFor resolves a session-scoped token back to its remote path.
func (b *BrowserState) PathFor(token int) (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.idToPath[token]
	return p, ok
}

// Sort returns the current sort mode.
func (b *BrowserState) Sort() SortMode {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sortMode
}

// SetSort updates the sort mode and resets pagination to page 0.
func (b *BrowserState) SetSort(mode SortMode) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch mode {
	case SortSize, SortTime, SortName:
		b.sortMode = mode
	default:
		b.sortMode = SortName
	}
	b.page = 0
}

// Page returns the current 0-indexed page.
func (b *BrowserState) Page() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.page
}

// SetPage updates the current 0-indexed page.
func (b *BrowserState) SetPage(page int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if page < 0 {
		page = 0
	}
	b.page = page
}

// ListDirectory reads dir over SFTP, sorts directories first, paginates, and mints compact tokens.
func ListDirectory(client *sftp.Client, dir string, state *BrowserState, page, pageSize int) (*DirPage, error) {
	if client == nil {
		return nil, errors.New("SFTP subsystem is not available on this server")
	}
	if pageSize <= 0 {
		pageSize = DefaultPageSize
	}
	cleanDir := path.Clean(dir)
	if !strings.HasPrefix(cleanDir, "/") {
		cleanDir = "/" + cleanDir
	}

	infos, err := client.ReadDir(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", cleanDir, err)
	}

	sortMode := state.Sort()
	entries := make([]DirEntry, 0, len(infos))
	for _, info := range infos {
		name := info.Name()
		isDir := info.IsDir()
		if info.Mode()&os.ModeSymlink != 0 {
			if st, err := client.Stat(path.Join(cleanDir, name)); err == nil {
				isDir = st.IsDir()
			}
		}
		entries = append(entries, DirEntry{
			Name:     name,
			FullPath: path.Join(cleanDir, name),
			IsDir:    isDir,
			Size:     info.Size(),
			ModTime:  info.ModTime(),
			Mode:     info.Mode(),
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		switch sortMode {
		case SortSize:
			if entries[i].Size != entries[j].Size {
				return entries[i].Size > entries[j].Size
			}
		case SortTime:
			if !entries[i].ModTime.Equal(entries[j].ModTime) {
				return entries[i].ModTime.After(entries[j].ModTime)
			}
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})

	totalItems := len(entries)
	totalPages := (totalItems + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}
	if page < 0 {
		page = 0
	}
	if page >= totalPages {
		page = totalPages - 1
	}
	state.SetPage(page)

	start := page * pageSize
	end := start + pageSize
	if start > totalItems {
		start = totalItems
	}
	if end > totalItems {
		end = totalItems
	}

	pageEntries := entries[start:end]
	paths := make([]string, len(pageEntries))
	for i := range pageEntries {
		paths[i] = pageEntries[i].FullPath
	}
	tokens := state.ResetAndTokenize(paths)
	for i := range pageEntries {
		pageEntries[i].Token = tokens[i]
	}

	return &DirPage{
		Dir:        cleanDir,
		Sort:       sortMode,
		Page:       page,
		TotalPages: totalPages,
		TotalItems: totalItems,
		Entries:    pageEntries,
	}, nil
}

// SanitizeUploadName strips directory components and rejects unsafe filenames.
func SanitizeUploadName(name string) (string, error) {
	name = strings.ReplaceAll(name, "\\", "/")
	name = path.Base(strings.TrimSpace(name))
	if name == "" || name == "." || name == ".." {
		return "", fmt.Errorf("invalid upload filename %q", name)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("invalid control character in upload filename %q", name)
		}
	}
	return name, nil
}
