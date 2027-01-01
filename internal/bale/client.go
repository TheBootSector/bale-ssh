package bale

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// ClientOptions configures the Bale Bot API HTTP client.
type ClientOptions struct {
	Token     string
	APIBase   string
	ProxyURL  string
	ForceIPv4 bool
	Timeout   time.Duration
}

// Client is a thin, typed net/http client for Bale Bot API (tapi.bale.ai).
type Client struct {
	token      string
	apiBase    string
	httpClient *http.Client
	pollClient *http.Client
	fileClient *http.Client
}

// NewClient constructs a Bale Bot API client tuned for IPv4 + HTTP/1.1 with optional PROXY_URL.
func NewClient(opts ClientOptions) (*Client, error) {
	if opts.Token == "" {
		return nil, errors.New("bale client token is required")
	}
	apiBase := strings.TrimRight(opts.APIBase, "/")
	if apiBase == "" {
		apiBase = "https://tapi.bale.ai"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 20 * time.Second
	}

	transport, err := buildTransport(opts.ProxyURL, opts.ForceIPv4)
	if err != nil {
		return nil, err
	}

	return &Client{
		token:   opts.Token,
		apiBase: apiBase,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   opts.Timeout,
		},
		pollClient: &http.Client{
			Transport: transport,
			Timeout:   45 * time.Second,
		},
		fileClient: &http.Client{
			Transport: transport,
			Timeout:   2 * time.Minute,
		},
	}, nil
}

func buildTransport(proxyURL string, forceIPv4 bool) (*http.Transport, error) {
	baseDialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	dialNetwork := "tcp"
	if forceIPv4 {
		dialNetwork = "tcp4"
	}

	tr := &http.Transport{
		// Explicitly stick to HTTP/1.1 for tapi.bale.ai compatibility and stability.
		ForceAttemptHTTP2:   false,
		TLSNextProto:        make(map[string]func(string, *tls.Conn) http.RoundTripper),
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return baseDialer.DialContext(ctx, dialNetwork, addr)
		},
	}

	if proxyURL != "" {
		u, err := url.Parse(proxyURL)
		if err != nil {
			return nil, fmt.Errorf("parse PROXY_URL: %w", err)
		}
		scheme := strings.ToLower(u.Scheme)
		switch scheme {
		case "http", "https":
			tr.Proxy = http.ProxyURL(u)
		case "socks5", "socks5h":
			norm := *u
			norm.Scheme = "socks5"
			dialer, err := proxy.FromURL(&norm, baseDialer)
			if err != nil {
				return nil, fmt.Errorf("configure SOCKS5 proxy: %w", err)
			}
			if ctxDialer, ok := dialer.(proxy.ContextDialer); ok {
				tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
					return ctxDialer.DialContext(ctx, dialNetwork, addr)
				}
			} else {
				tr.DialContext = func(_ context.Context, _, addr string) (net.Conn, error) {
					return dialer.Dial(dialNetwork, addr)
				}
			}
		default:
			return nil, fmt.Errorf("unsupported PROXY_URL scheme %q", scheme)
		}
	}

	return tr, nil
}

// sanitizeErr strips the bot token from any error text so it never leaks to logs.
func (c *Client) sanitizeErr(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if c.token != "" && strings.Contains(msg, c.token) {
		msg = strings.ReplaceAll(msg, c.token, "[BOT_TOKEN]")
		return errors.New(msg)
	}
	return err
}

func (c *Client) methodURL(method string) string {
	return c.apiBase + "/bot" + c.token + "/" + method
}

func (c *Client) doJSON(ctx context.Context, hc *http.Client, method string, payload any) (*APIResponse, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal %s: %w", method, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.methodURL(method), bytes.NewReader(body))
	if err != nil {
		return nil, c.sanitizeErr(err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := hc.Do(req)
	if err != nil {
		return nil, c.sanitizeErr(err)
	}
	defer func() { _ = resp.Body.Close() }()

	return c.decodeResponse(method, resp)
}

func (c *Client) decodeResponse(method string, resp *http.Response) (*APIResponse, error) {
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, c.sanitizeErr(err)
	}

	var apiResp APIResponse
	if err := json.Unmarshal(data, &apiResp); err != nil {
		if resp.StatusCode >= 400 {
			return nil, &APIError{
				Method:      method,
				HTTPStatus:  resp.StatusCode,
				Description: fmt.Sprintf("HTTP %d", resp.StatusCode),
				RetryAfter:  parseRetryAfterHeader(resp.Header.Get("Retry-After")),
			}
		}
		return nil, fmt.Errorf("decode %s response: %w", method, err)
	}

	if !apiResp.OK || resp.StatusCode >= 400 {
		retryAfter := 0
		if apiResp.Parameters != nil {
			retryAfter = apiResp.Parameters.RetryAfter
		}
		if retryAfter == 0 {
			retryAfter = parseRetryAfterHeader(resp.Header.Get("Retry-After"))
		}
		desc := strings.ReplaceAll(apiResp.Description, c.token, "[BOT_TOKEN]")
		return nil, &APIError{
			Method:      method,
			HTTPStatus:  resp.StatusCode,
			Code:        apiResp.ErrorCode,
			Description: desc,
			RetryAfter:  retryAfter,
		}
	}

	return &apiResp, nil
}

func parseRetryAfterHeader(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.Atoi(raw); err == nil {
		if secs <= 0 {
			return 0
		}
		return secs
	}
	if when, err := http.ParseTime(raw); err == nil {
		secs := int(time.Until(when).Seconds() + 0.999)
		if secs <= 0 {
			return 0
		}
		if secs > 300 {
			secs = 300
		}
		return secs
	}
	return 0
}

// GetMe fetches the bot's own profile.
func (c *Client) GetMe(ctx context.Context) (*User, error) {
	apiResp, err := c.doJSON(ctx, c.httpClient, "getMe", struct{}{})
	if err != nil {
		return nil, err
	}
	var u User
	if err := json.Unmarshal(apiResp.Result, &u); err != nil {
		return nil, fmt.Errorf("decode getMe result: %w", err)
	}
	return &u, nil
}

// GetUpdates performs a long-polling getUpdates call.
func (c *Client) GetUpdates(ctx context.Context, req GetUpdatesRequest) ([]Update, error) {
	apiResp, err := c.doJSON(ctx, c.pollClient, "getUpdates", req)
	if err != nil {
		return nil, err
	}
	if len(apiResp.Result) == 0 || string(apiResp.Result) == "null" {
		return nil, nil
	}
	var updates []Update
	if err := json.Unmarshal(apiResp.Result, &updates); err != nil {
		return nil, fmt.Errorf("decode getUpdates result: %w", err)
	}
	return updates, nil
}

// SetWebhook registers the HTTPS webhook URL (must not contain the bot token).
func (c *Client) SetWebhook(ctx context.Context, webhookURL string) error {
	if strings.Contains(webhookURL, c.token) {
		return errors.New("webhook URL must not contain bot token")
	}
	_, err := c.doJSON(ctx, c.httpClient, "setWebhook", SetWebhookRequest{URL: webhookURL})
	return err
}

// DeleteWebhook clears any registered webhook so polling can run cleanly.
func (c *Client) DeleteWebhook(ctx context.Context) error {
	_, err := c.doJSON(ctx, c.httpClient, "deleteWebhook", struct{}{})
	return err
}

// SendMessage sends a message without parse_mode.
func (c *Client) SendMessage(ctx context.Context, req SendMessageRequest) (*Message, error) {
	if err := req.ReplyMarkup.Validate(); err != nil {
		return nil, err
	}
	apiResp, err := c.doJSON(ctx, c.httpClient, "sendMessage", req)
	if err != nil {
		return nil, err
	}
	var msg Message
	if err := json.Unmarshal(apiResp.Result, &msg); err != nil {
		return &Message{Chat: Chat{ID: req.ChatID}}, nil
	}
	if msg.Chat.ID == 0 {
		msg.Chat.ID = req.ChatID
	}
	return &msg, nil
}

// EditMessageText edits a message and parses Bale's response permissively
// because Bale may return a boolean or stub object instead of a full Message.
func (c *Client) EditMessageText(ctx context.Context, req EditMessageTextRequest) (*Message, error) {
	if err := req.ReplyMarkup.Validate(); err != nil {
		return nil, err
	}
	apiResp, err := c.doJSON(ctx, c.httpClient, "editMessageText", req)
	if err != nil {
		return nil, err
	}
	var msg Message
	trimmed := bytes.TrimSpace(apiResp.Result)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		_ = json.Unmarshal(trimmed, &msg)
	}
	if msg.MessageID == 0 {
		msg.MessageID = req.MessageID
	}
	if msg.Chat.ID == 0 {
		msg.Chat.ID = req.ChatID
	}
	return &msg, nil
}

// DeleteMessageBestEffort attempts to delete a message and treats 400/403 as non-fatal.
func (c *Client) DeleteMessageBestEffort(ctx context.Context, chatID, messageID int64) error {
	_, err := c.doJSON(ctx, c.httpClient, "deleteMessage", DeleteMessageRequest{
		ChatID:    chatID,
		MessageID: messageID,
	})
	if err == nil {
		return nil
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		code := apiErr.Code
		if code == 0 {
			code = apiErr.HTTPStatus
		}
		if code == http.StatusBadRequest || code == http.StatusForbidden {
			return nil
		}
	}
	return err
}

// AnswerCallbackQuery acknowledges an inline keyboard callback.
func (c *Client) AnswerCallbackQuery(ctx context.Context, req AnswerCallbackQueryRequest) error {
	_, err := c.doJSON(ctx, c.httpClient, "answerCallbackQuery", req)
	return err
}

// SendDocument uploads a file via multipart/form-data without parse_mode.
func (c *Client) SendDocument(ctx context.Context, chatID int64, filename string, data []byte, caption string, markup *InlineKeyboardMarkup) (*Message, error) {
	if err := markup.Validate(); err != nil {
		return nil, err
	}
	safeName := sanitizeUploadHeaderFilename(filename)

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)

	if err := mw.WriteField("chat_id", fmt.Sprintf("%d", chatID)); err != nil {
		return nil, err
	}
	if caption != "" {
		if err := mw.WriteField("caption", caption); err != nil {
			return nil, err
		}
	}
	if markup != nil {
		rmBytes, err := json.Marshal(markup)
		if err != nil {
			return nil, err
		}
		if err := mw.WriteField("reply_markup", string(rmBytes)); err != nil {
			return nil, err
		}
	}

	part, err := mw.CreateFormFile("document", safeName)
	if err != nil {
		return nil, err
	}
	if _, err := part.Write(data); err != nil {
		return nil, err
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.methodURL("sendDocument"), &body)
	if err != nil {
		return nil, c.sanitizeErr(err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())

	resp, err := c.fileClient.Do(req)
	if err != nil {
		return nil, c.sanitizeErr(err)
	}
	defer func() { _ = resp.Body.Close() }()

	apiResp, err := c.decodeResponse("sendDocument", resp)
	if err != nil {
		return nil, err
	}
	var msg Message
	_ = json.Unmarshal(apiResp.Result, &msg)
	if msg.Chat.ID == 0 {
		msg.Chat.ID = chatID
	}
	return &msg, nil
}

// GetFile resolves file metadata and download path from Bale.
func (c *Client) GetFile(ctx context.Context, fileID string) (*File, error) {
	apiResp, err := c.doJSON(ctx, c.httpClient, "getFile", map[string]string{
		"file_id": fileID,
	})
	if err != nil {
		return nil, err
	}
	var f File
	if err := json.Unmarshal(apiResp.Result, &f); err != nil {
		return nil, fmt.Errorf("decode getFile result: %w", err)
	}
	if err := validateFilePath(f.FilePath); err != nil {
		return nil, err
	}
	return &f, nil
}

// DownloadFile downloads a Bale file strictly bounded by maxBytes.
func (c *Client) DownloadFile(ctx context.Context, filePath string, maxBytes int64) ([]byte, error) {
	if err := validateFilePath(filePath); err != nil {
		return nil, err
	}
	dlURL := c.apiBase + "/file/bot" + c.token + "/" + strings.TrimLeft(filePath, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return nil, c.sanitizeErr(err)
	}

	resp, err := c.fileClient.Do(req)
	if err != nil {
		return nil, c.sanitizeErr(err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 400 {
		return nil, &APIError{
			Method:      "downloadFile",
			HTTPStatus:  resp.StatusCode,
			Description: fmt.Sprintf("HTTP %d", resp.StatusCode),
		}
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, c.sanitizeErr(err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds maximum allowed size (%d bytes)", maxBytes)
	}
	return data, nil
}

func validateFilePath(fp string) error {
	if fp == "" {
		return errors.New("empty file_path from getFile")
	}
	lower := strings.ToLower(fp)
	if strings.Contains(fp, "..") || strings.Contains(lower, "%2e") ||
		strings.Contains(fp, "\\") || strings.Contains(fp, "://") ||
		strings.ContainsAny(fp, "?#\r\n\x00") {
		return errors.New("unsafe file_path rejected")
	}
	cleaned := path.Clean("/" + fp)
	if cleaned == "/" || !strings.HasPrefix(cleaned, "/") {
		return errors.New("invalid file_path")
	}
	return nil
}

func sanitizeUploadHeaderFilename(name string) string {
	name = filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	name = strings.Map(func(r rune) rune {
		if r == '"' || r == '\r' || r == '\n' || r == 0 {
			return '_'
		}
		return r
	}, name)
	if name == "" || name == "." || name == ".." {
		return "file.bin"
	}
	return name
}
