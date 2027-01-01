package bale

import (
	"encoding/json"
	"errors"
	"fmt"
)

const (
	// MaxCallbackDataBytes is Bale's hard byte limit for inline button callback_data.
	MaxCallbackDataBytes = 64
	// MaxMessageChars is Bale's message text limit.
	MaxMessageChars = 4096
)

// ErrCallbackDataTooLong indicates an inline keyboard button exceeded 64 bytes.
var ErrCallbackDataTooLong = errors.New("callback_data exceeds 64 bytes")

// APIResponse wraps every Bale Bot API JSON response.
type APIResponse struct {
	OK          bool                `json:"ok"`
	Result      json.RawMessage     `json:"result,omitempty"`
	ErrorCode   int                 `json:"error_code,omitempty"`
	Description string              `json:"description,omitempty"`
	Parameters  *ResponseParameters `json:"parameters,omitempty"`
}

// ResponseParameters contains optional metadata such as rate-limit retry_after.
type ResponseParameters struct {
	RetryAfter int `json:"retry_after,omitempty"`
}

// Update represents an incoming update from getUpdates or webhook delivery.
type Update struct {
	UpdateID          int64          `json:"update_id"`
	Message           *Message       `json:"message,omitempty"`
	ChannelPost       *Message       `json:"channel_post,omitempty"`
	EditedChannelPost *Message       `json:"edited_channel_post,omitempty"`
	CallbackQuery     *CallbackQuery `json:"callback_query,omitempty"`
}

// User represents a Bale user. ID is int64 because Bale IDs can exceed 32-bit int.
type User struct {
	ID        int64  `json:"id"`
	IsBot     bool   `json:"is_bot,omitempty"`
	FirstName string `json:"first_name,omitempty"`
	LastName  string `json:"last_name,omitempty"`
	Username  string `json:"username,omitempty"`
}

// Chat represents a Bale chat. ID is int64 because Bale IDs can exceed 32-bit int.
type Chat struct {
	ID       int64  `json:"id"`
	Type     string `json:"type"` // "private", "group", "supergroup", "channel"
	Title    string `json:"title,omitempty"`
	Username string `json:"username,omitempty"`
}

// Document represents an uploaded file sent to the bot.
type Document struct {
	FileID       string `json:"file_id"`
	FileUniqueID string `json:"file_unique_id,omitempty"`
	FileName     string `json:"file_name,omitempty"`
	MimeType     string `json:"mime_type,omitempty"`
	FileSize     int64  `json:"file_size,omitempty"`
}

// Message represents a Bale message.
type Message struct {
	MessageID int64     `json:"message_id"`
	From      *User     `json:"from,omitempty"`
	Chat      Chat      `json:"chat"`
	Date      int64     `json:"date,omitempty"`
	Text      string    `json:"text,omitempty"`
	Caption   string    `json:"caption,omitempty"`
	Document  *Document `json:"document,omitempty"`
}

// CallbackQuery represents a tap on an inline keyboard button.
type CallbackQuery struct {
	ID      string   `json:"id"`
	From    User     `json:"from"`
	Message *Message `json:"message,omitempty"`
	Data    string   `json:"data,omitempty"`
}

// File represents metadata returned by getFile.
type File struct {
	FileID       string `json:"file_id"`
	FileUniqueID string `json:"file_unique_id,omitempty"`
	FileSize     int64  `json:"file_size,omitempty"`
	FilePath     string `json:"file_path,omitempty"`
}

// CopyTextButton specifies text copied to the clipboard when tapped.
type CopyTextButton struct {
	Text string `json:"text"`
}

// WebAppInfo describes a Bale Mini App opened from an inline keyboard button.
type WebAppInfo struct {
	URL string `json:"url"`
}

// InlineKeyboardButton represents a single button inside an inline keyboard.
type InlineKeyboardButton struct {
	Text         string          `json:"text"`
	CallbackData string          `json:"callback_data,omitempty"`
	URL          string          `json:"url,omitempty"`
	WebApp       *WebAppInfo     `json:"web_app,omitempty"`
	CopyText     *CopyTextButton `json:"copy_text,omitempty"`
	Style        string          `json:"style,omitempty"` // optional: "primary", "success", "danger"
}

// InlineKeyboardMarkup holds rows of inline keyboard buttons.
type InlineKeyboardMarkup struct {
	InlineKeyboard [][]InlineKeyboardButton `json:"inline_keyboard"`
}

// Validate checks Bale API invariants on every button in the markup.
func (m *InlineKeyboardMarkup) Validate() error {
	if m == nil {
		return nil
	}
	for r, row := range m.InlineKeyboard {
		for c, btn := range row {
			if len([]byte(btn.CallbackData)) > MaxCallbackDataBytes {
				return fmt.Errorf("%w: row %d col %d (%d bytes)", ErrCallbackDataTooLong, r, c, len([]byte(btn.CallbackData)))
			}
		}
	}
	return nil
}

// SendMessageRequest omits parse_mode intentionally (Bale ignores HTML/MarkdownV2).
type SendMessageRequest struct {
	ChatID      int64                 `json:"chat_id"`
	Text        string                `json:"text"`
	ReplyMarkup *InlineKeyboardMarkup `json:"reply_markup,omitempty"`
}

// EditMessageTextRequest omits parse_mode intentionally.
type EditMessageTextRequest struct {
	ChatID      int64                 `json:"chat_id"`
	MessageID   int64                 `json:"message_id"`
	Text        string                `json:"text"`
	ReplyMarkup *InlineKeyboardMarkup `json:"reply_markup,omitempty"`
}

// DeleteMessageRequest deletes a message in a chat.
type DeleteMessageRequest struct {
	ChatID    int64 `json:"chat_id"`
	MessageID int64 `json:"message_id"`
}

// AnswerCallbackQueryRequest acknowledges an inline button tap.
type AnswerCallbackQueryRequest struct {
	CallbackQueryID string `json:"callback_query_id"`
	Text            string `json:"text,omitempty"`
	ShowAlert       bool   `json:"show_alert,omitempty"`
}

// GetUpdatesRequest configures long polling.
type GetUpdatesRequest struct {
	Offset         int64    `json:"offset,omitempty"`
	Limit          int      `json:"limit,omitempty"`
	Timeout        int      `json:"timeout,omitempty"`
	AllowedUpdates []string `json:"allowed_updates,omitempty"`
}

// SetWebhookRequest configures webhook delivery (no secret_token header in Bale).
type SetWebhookRequest struct {
	URL string `json:"url"`
}

// APIError represents an error returned by Bale's Bot API or HTTP status layer.
type APIError struct {
	Method      string
	HTTPStatus  int
	Code        int
	Description string
	RetryAfter  int
}

func (e *APIError) Error() string {
	code := e.Code
	if code == 0 {
		code = e.HTTPStatus
	}
	if e.RetryAfter > 0 {
		return fmt.Sprintf("bale %s failed (code=%d, retry_after=%ds): %s", e.Method, code, e.RetryAfter, e.Description)
	}
	return fmt.Sprintf("bale %s failed (code=%d): %s", e.Method, code, e.Description)
}
