package middleware

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/gin-gonic/gin"
)

// Only public text is provisional. The private operation receipt is the sole
// source of executable tool calls and usage, including on retry.
type rinStream struct {
	upstreamStart     time.Time
	upstreamDuration  time.Duration
	writer            gin.ResponseWriter
	id, model, finish string
	sequence, size    int
	content           strings.Builder
	calls             []rinOperationToolCall
	arguments         []*strings.Builder
	usage             *rinStreamUsage
	invalid, complete bool
}

type rinStreamUsage struct {
	Prompt  *int64 `json:"prompt_tokens"`
	Output  *int64 `json:"completion_tokens"`
	Hit     *int64 `json:"prompt_cache_hit_tokens,omitempty"`
	Miss    *int64 `json:"prompt_cache_miss_tokens,omitempty"`
	Details *struct {
		Cached *int64 `json:"cached_tokens,omitempty"`
	} `json:"prompt_tokens_details,omitempty"`
}

type rinStreamChunk struct {
	ID      string          `json:"id"`
	Model   string          `json:"model"`
	Error   any             `json:"error"`
	Usage   *rinStreamUsage `json:"usage"`
	Choices []struct {
		Index  int    `json:"index"`
		Finish string `json:"finish_reason"`
		Delta  struct {
			Content string `json:"content"`
			Calls   []struct {
				Index *int `json:"index"`
				rinOperationToolCall
			} `json:"tool_calls"`
		} `json:"delta"`
	} `json:"choices"`
}

func (s *rinStream) send(record gin.H) {
	s.sequence++
	record["seq"] = s.sequence
	line, err := common.Marshal(record)
	if err != nil {
		return
	}
	if s.sequence == 1 {
		s.writer.Header().Set("Content-Type", "application/x-ndjson")
		s.writer.Header().Set("Cache-Control", "no-store")
		s.writer.Header().Set("X-Accel-Buffering", "no")
		s.writer.Header().Add("Trailer", "X-Rin-Upstream-Ms")
	}
	// An interrupted consumer must not stop receipt capture.
	_, _ = s.writer.Write(append(line, '\n'))
	s.writer.Flush()
}

// The OpenAI relay supplies the original chunks, before any conversion of
// thinking fields, usage estimation, or emission of a synthetic final frame.
func (s *rinStream) ObserveRinChunk(data string) {
	if s.invalid {
		return
	}
	s.size += len(data)
	var chunk rinStreamChunk
	if s.size > 64<<20 || common.UnmarshalJsonStr(data, &chunk) != nil || chunk.Error != nil ||
		len(chunk.Choices) > 1 || (s.id != "" && chunk.ID != "" && s.id != chunk.ID) ||
		(s.model != "" && chunk.Model != "" && s.model != chunk.Model) {
		s.invalid = true
		return
	}
	if chunk.ID != "" {
		s.id = chunk.ID
	}
	if chunk.Model != "" {
		s.model = chunk.Model
	}
	if chunk.Usage != nil && chunk.Usage.Prompt != nil && *chunk.Usage.Prompt > 0 {
		s.usage = chunk.Usage
	}
	if len(chunk.Choices) == 0 {
		return
	}
	choice := chunk.Choices[0]
	if choice.Index != 0 || s.finish != "" {
		s.invalid = true
		return
	}
	s.finish = choice.Finish
	if part := choice.Delta.Content; part != "" {
		s.content.WriteString(part)
		if s.content.Len() > 4<<20 {
			s.invalid = true
			return
		}
		s.send(gin.H{"text": part})
	}
	for _, fragment := range choice.Delta.Calls {
		if fragment.Index == nil || *fragment.Index < 0 || *fragment.Index > len(s.calls) || *fragment.Index >= rinAgentToolLimit {
			s.invalid = true
			return
		}
		if *fragment.Index == len(s.calls) {
			s.calls = append(s.calls, rinOperationToolCall{})
			s.arguments = append(s.arguments, new(strings.Builder))
		}
		call := &s.calls[*fragment.Index]
		if fragment.ID != "" {
			if call.ID != "" && call.ID != fragment.ID {
				s.invalid = true
				return
			}
			call.ID = fragment.ID
		}
		if fragment.Type != "" {
			if fragment.Type != "function" {
				s.invalid = true
				return
			}
			call.Type = fragment.Type
		}
		call.Function.Name += fragment.Function.Name
		s.arguments[*fragment.Index].WriteString(fragment.Function.Arguments)
		if len(call.Function.Name) > 64 || s.arguments[*fragment.Index].Len() > 4<<20 {
			s.invalid = true
			return
		}
	}
}

func (s *rinStream) BeginRinUpstream() { s.upstreamStart = time.Now() }

func (s *rinStream) FinishRinStream(ok bool) {
	s.complete = ok
	if !s.upstreamStart.IsZero() {
		s.upstreamDuration = time.Since(s.upstreamStart)
	}
}

func (s *rinStream) response(limit int) []byte {
	if !s.complete || s.invalid || s.id == "" || s.finish == "" || s.usage == nil ||
		s.usage.Output == nil || *s.usage.Output < 0 {
		return nil
	}
	message := gin.H{"role": "assistant", "content": s.content.String()}
	for i := range s.calls {
		s.calls[i].Function.Arguments = s.arguments[i].String()
	}
	if len(s.calls) != 0 {
		message["tool_calls"] = s.calls
	}
	body, err := common.Marshal(gin.H{
		"id": s.id, "model": s.model, "usage": s.usage,
		"choices": []gin.H{{"message": message, "finish_reason": s.finish}},
	})
	if err != nil || len(body) > limit {
		return nil
	}
	return body
}

func (s *rinStream) deliver(w gin.ResponseWriter, status int, body []byte) {
	if status == http.StatusOK {
		s.send(gin.H{"result": json.RawMessage(body)})
		if s.upstreamDuration > 0 {
			w.Header().Set("X-Rin-Upstream-Ms", strconv.FormatInt(s.upstreamDuration.Milliseconds(), 10))
		}
	} else if s.sequence > 0 {
		s.send(gin.H{"error": "receipt_pending"})
	} else {
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}
}
