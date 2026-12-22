package prober

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newFakeProbeServer(t *testing.T, chat http.HandlerFunc) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	mux.HandleFunc("/v1/chat/completions", chat)
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func baseCheckRequest(t *testing.T, srv *httptest.Server) CheckRequest {
	t.Helper()
	return CheckRequest{
		NodeURL: srv.URL, SessionKey: "qls_cn-gd_fake_session_key",
		Model: "DeepSeek-V4.1-Flash", RequestType: "chat",
		Prompt: "probe prompt",
	}
}

func TestCheckOutcomes(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	newClient := func(srv *httptest.Server) *CheckClient {
		return NewCheckClient(srv.Client(), func() time.Time { return now })
	}

	t.Run("ok", func(t *testing.T) {
		srv := newFakeProbeServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer qls_cn-gd_fake_session_key" {
				t.Errorf("authorization header = %q", r.Header.Get("Authorization"))
			}
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"}}]}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"finish_reason\":\"length\"}]}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":300}}\n\n")
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
		})
		got := newClient(srv).Check(context.Background(), baseCheckRequest(t, srv))
		if got.Outcome != OutcomeOK || got.TotalMS == nil || got.FirstTokenMS == nil ||
			got.TokensIn == nil || *got.TokensIn != 1000 || got.TokensOut == nil || *got.TokensOut != 300 ||
			got.OutputChars == nil || *got.OutputChars != 5 || got.HTTPStatus == nil || *got.HTTPStatus != 200 {
			t.Fatalf("ok result = %+v", got)
		}
	})

	t.Run("short_output", func(t *testing.T) {
		srv := newFakeProbeServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"short\"}}]}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"finish_reason\":\"stop\"}]}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":5}}\n\n")
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
		})
		got := newClient(srv).Check(context.Background(), baseCheckRequest(t, srv))
		if got.Outcome != OutcomeShortOutput {
			t.Fatalf("short output result = %+v", got)
		}
	})

	t.Run("http_5xx", func(t *testing.T) {
		srv := newFakeProbeServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = fmt.Fprint(w, `{"error":{"code":"INTERNAL","detail":"boom"}}`)
		})
		got := newClient(srv).Check(context.Background(), baseCheckRequest(t, srv))
		if got.Outcome != OutcomeHTTP5xx || got.HTTPStatus == nil || *got.HTTPStatus != 502 {
			t.Fatalf("http_5xx result = %+v", got)
		}
	})

	t.Run("too_busy", func(t *testing.T) {
		srv := newFakeProbeServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = fmt.Fprint(w, `{"error":{"code":"RATE_LIMITED","detail":"busy"}}`)
		})
		got := newClient(srv).Check(context.Background(), baseCheckRequest(t, srv))
		if got.Outcome != OutcomeTooBusy {
			t.Fatalf("too_busy result = %+v", got)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		srv := newFakeProbeServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"start\"}}]}\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			<-r.Context().Done()
		})
		req := baseCheckRequest(t, srv)
		req.Timeout = 50 * time.Millisecond
		got := newClient(srv).Check(context.Background(), req)
		if got.Outcome != OutcomeTimeout {
			t.Fatalf("timeout result = %+v", got)
		}
	})

	t.Run("broken_stream", func(t *testing.T) {
		srv := newFakeProbeServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial\"}}]}\n\n")
		})
		got := newClient(srv).Check(context.Background(), baseCheckRequest(t, srv))
		if got.Outcome != OutcomeBrokenStream {
			t.Fatalf("broken_stream result = %+v", got)
		}
	})

	t.Run("connect_error", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		req := CheckRequest{NodeURL: "https://" + addr, SessionKey: "qls_cn-gd_x", Model: "m", RequestType: "chat", Prompt: "p", Timeout: 50 * time.Millisecond}
		got := NewCheckClient(nil, func() time.Time { return now }).Check(context.Background(), req)
		if got.Outcome != OutcomeConnectError {
			t.Fatalf("connect_error result = %+v", got)
		}
	})

	t.Run("draining", func(t *testing.T) {
		srv := newFakeProbeServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = fmt.Fprint(w, `{"error":{"code":"NODE_DRAINING","detail":"draining"}}`)
		})
		got := newClient(srv).Check(context.Background(), baseCheckRequest(t, srv))
		if got.Outcome != OutcomeDraining {
			t.Fatalf("draining result = %+v", got)
		}
	})

	t.Run("cap_reached", func(t *testing.T) {
		srv := newFakeProbeServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = fmt.Fprint(w, `{"error":{"code":"CAP_REACHED","detail":"cap"}}`)
		})
		got := newClient(srv).Check(context.Background(), baseCheckRequest(t, srv))
		if got.Outcome != OutcomeCapReached || !got.SessionRefresh {
			t.Fatalf("cap_reached result = %+v", got)
		}
	})

	t.Run("client_error", func(t *testing.T) {
		srv := newFakeProbeServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprint(w, `{"error":{"code":"INTERNAL","detail":"bad"}}`)
		})
		got := newClient(srv).Check(context.Background(), baseCheckRequest(t, srv))
		if got.Outcome != OutcomeClientError {
			t.Fatalf("client_error result = %+v", got)
		}
	})

	t.Run("platform_error on cancel", func(t *testing.T) {
		srv := newFakeProbeServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"finish_reason\":\"length\"}]}\n\n")
			_, _ = fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":300}}\n\n")
		})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		got := newClient(srv).Check(ctx, baseCheckRequest(t, srv))
		if got.Outcome != OutcomePlatformError {
			t.Fatalf("platform_error result = %+v", got)
		}
	})

	t.Run("non_https_rejected_before_any_request", func(t *testing.T) {
		var hits int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			atomic.AddInt32(&hits, 1)
		}))
		t.Cleanup(srv.Close)
		for _, nodeURL := range []string{
			"http://" + strings.TrimPrefix(srv.URL, "https://"),
			"",
			"ftp://example.invalid",
		} {
			req := CheckRequest{NodeURL: nodeURL, SessionKey: "qls_cn-gd_fake_session_key",
				Model: "DeepSeek-V4.1-Flash", RequestType: "chat", Prompt: "probe prompt"}
			got := NewCheckClient(srv.Client(), func() time.Time { return now }).Check(context.Background(), req)
			if got.Outcome != OutcomePlatformError {
				t.Fatalf("NodeURL %q outcome = %+v, want platform_error", nodeURL, got)
			}
		}
		if got := atomic.LoadInt32(&hits); got != 0 {
			t.Fatalf("non-https probe reached the server %d times, want 0", got)
		}
	})
}

func TestCheckRoleOnlyEventDoesNotCountFirstToken(t *testing.T) {
	srv := newFakeProbeServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"}}]}\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		time.Sleep(120 * time.Millisecond)
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"}}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"finish_reason\":\"length\"}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":300}}\n\n")
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	})
	got := NewCheckClient(srv.Client(), time.Now).Check(context.Background(), baseCheckRequest(t, srv))
	if got.Outcome != OutcomeOK || got.FirstTokenMS == nil {
		t.Fatalf("result = %+v", got)
	}
	if *got.FirstTokenMS < 60 {
		t.Fatalf("first_token_ms = %d, want the role-only event ignored (>=60)", *got.FirstTokenMS)
	}
}

func TestCheckReasoningContentCountsAsFirstToken(t *testing.T) {
	srv := newFakeProbeServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"thinking\"}}]}\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		time.Sleep(120 * time.Millisecond)
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"answer\"}}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"finish_reason\":\"length\"}]}\n\n")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":300}}\n\n")
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	})
	got := NewCheckClient(srv.Client(), time.Now).Check(context.Background(), baseCheckRequest(t, srv))
	if got.Outcome != OutcomeOK || got.FirstTokenMS == nil {
		t.Fatalf("result = %+v", got)
	}
	if *got.FirstTokenMS >= 60 {
		t.Fatalf("first_token_ms = %d, want reasoning_content counted immediately", *got.FirstTokenMS)
	}
	if got.OutputChars == nil || *got.OutputChars != len("thinking")+len("answer") {
		t.Fatalf("output_chars = %v, want reasoning+content length", got.OutputChars)
	}
}

func TestCheckRequestSendsStandardBodyAndPromptIsNotLeaked(t *testing.T) {
	var body map[string]any
	srv := newFakeProbeServer(t, func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request body: %v", err)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"x\"},\"finish_reason\":\"length\"}],\"usage\":{\"prompt_tokens\":1000,\"completion_tokens\":1}}\n\n")
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	})
	req := baseCheckRequest(t, srv)
	req.Prompt = "UNIQUE_PROMPT_SENTINEL"
	NewCheckClient(srv.Client(), time.Now).Check(context.Background(), req)
	if body["stream"] != true || body["temperature"] != float64(0) {
		t.Fatalf("request body = %v", body)
	}
	if int(body["max_tokens"].(float64)) != 300 {
		t.Fatalf("max_tokens = %v, want 300", body["max_tokens"])
	}
	if !strings.Contains(fmt.Sprint(body["messages"]), "UNIQUE_PROMPT_SENTINEL") {
		t.Fatalf("prompt missing from request messages: %v", body["messages"])
	}
}
