// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: HTTP server lifecycle and middleware coverage tests
// +----------------------------------------------------------------------
package httpserver

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestServerDefaultsAndMiddlewareBranches(t *testing.T) {
	server := New(http.NotFoundHandler(), Options{
		Addr:              ":0",
		AllowedCIDRs:      []string{" 127.0.0.0/8 ", "::1/128"},
		TLSCertFile:       "cert.pem",
		TLSKeyFile:        "key.pem",
		ReadHeaderTimeout: 2 * time.Second,
	})
	if server.configErr != nil {
		t.Fatalf("valid server config error: %v", server.configErr)
	}
	if server.shutdownTimeout != 10*time.Second || server.server.ReadHeaderTimeout != 2*time.Second {
		t.Fatalf("server defaults = %+v", server)
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "127.0.0.1:1234"
	recorder := httptest.NewRecorder()
	server.server.Handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("allowed IP status = %d", recorder.Code)
	}
	request.RemoteAddr = "not-an-ip"
	recorder = httptest.NewRecorder()
	server.server.Handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("invalid IP status = %d", recorder.Code)
	}
	request.RemoteAddr = "[::1%lo0]:1234"
	recorder = httptest.NewRecorder()
	server.server.Handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("zoned IPv6 status = %d", recorder.Code)
	}
	server = New(nil, Options{Addr: ":0"})
	if server.server == nil || server.shutdownTimeout != 10*time.Second {
		t.Fatalf("nil handler server = %+v", server)
	}
}

func TestInstrumentDefaultStatusAndNilHandler(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	metrics := &testMetrics{}
	handler := Instrument(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = rw.Write([]byte("ok"))
	}), InstrumentOptions{Logger: logger, Metrics: metrics, Service: "coverage"})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/coverage", nil))
	if recorder.Code != http.StatusOK || metrics.counters["lioniam_http_requests_total"] != 1 {
		t.Fatalf("instrument default = %d %+v", recorder.Code, metrics.counters)
	}
	notFound := Instrument(nil, InstrumentOptions{})
	recorder = httptest.NewRecorder()
	notFound.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/missing", nil))
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("instrument nil handler status = %d", recorder.Code)
	}
}

func TestServerRunErrorsAndShutdown(t *testing.T) {
	if err := (*Server)(nil).Run(context.Background()); err == nil {
		t.Fatal("nil server Run must fail")
	}
	if err := (&Server{}).Run(context.Background()); err == nil {
		t.Fatal("server without http server must fail")
	}
	invalid := New(http.NotFoundHandler(), Options{Addr: ":0", AllowedCIDRs: []string{"bad"}})
	if err := invalid.Run(context.Background()); err == nil {
		t.Fatal("invalid server config Run must fail")
	}
	bind := New(http.NotFoundHandler(), Options{Addr: "127.0.0.1:bad-port"})
	if err := bind.Run(context.Background()); err == nil {
		t.Fatal("invalid bind address Run must fail")
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()
	server := New(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), Options{Addr: addr, ShutdownTimeout: time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- server.Run(ctx) }()
	deadline := time.Now().Add(3 * time.Second)
	started := false
	for time.Now().Before(deadline) {
		response, err := http.Get("http://" + addr + "/")
		if err == nil {
			_ = response.Body.Close()
			started = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !started {
		cancel()
		t.Fatal("server did not start on reserved address")
	}
	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("graceful shutdown error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not shut down")
	}
}
