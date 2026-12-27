// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: HTTP Server 启动与优雅退出
// +----------------------------------------------------------------------
package httpserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// Server 包装 http.Server 的启动与优雅退出。
type Server struct {
	server          *http.Server
	shutdownTimeout time.Duration
	tlsCertFile     string
	tlsKeyFile      string
	configErr       error
}

// Options 是 HTTP Server 配置。
type Options struct {
	Addr              string
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	ShutdownTimeout   time.Duration
	ReadHeaderTimeout time.Duration
	TLSCertFile       string
	TLSKeyFile        string
	// AllowedCIDRs restricts direct peer addresses when non-empty.
	AllowedCIDRs []string
}

// New 创建 HTTP Server。
func New(handler http.Handler, opts Options) *Server {
	if opts.ShutdownTimeout <= 0 {
		opts.ShutdownTimeout = 10 * time.Second
	}
	if opts.ReadHeaderTimeout <= 0 {
		opts.ReadHeaderTimeout = 5 * time.Second
	}
	server := &Server{
		server: &http.Server{
			Addr:              opts.Addr,
			Handler:           handler,
			ReadTimeout:       opts.ReadTimeout,
			ReadHeaderTimeout: opts.ReadHeaderTimeout,
			WriteTimeout:      opts.WriteTimeout,
			IdleTimeout:       opts.IdleTimeout,
		},
		shutdownTimeout: opts.ShutdownTimeout,
		tlsCertFile:     opts.TLSCertFile,
		tlsKeyFile:      opts.TLSKeyFile,
	}
	if (opts.TLSCertFile == "") != (opts.TLSKeyFile == "") {
		server.configErr = errors.New("httpserver: TLS cert and key must be set together")
	}
	if len(opts.AllowedCIDRs) > 0 && server.configErr == nil {
		networks := make([]*net.IPNet, 0, len(opts.AllowedCIDRs))
		for _, raw := range opts.AllowedCIDRs {
			_, network, err := net.ParseCIDR(strings.TrimSpace(raw))
			if err != nil {
				server.configErr = fmt.Errorf("httpserver: invalid allowed CIDR %q: %w", raw, err)
				break
			}
			networks = append(networks, network)
		}
		if server.configErr == nil {
			server.server.Handler = allowCIDRs(handler, networks)
		}
	}
	return server
}

func allowCIDRs(next http.Handler, networks []*net.IPNet) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		host := strings.TrimSpace(r.RemoteAddr)
		if parsedHost, _, err := net.SplitHostPort(host); err == nil {
			host = parsedHost
		}
		if zoneIndex := strings.LastIndex(host, "%"); zoneIndex > 0 {
			host = host[:zoneIndex]
		}
		ip := net.ParseIP(host)
		if ip == nil {
			http.Error(rw, "forbidden", http.StatusForbidden)
			return
		}
		for _, network := range networks {
			if network.Contains(ip) {
				next.ServeHTTP(rw, r)
				return
			}
		}
		http.Error(rw, "forbidden", http.StatusForbidden)
	})
}

// Run 启动服务器并阻塞直到 ctx 取消或服务错误；ctx 取消时优雅退出。
func (s *Server) Run(ctx context.Context) error {
	if s == nil || s.server == nil {
		return fmt.Errorf("httpserver: server is nil")
	}
	if s.configErr != nil {
		return s.configErr
	}
	errCh := make(chan error, 1)
	go func() {
		if s.tlsCertFile != "" {
			errCh <- s.server.ListenAndServeTLS(s.tlsCertFile, s.tlsKeyFile)
			return
		}
		errCh <- s.server.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), s.shutdownTimeout)
		defer cancel()
		shutdownErr := s.server.Shutdown(shutdownCtx)
		serveErr := <-errCh
		if shutdownErr != nil {
			return fmt.Errorf("httpserver: shutdown: %w", shutdownErr)
		}
		if errors.Is(serveErr, http.ErrServerClosed) {
			return nil
		}
		return serveErr
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
