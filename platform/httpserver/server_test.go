// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: HTTP server TLS/CIDR restriction tests
// +----------------------------------------------------------------------
package httpserver

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAllowedCIDRs(t *testing.T) {
	server := New(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	}), Options{Addr: ":0", AllowedCIDRs: []string{"127.0.0.0/8"}})
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "10.0.0.1:1234"
	recorder := httptest.NewRecorder()
	server.server.Handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("denied status=%d", recorder.Code)
	}
	request.RemoteAddr = "127.0.0.1:1234"
	recorder = httptest.NewRecorder()
	server.server.Handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("allowed status=%d", recorder.Code)
	}
}

func TestServerConfigurationErrors(t *testing.T) {
	invalidCIDR := New(http.NotFoundHandler(), Options{Addr: ":0", AllowedCIDRs: []string{"not-a-cidr"}})
	if invalidCIDR.configErr == nil {
		t.Fatal("invalid CIDR must fail")
	}
	partialTLS := New(http.NotFoundHandler(), Options{Addr: ":0", TLSCertFile: "cert.pem"})
	if partialTLS.configErr == nil {
		t.Fatal("TLS cert without key must fail")
	}
}
