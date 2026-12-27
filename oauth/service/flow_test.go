// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM oauth/service/flow_test
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fakeFlowStore struct {
	record FlowRecord
}

func (f *fakeFlowStore) FindFlow(_ context.Context, requestID string, _ time.Time) (FlowRecord, error) {
	if f.record.RequestID == "" || f.record.RequestID != requestID {
		return FlowRecord{}, ErrFlowNotFound
	}
	return f.record, nil
}

func TestFlowSanitizesBranding(t *testing.T) {
	svc, err := NewFlowService(&fakeFlowStore{record: FlowRecord{
		RequestID: "019b0000-0000-7000-8000-000000000999", AppID: "app-1", AppSlug: "demo", AppName: "Demo",
		BrandingRaw: []byte(`{"display_name":"Demo","primary_color":"#123456","logo_url":"https://example.com/logo.png","script":"alert(1)"}`),
		Scopes:      []string{"openid", "profile"}, ExpiresAt: time.Now().Add(time.Hour),
	}})
	if err != nil {
		t.Fatalf("NewFlowService: %v", err)
	}
	flow, err := svc.Get(context.Background(), "019b0000-0000-7000-8000-000000000999", time.Now())
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if flow.Branding["display_name"] != "Demo" || flow.Branding["primary_color"] != "#123456" {
		t.Fatalf("branding = %#v", flow.Branding)
	}
	if _, exists := flow.Branding["script"]; exists {
		t.Fatal("branding sanitizer kept unsafe field")
	}
	if len(flow.Scopes) != 2 {
		t.Fatalf("scopes = %#v", flow.Scopes)
	}
}

func TestFlowRejectsInvalidRequestID(t *testing.T) {
	svc, err := NewFlowService(&fakeFlowStore{})
	if err != nil {
		t.Fatalf("NewFlowService: %v", err)
	}
	if _, err := svc.Get(context.Background(), "not-a-uuid", time.Now()); !errors.Is(err, ErrFlowNotFound) {
		t.Fatalf("err = %v, want ErrFlowNotFound", err)
	}
}
