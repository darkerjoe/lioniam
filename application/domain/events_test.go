// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM application/domain/events_test
// +----------------------------------------------------------------------
package domain

import (
	"testing"
	"time"
)

func TestApplicationRecordsLifecycleEvents(t *testing.T) {
	app, err := NewApplication(validApplicationParams())
	if err != nil {
		t.Fatalf("new application: %v", err)
	}
	if len(app.Events()) != 0 {
		t.Fatal("rehydration/creation must not record events implicitly")
	}
	app = app.RecordCreated(testNow)
	if len(app.Events()) != 1 || app.Events()[0].GetName() != "ApplicationCreated" {
		t.Fatalf("unexpected created events: %+v", app.Events())
	}
	updated, err := app.Update(ApplicationUpdate{
		Name: "Event App", TokenEndpointAuthMethod: AuthMethodBasic, RequirePKCE: true,
		AllowedGrantTypes: []string{"authorization_code"}, RedirectURIs: []string{testRedirect},
		AllowedScopes: []string{"openid"}, ClaimPolicy: DefaultClaimPolicy(),
		UpdatedAt: testNow.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("update application: %v", err)
	}
	if events := updated.Events(); len(events) != 2 || events[1].GetName() != "ApplicationUpdated" {
		t.Fatalf("unexpected updated events: %+v", events)
	} else if typed, ok := events[1].(ApplicationEvent); !ok || typed.OutboxEventType() != "application.updated" {
		t.Fatalf("updated event outbox type = %#v", events[1])
	}
	disabled, err := updated.Disable(testNow.Add(2 * time.Minute))
	if err != nil {
		t.Fatalf("disable application: %v", err)
	}
	enabled, err := disabled.Enable(testNow.Add(3 * time.Minute))
	if err != nil {
		t.Fatalf("enable application: %v", err)
	}
	events := enabled.Events()
	if len(events) != 4 {
		t.Fatalf("unexpected lifecycle events: %+v", events)
	}
	for i, want := range []string{"ApplicationCreated", "ApplicationUpdated", "ApplicationDisabled", "ApplicationEnabled"} {
		if events[i].GetName() != want {
			t.Fatalf("event %d = %s, want %s", i, events[i].GetName(), want)
		}
	}
	// 读取事件切片不能影响聚合内部状态。
	events[0] = nil
	if enabled.Events()[0] == nil {
		t.Fatal("application event getter returned shared slice")
	}
}
