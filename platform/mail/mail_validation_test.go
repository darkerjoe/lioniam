// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Mail sender validation and message formatting tests
// +----------------------------------------------------------------------
package mail

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
)

func TestMailSenderFactory(t *testing.T) {
	if sender, err := New(Options{}); err != nil {
		t.Fatalf("default backend: %v", err)
	} else if _, ok := sender.(LogSender); !ok {
		t.Fatalf("default sender = %T, want LogSender", sender)
	}
	if sender, err := New(Options{Backend: " LOG "}); err != nil {
		t.Fatalf("log backend: %v", err)
	} else if _, ok := sender.(LogSender); !ok {
		t.Fatalf("log sender = %T, want LogSender", sender)
	}
	if sender, err := New(Options{Backend: "smtp", Host: "smtp.example.com", From: "from@example.com"}); err != nil {
		t.Fatalf("smtp backend: %v", err)
	} else if _, ok := sender.(*SMTPSender); !ok {
		t.Fatalf("smtp sender = %T, want *SMTPSender", sender)
	}
	if _, err := New(Options{Backend: "smtp"}); err == nil {
		t.Fatal("smtp without host must fail")
	}
	if _, err := New(Options{Backend: "carrier-pigeon"}); err == nil {
		t.Fatal("unknown backend must fail")
	}
}

func TestNewSMTPSenderValidation(t *testing.T) {
	if _, err := NewSMTPSender(SMTPOptions{From: "from@example.com"}); err == nil {
		t.Fatal("missing host must fail")
	}
	if _, err := NewSMTPSender(SMTPOptions{Host: "smtp.example.com"}); err == nil {
		t.Fatal("missing from must fail")
	}
	sender, err := NewSMTPSender(SMTPOptions{Host: "smtp.example.com", From: "from@example.com"})
	if err != nil {
		t.Fatalf("NewSMTPSender: %v", err)
	}
	if sender.opts.Port != 587 {
		t.Fatalf("default port = %d, want 587", sender.opts.Port)
	}
	sender, err = NewSMTPSender(SMTPOptions{Host: "smtp.example.com", Port: 2525, From: "from@example.com"})
	if err != nil || sender.opts.Port != 2525 {
		t.Fatalf("custom port sender = %+v, %v", sender, err)
	}
}

func TestMailSenderCancellationAndValidation(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := (LogSender{Logger: logger}).Send(cancelled, Message{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled log send err = %v", err)
	}
	if err := (LogSender{}).Send(context.Background(), Message{To: []string{"a@b"}, Subject: "subject"}); err != nil {
		t.Fatalf("log send: %v", err)
	}

	sender := &SMTPSender{opts: SMTPOptions{Host: "127.0.0.1", Port: 1, From: "from@example.com"}}
	if err := sender.Send(cancelled, Message{To: []string{"a@b"}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled smtp send err = %v", err)
	}
	if err := sender.Send(context.Background(), Message{}); err == nil {
		t.Fatal("empty recipients must fail")
	}
	if err := sender.Send(context.Background(), Message{To: []string{"a@b"}, Subject: "bad\nsubject"}); err == nil {
		t.Fatal("newline subject must fail")
	}
	if err := sender.Send(context.Background(), Message{To: []string{""}}); err == nil {
		t.Fatal("empty recipient must fail")
	}
	if err := sender.Send(context.Background(), Message{To: []string{"bad\rrecipient"}}); err == nil {
		t.Fatal("newline recipient must fail")
	}
}

func TestMailMessageFormatting(t *testing.T) {
	message := buildMessage("from@example.com", []string{"a@example.com", "b@example.com"}, Message{
		Subject: "Subject", Text: "line1\nline2",
	})
	raw := string(message)
	for _, expected := range []string{
		"From: from@example.com\r\n", "To: a@example.com, b@example.com\r\n", "Subject: Subject\r\n",
		"Content-Type: text/plain; charset=UTF-8\r\n", "line1\r\nline2",
	} {
		if !strings.Contains(raw, expected) {
			t.Fatalf("message missing %q: %q", expected, raw)
		}
	}
	html := string(buildMessage("from@example.com", []string{"a@example.com"}, Message{
		Subject: "Subject", Text: "plain", HTML: "<p>html</p>",
	}))
	if !strings.Contains(html, "Content-Type: text/html; charset=UTF-8\r\n") || !strings.Contains(html, "<p>html</p>") {
		t.Fatalf("html message = %q", html)
	}
}

func TestPlainAuth(t *testing.T) {
	auth := &plainAuth{username: "user", password: "pass"}
	method, payload, err := auth.Start(nil)
	if err != nil || method != "PLAIN" || string(payload) != "\x00user\x00pass" {
		t.Fatalf("plain auth start = %q %q %v", method, payload, err)
	}
	if next, err := auth.Next(nil, false); err != nil || next != nil {
		t.Fatalf("plain auth next = %q, %v", next, err)
	}
	if _, err := auth.Next(nil, true); err == nil {
		t.Fatal("unexpected auth challenge must fail")
	}
}
