package mail

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

func TestSMTPSenderDialFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	sender, err := NewSMTPSender(SMTPOptions{Host: "127.0.0.1", Port: port, From: "no-reply@example.com"})
	if err != nil {
		t.Fatalf("NewSMTPSender: %v", err)
	}
	err = sender.Send(context.Background(), Message{To: []string{"to@example.com"}, Subject: "SMTP failure"})
	if err == nil {
		t.Fatal("expected SMTP dial failure")
	}
	if !strings.Contains(err.Error(), "mail: dial smtp") {
		t.Fatalf("unexpected SMTP error: %v", err)
	}
}

func TestSMTPSenderCanceledContext(t *testing.T) {
	sender, err := NewSMTPSender(SMTPOptions{Host: "127.0.0.1", Port: 25, From: "no-reply@example.com"})
	if err != nil {
		t.Fatalf("NewSMTPSender: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = sender.Send(ctx, Message{To: []string{"to@example.com"}, Subject: "canceled"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}
