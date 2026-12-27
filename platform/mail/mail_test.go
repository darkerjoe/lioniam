// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM platform/mail/mail_test
// +----------------------------------------------------------------------
package mail

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/smtp"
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

func TestPlainAuthForImplicitTLS(t *testing.T) {
	auth := &plainAuth{username: "user@example.com", password: "test-auth-code"}
	mechanism, payload, err := auth.Start(&smtp.ServerInfo{Name: "smtp.163.com", TLS: false})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if mechanism != "PLAIN" || string(payload) != "\x00user@example.com\x00test-auth-code" {
		t.Fatalf("unexpected PLAIN payload: mechanism=%q payload=%q", mechanism, payload)
	}
	if _, err := auth.Next(nil, true); err == nil {
		t.Fatal("expected error for unexpected auth challenge")
	}
}

func TestSMTPSenderMailFromFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		_, _ = fmt.Fprint(conn, "220 localhost ESMTP\r\n")
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				_, _ = fmt.Fprint(conn, "250-localhost\r\n250 OK\r\n")
			case strings.HasPrefix(line, "HELO"):
				_, _ = fmt.Fprint(conn, "250 OK\r\n")
			case strings.HasPrefix(line, "MAIL FROM"):
				_, _ = fmt.Fprint(conn, "451 temporary failure\r\n")
				return
			default:
				_, _ = fmt.Fprint(conn, "250 OK\r\n")
			}
		}
	}()

	port := listener.Addr().(*net.TCPAddr).Port
	sender, err := NewSMTPSender(SMTPOptions{Host: "127.0.0.1", Port: port, From: "no-reply@example.com"})
	if err != nil {
		t.Fatalf("NewSMTPSender: %v", err)
	}
	err = sender.Send(context.Background(), Message{To: []string{"to@example.com"}, Subject: "SMTP protocol failure"})
	if err == nil {
		t.Fatal("expected SMTP MAIL FROM failure")
	}
	if !strings.Contains(err.Error(), "mail: mail from") {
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
