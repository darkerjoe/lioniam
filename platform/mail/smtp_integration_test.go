// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Real SMTP protocol sender coverage tests
// +----------------------------------------------------------------------
package mail

import (
	"bufio"
	"context"
	"net"
	"strings"
	"sync"
	"testing"
)

type smtpServerOptions struct {
	advertiseAuth     bool
	authOK            bool
	advertiseStartTLS bool
	rejectMail        bool
	rejectRcpt        bool
	rejectData        bool
	rejectQuit        bool
}

type smtpTestServer struct {
	listener net.Listener
	opts     smtpServerOptions
	closeOne sync.Once
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	wg       sync.WaitGroup
	received []string
	data     string
}

func startSMTPTestServer(t *testing.T, opts smtpServerOptions) *smtpTestServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen smtp: %v", err)
	}
	server := &smtpTestServer{listener: listener, opts: opts, conns: make(map[net.Conn]struct{})}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			server.mu.Lock()
			server.conns[conn] = struct{}{}
			server.mu.Unlock()
			server.wg.Add(1)
			go func(connection net.Conn) {
				defer server.wg.Done()
				defer func() {
					server.mu.Lock()
					delete(server.conns, connection)
					server.mu.Unlock()
					_ = connection.Close()
				}()
				server.handle(connection)
			}(conn)
		}
	}()
	t.Cleanup(server.Close)
	return server
}

func (s *smtpTestServer) Close() {
	s.closeOne.Do(func() {
		_ = s.listener.Close()
		s.mu.Lock()
		for connection := range s.conns {
			_ = connection.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
}

func (s *smtpTestServer) port() int {
	return s.listener.Addr().(*net.TCPAddr).Port
}

func (s *smtpTestServer) recordLine(line string) {
	s.mu.Lock()
	s.received = append(s.received, line)
	s.mu.Unlock()
}

func (s *smtpTestServer) commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.received...)
}

func (s *smtpTestServer) body() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data
}

func (s *smtpTestServer) handle(connection net.Conn) {
	reader := bufio.NewReader(connection)
	writer := bufio.NewWriter(connection)
	write := func(line string) error {
		if _, err := writer.WriteString(line); err != nil {
			return err
		}
		return writer.Flush()
	}
	if err := write("220 fake.local ESMTP\r\n"); err != nil {
		return
	}
	advertise := func() string {
		lines := []string{"250-fake.local\r\n"}
		if s.opts.advertiseStartTLS {
			lines = append(lines, "250-STARTTLS\r\n")
		}
		if s.opts.advertiseAuth {
			lines = append(lines, "250-AUTH PLAIN\r\n")
		}
		lines = append(lines, "250 OK\r\n")
		return strings.Join(lines, "")
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		s.recordLine(line)
		command := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(command, "EHLO"), strings.HasPrefix(command, "HELO"):
			if err := write(advertise()); err != nil {
				return
			}
		case strings.HasPrefix(command, "STARTTLS"):
			if err := write("220 2.0.0 Ready to start TLS\r\n"); err != nil {
				return
			}
			return
		case strings.HasPrefix(command, "AUTH PLAIN"):
			if s.opts.authOK {
				if err := write("235 2.7.0 Authentication successful\r\n"); err != nil {
					return
				}
			} else if err := write("535 5.7.8 Authentication failed\r\n"); err != nil {
				return
			}
		case strings.HasPrefix(command, "MAIL FROM"):
			if s.opts.rejectMail {
				if err := write("550 5.1.0 rejected\r\n"); err != nil {
					return
				}
			} else if err := write("250 OK\r\n"); err != nil {
				return
			}
		case strings.HasPrefix(command, "RCPT TO"):
			if s.opts.rejectRcpt {
				if err := write("550 5.1.1 rejected\r\n"); err != nil {
					return
				}
			} else if err := write("250 OK\r\n"); err != nil {
				return
			}
		case command == "DATA":
			if s.opts.rejectData {
				if err := write("554 5.5.1 rejected\r\n"); err != nil {
					return
				}
				continue
			}
			if err := write("354 End data with <CR><LF>.<CR><LF>\r\n"); err != nil {
				return
			}
			var body strings.Builder
			for {
				dataLine, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				if dataLine == ".\r\n" || dataLine == ".\n" {
					break
				}
				body.WriteString(dataLine)
			}
			s.mu.Lock()
			s.data = body.String()
			s.mu.Unlock()
			if err := write("250 2.0.0 queued\r\n"); err != nil {
				return
			}
		case command == "QUIT":
			if s.opts.rejectQuit {
				_ = write("500 5.5.1 rejected\r\n")
			} else {
				_ = write("221 Bye\r\n")
			}
			return
		case command == "NOOP", command == "RSET":
			if err := write("250 OK\r\n"); err != nil {
				return
			}
		default:
			if err := write("500 5.5.1 unknown command\r\n"); err != nil {
				return
			}
		}
	}
}

func TestSMTPSenderPlainDelivery(t *testing.T) {
	server := startSMTPTestServer(t, smtpServerOptions{})
	sender, err := NewSMTPSender(SMTPOptions{
		Host: "127.0.0.1", Port: server.port(), From: "from@example.com",
	})
	if err != nil {
		t.Fatalf("NewSMTPSender: %v", err)
	}
	err = sender.Send(context.Background(), Message{
		To: []string{"first@example.com", "second@example.com"}, Subject: "Delivery", Text: "line1\nline2",
	})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	server.Close()
	body := server.body()
	if !strings.Contains(body, "Subject: Delivery\r\n") || !strings.Contains(body, "line1\r\nline2") ||
		!strings.Contains(body, "To: first@example.com, second@example.com\r\n") {
		t.Fatalf("delivered body = %q", body)
	}
	commands := strings.Join(server.commands(), "\n")
	if !strings.Contains(commands, "MAIL FROM:<from@example.com>") || !strings.Contains(commands, "RCPT TO:<first@example.com>") ||
		!strings.Contains(commands, "RCPT TO:<second@example.com>") || !strings.Contains(commands, "QUIT") {
		t.Fatalf("delivered commands = %q", commands)
	}
}

func TestSMTPSenderAuthPaths(t *testing.T) {
	success := startSMTPTestServer(t, smtpServerOptions{advertiseAuth: true, authOK: true})
	sender, err := NewSMTPSender(SMTPOptions{
		Host: "127.0.0.1", Port: success.port(), From: "from@example.com", User: "user", Password: "pass",
	})
	if err != nil {
		t.Fatalf("NewSMTPSender: %v", err)
	}
	if err := sender.Send(context.Background(), Message{To: []string{"to@example.com"}, Subject: "Auth"}); err != nil {
		t.Fatalf("authenticated Send: %v", err)
	}
	success.Close()
	if commands := strings.Join(success.commands(), "\n"); !strings.Contains(commands, "AUTH PLAIN") {
		t.Fatalf("AUTH command missing: %q", commands)
	}
	failure := startSMTPTestServer(t, smtpServerOptions{advertiseAuth: true})
	sender, err = NewSMTPSender(SMTPOptions{
		Host: "127.0.0.1", Port: failure.port(), From: "from@example.com", User: "user", Password: "wrong",
	})
	if err != nil {
		t.Fatalf("NewSMTPSender: %v", err)
	}
	if err := sender.Send(context.Background(), Message{To: []string{"to@example.com"}}); err == nil || !strings.Contains(err.Error(), "auth") {
		t.Fatalf("auth failure err = %v", err)
	}
}

func TestSMTPSenderProtocolFailures(t *testing.T) {
	tests := []struct {
		name string
		opts smtpServerOptions
		want string
	}{
		{"starttls", smtpServerOptions{advertiseStartTLS: true}, "starttls"},
		{"mail from", smtpServerOptions{rejectMail: true}, "mail from"},
		{"rcpt", smtpServerOptions{rejectRcpt: true}, "rcpt"},
		{"data", smtpServerOptions{rejectData: true}, "data"},
		{"quit", smtpServerOptions{rejectQuit: true}, "quit"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := startSMTPTestServer(t, test.opts)
			sender, err := NewSMTPSender(SMTPOptions{Host: "127.0.0.1", Port: server.port(), From: "from@example.com"})
			if err != nil {
				t.Fatalf("NewSMTPSender: %v", err)
			}
			err = sender.Send(context.Background(), Message{To: []string{"to@example.com"}, Subject: "failure"})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Send err = %v, want %q", err, test.want)
			}
		})
	}
}

func TestSMTPSenderDialFailures(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	sender, err := NewSMTPSender(SMTPOptions{Host: "127.0.0.1", Port: port, From: "from@example.com"})
	if err != nil {
		t.Fatalf("NewSMTPSender: %v", err)
	}
	if err := sender.Send(context.Background(), Message{To: []string{"to@example.com"}}); err == nil || !strings.Contains(err.Error(), "dial smtp") {
		t.Fatalf("plain dial error = %v", err)
	}
	tlsSender, err := NewSMTPSender(SMTPOptions{
		Host: "127.0.0.1", Port: port, From: "from@example.com", ImplicitTLS: true,
	})
	if err != nil {
		t.Fatalf("NewSMTPSender TLS: %v", err)
	}
	if err := tlsSender.Send(context.Background(), Message{To: []string{"to@example.com"}}); err == nil || !strings.Contains(err.Error(), "dial smtp tls") {
		t.Fatalf("implicit TLS dial error = %v", err)
	}
}
