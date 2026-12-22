// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 邮件发送抽象、日志假发送器与 SMTP 实现
// +----------------------------------------------------------------------
package mail

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/smtp"
	"strconv"
	"strings"
)

// Message 是一封待发送邮件。
type Message struct {
	To      []string
	Subject string
	Text    string
	HTML    string
}

// Sender 发送邮件；实现必须响应 ctx 取消（SMTP 实现至少检查前置取消）。
type Sender interface {
	Send(ctx context.Context, message Message) error
}

// LogSender 是开发/测试用假发送器，只记录必要元数据，不记录正文。
type LogSender struct {
	Logger *slog.Logger
}

// Send 记录收件人数与主题到 logger。
func (s LogSender) Send(ctx context.Context, message Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.Logger != nil {
		s.Logger.Info("mail: suppressed (log backend)", "recipients", len(message.To), "subject", message.Subject)
	}
	return nil
}

// SMTPOptions 是 SMTP 发送器配置。
type SMTPOptions struct {
	Host     string
	Port     int
	User     string
	Password string
	From     string
}

// SMTPSender 使用 SMTP（STARTTLS + PLAIN AUTH）发送邮件。
type SMTPSender struct {
	opts SMTPOptions
}

// NewSMTPSender 创建 SMTP 发送器。
func NewSMTPSender(opts SMTPOptions) (*SMTPSender, error) {
	if strings.TrimSpace(opts.Host) == "" {
		return nil, fmt.Errorf("mail: smtp host is required")
	}
	if opts.Port <= 0 {
		opts.Port = 587
	}
	if strings.TrimSpace(opts.From) == "" {
		return nil, fmt.Errorf("mail: smtp from address is required")
	}
	return &SMTPSender{opts: opts}, nil
}

// Send 发送一封邮件。
func (s *SMTPSender) Send(ctx context.Context, message Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(message.To) == 0 {
		return fmt.Errorf("mail: at least one recipient is required")
	}
	if strings.ContainsAny(message.Subject, "\r\n") {
		return fmt.Errorf("mail: subject contains invalid newline")
	}
	for _, recipient := range message.To {
		if recipient == "" || strings.ContainsAny(recipient, "\r\n") {
			return fmt.Errorf("mail: invalid recipient")
		}
	}
	address := net.JoinHostPort(s.opts.Host, strconv.Itoa(s.opts.Port))
	client, err := smtp.Dial(address)
	if err != nil {
		return fmt.Errorf("mail: dial smtp: %w", err)
	}
	defer client.Close()
	if ok, _ := client.Extension("STARTTLS"); ok {
		if err := client.StartTLS(&tls.Config{ServerName: s.opts.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return fmt.Errorf("mail: starttls: %w", err)
		}
	}
	if s.opts.User != "" {
		if ok, _ := client.Extension("AUTH"); ok {
			auth := smtp.PlainAuth("", s.opts.User, s.opts.Password, s.opts.Host)
			if err := client.Auth(auth); err != nil {
				return fmt.Errorf("mail: auth: %w", err)
			}
		}
	}
	if err := client.Mail(s.opts.From); err != nil {
		return fmt.Errorf("mail: mail from: %w", err)
	}
	for _, recipient := range message.To {
		if err := client.Rcpt(recipient); err != nil {
			return fmt.Errorf("mail: rcpt: %w", err)
		}
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("mail: data: %w", err)
	}
	if _, err := writer.Write(buildMessage(s.opts.From, message.To, message)); err != nil {
		_ = writer.Close()
		return fmt.Errorf("mail: write data: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("mail: close data: %w", err)
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("mail: quit: %w", err)
	}
	return nil
}

func buildMessage(from string, to []string, message Message) []byte {
	contentType := "text/plain; charset=UTF-8"
	body := message.Text
	if strings.TrimSpace(message.HTML) != "" {
		contentType = "text/html; charset=UTF-8"
		body = message.HTML
	}
	var builder strings.Builder
	_, _ = fmt.Fprintf(&builder, "From: %s\r\n", from)
	_, _ = fmt.Fprintf(&builder, "To: %s\r\n", strings.Join(to, ", "))
	_, _ = fmt.Fprintf(&builder, "Subject: %s\r\n", message.Subject)
	_, _ = fmt.Fprintf(&builder, "MIME-Version: 1.0\r\n")
	_, _ = fmt.Fprintf(&builder, "Content-Type: %s\r\n", contentType)
	builder.WriteString("\r\n")
	builder.WriteString(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n"))
	return []byte(builder.String())
}
