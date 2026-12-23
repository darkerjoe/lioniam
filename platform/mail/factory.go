// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 按配置创建邮件发送器
// +----------------------------------------------------------------------
package mail

import (
	"fmt"
	"log/slog"
	"strings"
)

// Options 是创建邮件发送器的配置。
type Options struct {
	Backend     string
	Host        string
	Port        int
	User        string
	Password    string
	From        string
	ImplicitTLS bool
	Logger      *slog.Logger
}

// New 根据 backend 创建 Sender；log 仅用于开发/测试。
func New(opts Options) (Sender, error) {
	switch strings.ToLower(strings.TrimSpace(opts.Backend)) {
	case "", "log":
		return LogSender{Logger: opts.Logger}, nil
	case "smtp":
		return NewSMTPSender(SMTPOptions{
			Host:        opts.Host,
			Port:        opts.Port,
			User:        opts.User,
			Password:    opts.Password,
			From:        opts.From,
			ImplicitTLS: opts.ImplicitTLS,
		})
	default:
		return nil, fmt.Errorf("mail: unsupported backend %q", opts.Backend)
	}
}
