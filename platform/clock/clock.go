// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 可注入时钟
// +----------------------------------------------------------------------
package clock

import "time"

// Clock 提供当前时间；业务代码通过接口获取时间，测试可注入假时钟。
type Clock interface {
	Now() time.Time
}

// System 使用系统 UTC 时间。
type System struct{}

// Now 返回当前 UTC 时间。
func (System) Now() time.Time { return time.Now().UTC() }

// Fixed 是测试用固定时钟。
type Fixed struct {
	At time.Time
}

// Now 返回固定时间。
func (f Fixed) Now() time.Time { return f.At }
