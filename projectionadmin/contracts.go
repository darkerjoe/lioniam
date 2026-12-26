// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Compile-time checks for generic ops/admin adapters
// +----------------------------------------------------------------------
package projectionadmin

import "github.com/darkerjoe/liongo/ops/admin"

var (
	_ admin.Authorizer = (*Authorizer)(nil)
	_ admin.Auditor    = (*Auditor)(nil)
)
