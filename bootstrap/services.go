// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: DDD 用例服务注册表装配（M1 为空骨架，M2 起按上下文注册）
// +----------------------------------------------------------------------
package bootstrap

import "github.com/darkerjoe/liongo/ddd"

// newServiceRegistry 创建 DDD Registry；M1 暂不注册业务用例。
func newServiceRegistry() *ddd.Registry {
	return ddd.NewRegistry()
}
