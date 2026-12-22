// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: MVC 认证控制器装配
// +----------------------------------------------------------------------
package bootstrap

import (
	"github.com/darkerjoe/liongo/mvc"
	identityinterfaces "github.com/darkerjoe/lioniam/identity/interfaces"
)

// newMVCDispatcher 创建 MVC 派发器并注册 auth 控制器。
func newMVCDispatcher(controller *identityinterfaces.AuthController) (*mvc.Dispatcher, error) {
	if controller == nil {
		controller = &identityinterfaces.AuthController{}
	}
	dispatcher := mvc.New(mvc.Options{})
	dispatcher.Controller("auth", controller)
	return dispatcher, nil
}
