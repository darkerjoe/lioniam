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
	"github.com/darkerjoe/liongo/core"
	"github.com/darkerjoe/liongo/mvc"
	identityinterfaces "github.com/darkerjoe/lioniam/identity/interfaces"
)

// newMVCDispatcher creates the MVC dispatcher and registers the auth controller.
func newMVCDispatcher(controller *identityinterfaces.AuthController, tracer core.Tracer) (*mvc.Dispatcher, error) {
	if controller == nil {
		controller = &identityinterfaces.AuthController{}
	}
	dispatcher := mvc.New(mvc.Options{Tracer: tracer})
	dispatcher.Controller("auth", controller)
	return dispatcher, nil
}
