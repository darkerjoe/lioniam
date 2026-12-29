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
	for _, route := range []mvc.Route{
		{Name: "auth.methods", Methods: []string{"GET"}, Path: "/v1/auth/methods", Controller: "auth", Action: "methods"},
		{Name: "auth.sms.start", Methods: []string{"POST"}, Path: "/v1/auth/sms/start", Controller: "auth", Action: "startsms"},
		{Name: "auth.sms.login", Methods: []string{"POST"}, Path: "/v1/auth/sms/login", Controller: "auth", Action: "loginsms"},
		{Name: "auth.wechat.start", Methods: []string{"GET"}, Path: "/v1/auth/wechat/start", Controller: "auth", Action: "startwechat"},
		{Name: "auth.wechat.callback", Methods: []string{"GET"}, Path: "/v1/auth/wechat/callback", Controller: "auth", Action: "wechatcallback"},
		{Name: "auth.handoff", Methods: []string{"GET"}, Path: "/v1/auth/handoff", Controller: "auth", Action: "handoff"},
	} {
		dispatcher.Route(route)
	}
	return dispatcher, nil
}
