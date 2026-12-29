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
		{Name: "auth.session", Methods: []string{"GET"}, Path: "/v1/auth/session", Controller: "auth", Action: "session"},
		{Name: "auth.flow", Methods: []string{"GET"}, Path: "/v1/auth/flow", Controller: "auth", Action: "flow"},
		{Name: "auth.logout", Methods: []string{"POST"}, Path: "/v1/auth/logout", Controller: "auth", Action: "logout"},
		{Name: "auth.activate", Methods: []string{"POST"}, Path: "/v1/auth/activate", Controller: "auth", Action: "activate"},
		{Name: "auth.forgot", Methods: []string{"POST"}, Path: "/v1/auth/forgot", Controller: "auth", Action: "forgot"},
		{Name: "auth.reset", Methods: []string{"POST"}, Path: "/v1/auth/reset", Controller: "auth", Action: "reset"},
		{Name: "auth.methods", Methods: []string{"GET"}, Path: "/v1/auth/methods", Controller: "auth", Action: "methods"},
		{Name: "auth.password.login", Methods: []string{"POST"}, Path: "/v1/auth/password/login", Controller: "auth", Action: "loginpassword"},
		{Name: "auth.sms.start", Methods: []string{"POST"}, Path: "/v1/auth/sms/start", Controller: "auth", Action: "startsms"},
		{Name: "auth.sms.login", Methods: []string{"POST"}, Path: "/v1/auth/sms/login", Controller: "auth", Action: "loginsms"},
		{Name: "auth.wechat.start", Methods: []string{"GET"}, Path: "/v1/auth/wechat/start", Controller: "auth", Action: "startwechat"},
		{Name: "auth.wechat.callback", Methods: []string{"GET"}, Path: "/v1/auth/wechat/callback", Controller: "auth", Action: "wechatcallback"},
		{Name: "auth.handoff", Methods: []string{"GET"}, Path: "/v1/auth/handoff", Controller: "auth", Action: "handoff"},
		{Name: "auth.authenticators", Methods: []string{"GET"}, Path: "/v1/auth/account/authenticators", Controller: "auth", Action: "authenticators"},
		{Name: "auth.authenticators.sms.start", Methods: []string{"POST"}, Path: "/v1/auth/account/authenticators/sms/start", Controller: "auth", Action: "startsmsbinding"},
		{Name: "auth.authenticators.sms.complete", Methods: []string{"POST"}, Path: "/v1/auth/account/authenticators/sms/complete", Controller: "auth", Action: "completesmsbinding"},
		{Name: "auth.authenticators.wechat.start", Methods: []string{"POST"}, Path: "/v1/auth/account/authenticators/wechat/start", Controller: "auth", Action: "startwechatbinding"},
		{Name: "auth.authenticators.wechat.callback", Methods: []string{"GET"}, Path: "/v1/auth/account/authenticators/wechat/callback", Controller: "auth", Action: "wechatbindingcallback"},
		{Name: "auth.authenticators.email.start", Methods: []string{"POST"}, Path: "/v1/auth/account/authenticators/email/start", Controller: "auth", Action: "startemailbinding"},
		{Name: "auth.authenticators.email.complete", Methods: []string{"POST"}, Path: "/v1/auth/account/authenticators/email/complete", Controller: "auth", Action: "completeemailbinding"},
		{Name: "auth.authenticators.delete", Methods: []string{"DELETE"}, Path: "/v1/auth/account/authenticators/{authenticator_id}", Controller: "auth", Action: "removeauthenticator"},
	} {
		dispatcher.Route(route)
	}
	return dispatcher, nil
}
