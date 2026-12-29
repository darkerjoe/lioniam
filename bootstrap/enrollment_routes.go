// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: bootstrap Enrollment API route registration
// +----------------------------------------------------------------------
package bootstrap

import (
	"github.com/darkerjoe/liongo"
	"github.com/darkerjoe/liongo/core"
	identityinterfaces "github.com/darkerjoe/lioniam/identity/interfaces"
)

func registerEnrollmentRoutes(app *liongo.App, api *identityinterfaces.EnrollmentAPI) error {
	if api == nil {
		return nil
	}
	if err := app.RegisterAction("identity.enrollments.create", api.Create); err != nil {
		return err
	}
	if err := app.RegisterAction("identity.enrollments.sms.start", api.SMSStart); err != nil {
		return err
	}
	if err := app.RegisterAction("identity.enrollments.sms.complete", api.SMSComplete); err != nil {
		return err
	}
	for _, route := range []*core.RouteSpec{
		{
			RouteName: "identity.enrollments.create", ActionName: "identity.enrollments.create",
			Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/identity/enrollments",
		},
		{
			RouteName: "identity.enrollments.sms.start", ActionName: "identity.enrollments.sms.start",
			Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/identity/enrollments/sms/start",
		},
		{
			RouteName: "identity.enrollments.sms.complete", ActionName: "identity.enrollments.sms.complete",
			Protocols: []string{"http"}, Operations: []string{"POST"}, Target: "/v1/identity/enrollments/sms/complete",
		},
	} {
		if err := app.RegisterRoute(route); err != nil {
			return err
		}
	}
	return nil
}
