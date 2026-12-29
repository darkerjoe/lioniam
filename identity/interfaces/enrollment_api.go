// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/interfaces 应用侧 Enrollment API
// +----------------------------------------------------------------------
package interfaces

import (
	"context"
	"net/http"
	"strings"

	"github.com/darkerjoe/liongo/core"
	identityservice "github.com/darkerjoe/lioniam/identity/service"
	oauthservice "github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/response"
)

// EnrollmentService is the application-facing enrollment contract.
type EnrollmentService interface {
	EnrollPassword(ctx context.Context, input identityservice.EnrollmentPasswordInput) (identityservice.EnrollmentResult, error)
	EnrollWeChat(ctx context.Context, input identityservice.EnrollmentWeChatInput) (identityservice.EnrollmentResult, error)
	StartEnrollmentSMS(ctx context.Context, input identityservice.SMSStartInput) (identityservice.SMSStartResult, error)
	CompleteEnrollmentSMS(ctx context.Context, input identityservice.EnrollmentSMSCompleteInput) (identityservice.EnrollmentResult, error)
}

type EnrollmentCodeIssuer interface {
	IssueEnrollmentCode(ctx context.Context, input oauthservice.EnrollmentCodeInput) (oauthservice.EnrollmentCodeResult, error)
}

type EnrollmentAPI struct {
	Authentication EnrollmentService
	Tokens         TokenVerifier
	Codes          EnrollmentCodeIssuer
}

type enrollmentCreateBody struct {
	Method              string `json:"method"`
	Provider            string `json:"provider"`
	DisplayName         string `json:"display_name"`
	Identifier          string `json:"identifier"`
	Password            string `json:"password"`
	Code                string `json:"code"`
	RequestID           string `json:"request_id"`
	RedirectURI         string `json:"redirect_uri"`
	Scope               string `json:"scope"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	Nonce               string `json:"nonce"`
	Claims              string `json:"claims"`
}

func (a *EnrollmentAPI) Create(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Authentication == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "enrollment service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	if r.Method != http.MethodPost {
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		return response.Fail(http.StatusUnauthorized, 40100, "unauthorized"), nil
	}
	token, err := a.Tokens.VerifyAccessToken(ctx, strings.TrimSpace(header[len("Bearer "):]))
	if err != nil {
		return response.Fail(http.StatusUnauthorized, 40100, "unauthorized"), nil
	}
	if token.SubjectType != "service" || token.ClientID == "" || !hasScope(token.Scope, "iam.enroll") {
		return response.Fail(http.StatusForbidden, 40300, "enrollment is forbidden"), nil
	}
	var body enrollmentCreateBody
	if err := decodeRequiredJSON(r, &body); err != nil {
		return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
	}
	var result identityservice.EnrollmentResult
	switch strings.ToLower(strings.TrimSpace(body.Method)) {
	case "password":
		result, err = a.Authentication.EnrollPassword(ctx, identityservice.EnrollmentPasswordInput{
			ApplicationID: token.ClientID, DisplayName: body.DisplayName, Identifier: body.Identifier,
			Password: body.Password, RequestID: body.RequestID, IP: r.RemoteAddr,
		})
	case "wechat":
		result, err = a.Authentication.EnrollWeChat(ctx, identityservice.EnrollmentWeChatInput{
			ApplicationID: token.ClientID, ProviderKey: body.Provider, DisplayName: body.DisplayName,
			Code: body.Code, RequestID: body.RequestID, IP: r.RemoteAddr,
		})
	default:
		return response.Fail(http.StatusBadRequest, 40000, "unsupported enrollment method"), nil
	}
	if err != nil {
		reply, ok := response.FailDomain(err)
		if ok {
			return reply, nil
		}
		return response.Fail(http.StatusBadRequest, 40000, "enrollment failed"), nil
	}
	return a.enrollmentReply(ctx, token, result, oauthservice.EnrollmentCodeInput{
		RedirectURI: body.RedirectURI, Scope: body.Scope, CodeChallenge: body.CodeChallenge,
		CodeChallengeMethod: body.CodeChallengeMethod, Nonce: body.Nonce, Claims: body.Claims,
	})
}

type enrollmentSMSStartBody struct {
	Phone     string `json:"phone"`
	RequestID string `json:"request_id"`
}

type enrollmentSMSCompleteBody struct {
	ChallengeID         string `json:"challenge_id"`
	Code                string `json:"code"`
	DisplayName         string `json:"display_name"`
	RedirectURI         string `json:"redirect_uri"`
	Scope               string `json:"scope"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	Nonce               string `json:"nonce"`
	Claims              string `json:"claims"`
}

func (a *EnrollmentAPI) SMSStart(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Authentication == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "enrollment service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	if r.Method != http.MethodPost {
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		return response.Fail(http.StatusUnauthorized, 40100, "unauthorized"), nil
	}
	token, err := a.Tokens.VerifyAccessToken(ctx, strings.TrimSpace(header[len("Bearer "):]))
	if err != nil {
		return response.Fail(http.StatusUnauthorized, 40100, "unauthorized"), nil
	}
	if token.SubjectType != "service" || token.ClientID == "" || !hasScope(token.Scope, "iam.enroll") {
		return response.Fail(http.StatusForbidden, 40300, "enrollment is forbidden"), nil
	}
	var body enrollmentSMSStartBody
	if err := decodeRequiredJSON(r, &body); err != nil {
		return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
	}
	result, err := a.Authentication.StartEnrollmentSMS(ctx, identityservice.SMSStartInput{
		ApplicationID: token.ClientID, Phone: body.Phone, RequestID: body.RequestID, IP: r.RemoteAddr,
	})
	if err != nil {
		if reply, ok := response.FailDomain(err); ok {
			return reply, nil
		}
		return response.Fail(http.StatusBadRequest, 40000, "enrollment failed"), nil
	}
	return response.OK(map[string]any{"challenge_id": result.ChallengeID, "expires_at": result.ExpiresAt}), nil
}

func (a *EnrollmentAPI) SMSComplete(ctx context.Context, invocation core.Invocation) (core.Reply, error) {
	if a.Authentication == nil || a.Tokens == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "enrollment service unavailable"), nil
	}
	r, err := rawRequest(invocation)
	if err != nil {
		return response.Fail(http.StatusBadRequest, 40000, err.Error()), nil
	}
	if r.Method != http.MethodPost {
		return response.Fail(http.StatusMethodNotAllowed, 40500, "method not allowed"), nil
	}
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		return response.Fail(http.StatusUnauthorized, 40100, "unauthorized"), nil
	}
	token, err := a.Tokens.VerifyAccessToken(ctx, strings.TrimSpace(header[len("Bearer "):]))
	if err != nil {
		return response.Fail(http.StatusUnauthorized, 40100, "unauthorized"), nil
	}
	if token.SubjectType != "service" || token.ClientID == "" || !hasScope(token.Scope, "iam.enroll") {
		return response.Fail(http.StatusForbidden, 40300, "enrollment is forbidden"), nil
	}
	var body enrollmentSMSCompleteBody
	if err := decodeRequiredJSON(r, &body); err != nil {
		return response.Fail(http.StatusBadRequest, 40000, "invalid request body"), nil
	}
	result, err := a.Authentication.CompleteEnrollmentSMS(ctx, identityservice.EnrollmentSMSCompleteInput{
		ChallengeID: body.ChallengeID, Code: body.Code, DisplayName: body.DisplayName, IP: r.RemoteAddr,
	})
	if err != nil {
		if reply, ok := response.FailDomain(err); ok {
			return reply, nil
		}
		return response.Fail(http.StatusBadRequest, 40000, "enrollment failed"), nil
	}
	return a.enrollmentReply(ctx, token, result, oauthservice.EnrollmentCodeInput{
		RedirectURI: body.RedirectURI, Scope: body.Scope, CodeChallenge: body.CodeChallenge,
		CodeChallengeMethod: body.CodeChallengeMethod, Nonce: body.Nonce, Claims: body.Claims,
	})
}

func (a *EnrollmentAPI) enrollmentReply(
	ctx context.Context,
	token oauthservice.AccessToken,
	result identityservice.EnrollmentResult,
	codeInput oauthservice.EnrollmentCodeInput,
) (core.Reply, error) {
	responseData := enrollmentResponse(result)
	if strings.TrimSpace(codeInput.RedirectURI) == "" && strings.TrimSpace(codeInput.CodeChallenge) == "" {
		return response.OK(responseData), nil
	}
	if a.Codes == nil {
		return response.Fail(http.StatusServiceUnavailable, 50300, "authorization code issuer unavailable"), nil
	}
	codeInput.AppID = token.ClientID
	codeInput.UserID = result.User.ID()
	code, err := a.Codes.IssueEnrollmentCode(ctx, codeInput)
	if err != nil {
		if oauthErr, ok := err.(*oauthservice.OAuthError); ok {
			status := oauthErr.Status
			if status == 0 {
				status = http.StatusBadRequest
			}
			return response.Fail(status, 40000, oauthErr.Description), nil
		}
		return response.Fail(http.StatusBadRequest, 40000, "authorization code issuance failed"), nil
	}
	responseData["authorization_code"] = code.Code
	responseData["authorization_code_expires_at"] = code.ExpiresAt
	responseData["authorization_redirect_uri"] = code.RedirectURI
	responseData["authorization_scope"] = code.Scope
	return response.OK(responseData), nil
}

func enrollmentResponse(result identityservice.EnrollmentResult) map[string]any {
	return map[string]any{
		"user_id": result.User.ID(), "authenticator_id": result.Authenticator.ID,
		"login_ticket": result.LoginTicket, "login_ticket_expires_at": result.LoginTicketExp,
		"request_id": result.RequestID,
	}
}
