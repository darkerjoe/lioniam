package domain

import "errors"

var (
	ErrNotFound        = errors.New("application: not found")
	ErrSecretNotFound  = errors.New("application secret: not found")
	ErrRequestNotFound = errors.New("application request: not found")
	ErrInvalidClient   = errors.New("application: invalid client")
	ErrDisabled        = errors.New("application: disabled")
	ErrAlreadyExists   = errors.New("application: already exists")
	ErrInvalidState    = errors.New("application: invalid state")
	ErrForbidden       = errors.New("application: forbidden")
	ErrSelfReview      = errors.New("application: self review denied")
	ErrInvalidCatalog  = errors.New("application: invalid catalog")
)
