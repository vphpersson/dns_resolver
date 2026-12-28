package errors

import (
	"errors"
)

var (
	ErrNoQuestions     = errors.New("no questions")
	ErrUnsupportedMode = errors.New("unsupported mode")
	ErrClosedPool      = errors.New("closed connection pool")
	ErrNoAnswer        = errors.New("no answer from the upstream")
	ErrMultipleServers = errors.New("doq mode takes only one server")
	ErrOverloaded      = errors.New("too many requests are waiting on the upstream")
	ErrAnswerMismatch  = errors.New("answer does not match the question")
)
