// Package httpdiag keeps bounded upstream HTTP diagnostics without logging payloads for internal callers.
package httpdiag

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// ReadBody reads at most one MiB. A partial body is retained when the reader fails, and the
// read cause is returned separately.
func ReadBody(body io.Reader) (string, error) {
	data, err := io.ReadAll(io.LimitReader(body, 1<<20))
	return string(data), err
}

// ReadAndCloseBytes reads at most one MiB and always attempts to close it.
func ReadAndCloseBytes(body io.ReadCloser) (data []byte, readErr, closeErr error) {
	data, readErr = io.ReadAll(io.LimitReader(body, 1<<20))
	closeErr = body.Close()
	return data, readErr, closeErr
}

// ReadAndClose reads at most one MiB and always attempts to close it.
func ReadAndClose(body io.ReadCloser) (text string, readErr, closeErr error) {
	data, readErr, closeErr := ReadAndCloseBytes(body)
	return string(data), readErr, closeErr
}

// DrainAndClose is for successful or otherwise irrelevant response bodies whose contents are not
// diagnostics. The body is consumed so the HTTP transport can reuse the connection.
func DrainAndClose(body io.ReadCloser) (readErr, closeErr error) {
	_, readErr = io.Copy(io.Discard, io.LimitReader(body, 1<<20))
	closeErr = body.Close()
	return readErr, closeErr
}

// WrapCause adds operation context while preserving errors.Is and errors.As behavior.
func WrapCause(label string, cause error) error {
	if cause == nil {
		return nil
	}
	return &causeError{label: label, cause: cause}
}

type causeError struct {
	label string
	cause error
}

func (e *causeError) Error() string {
	detail := e.cause.Error()
	if detail == "" {
		return e.label
	}
	return e.label + ": " + detail
}

func (e *causeError) Unwrap() error { return e.cause }

// ResponseError keeps bounded response data and errors; Error never includes payloads.
type ResponseError struct {
	Operation  string
	StatusCode int
	Body       string

	readErr  error
	closeErr error
}

// NewResponseError constructs a diagnostic from an already bounded response.
func NewResponseError(operation string, statusCode int, body string, readErr, closeErr error) error {
	return &ResponseError{
		Operation:  operation,
		StatusCode: statusCode,
		Body:       body,
		readErr:    readErr,
		closeErr:   closeErr,
	}
}

func (e *ResponseError) Error() string {
	parts := []string{e.Operation, fmt.Sprintf("status %d", e.StatusCode)}

	if e.readErr != nil {
		parts = append(parts, "read response body: "+e.readErr.Error())
	}
	if e.closeErr != nil {
		parts = append(parts, "close response body: "+e.closeErr.Error())
	}
	return strings.Join(parts, ": ")
}

func (e *ResponseError) Unwrap() error {
	return errors.Join(e.readErr, e.closeErr)
}
