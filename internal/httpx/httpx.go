// Package httpx provides shared outbound HTTP clients, bounded private error diagnostics,
// single-value JSON decoding, and host-local advisory file locking for Cashier and Janitor.
package httpx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const defaultMaxBytes int64 = 1 << 20

// ErrTrailingData reports a JSON body with trailing tokens or non-whitespace data.
var ErrTrailingData = errors.New("JSON body contains trailing data")

// NewClient constructs a proxy-free HTTP client with bounded timeouts and redirects disabled.
func NewClient(timeout time.Duration, errPrefix string) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.ResponseHeaderTimeout = timeout
	transport.TLSHandshakeTimeout = timeout
	transport.DialContext = (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New(errPrefix + ": HTTP redirects are disabled")
		},
	}
}

// ReadAndCloseBytes reads at most 1 MiB and always closes body.
func ReadAndCloseBytes(body io.ReadCloser) (data []byte, readErr, closeErr error) {
	data, readErr = io.ReadAll(io.LimitReader(body, defaultMaxBytes))
	closeErr = body.Close()
	return data, readErr, closeErr
}

// ReadAndClose reads at most 1 MiB as text and always closes body.
func ReadAndClose(body io.ReadCloser) (text string, readErr, closeErr error) {
	data, readErr, closeErr := ReadAndCloseBytes(body)
	return string(data), readErr, closeErr
}

// DrainAndClose drains up to 1 MiB so keep-alive connections can be reused, then closes body.
func DrainAndClose(body io.ReadCloser) (readErr, closeErr error) {
	_, readErr = io.Copy(io.Discard, io.LimitReader(body, defaultMaxBytes))
	closeErr = body.Close()
	return readErr, closeErr
}

// WrapCause adds operation context while preserving errors.Is and errors.As unwrapping.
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

// ResponseError holds bounded response details; Error never emits raw upstream payloads.
type ResponseError struct {
	Operation  string
	StatusCode int
	Body       string

	readErr  error
	closeErr error
}

// NewResponseError constructs a status diagnostic from an already-bounded response body.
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

// DecodeError keeps bounded response data without leaking raw payloads in Error().
type DecodeError struct {
	Body  string
	cause error
}

func (e *DecodeError) Error() string {
	return "decode JSON body: cause=invalid or unreadable response"
}

func (e *DecodeError) Unwrap() error { return e.cause }

// Decode bounds r to 1 MiB, decodes one JSON value into dst, and rejects trailing data.
func Decode(r io.Reader, dst any) error {
	return DecodeLimit(r, dst, defaultMaxBytes)
}

// DecodeLimit bounds r to maxBytes, decodes one JSON value into dst, and rejects trailing data.
func DecodeLimit(r io.Reader, dst any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	body, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return &DecodeError{Body: string(body), cause: err}
	}
	if int64(len(body)) > maxBytes {
		return &DecodeError{cause: errors.New("JSON response exceeds size limit")}
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(dst); err != nil {
		return &DecodeError{Body: string(body), cause: err}
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return &DecodeError{Body: string(body), cause: ErrTrailingData}
		}
		return &DecodeError{Body: string(body), cause: fmt.Errorf("%w: %v", ErrTrailingData, err)}
	}
	return nil
}
