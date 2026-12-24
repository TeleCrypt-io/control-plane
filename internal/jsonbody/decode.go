// Package jsonbody decodes one JSON value from an upstream response.
package jsonbody

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

var (
	// ErrTrailingData means the response contained more than one JSON value or
	// non-whitespace data after the first value.
	ErrTrailingData = errors.New("JSON body contains trailing data")
)

// DecodeError keeps bounded response data and the underlying read or JSON error.
type DecodeError struct {
	Body      string
	cause     error
	causeText string
}

func (e *DecodeError) Error() string {
	parts := []string{"decode JSON body"}

	if e.causeText != "" {
		parts = append(parts, "cause="+e.causeText)
	}
	return strings.Join(parts, ": ")
}

func (e *DecodeError) Unwrap() error { return e.cause }

func newDecodeError(body []byte, cause error) error {
	return &DecodeError{
		Body:      string(body),
		cause:     cause,
		causeText: "invalid or unreadable response",
	}
}

const defaultMaxBytes int64 = 1 << 20

// Decode bounds the response to 1 MiB, decodes exactly one JSON value into dst,
// and rejects any trailing JSON or data.
func Decode(r io.Reader, dst any) error {
	return DecodeLimit(r, dst, defaultMaxBytes)
}

// DecodeLimit bounds the response to maxBytes, decodes exactly one JSON value into dst,
// and rejects any trailing JSON or data.
func DecodeLimit(r io.Reader, dst any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	body, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return newDecodeError(body, err)
	}

	if int64(len(body)) > maxBytes {
		return newDecodeError(nil, errors.New("JSON response exceeds size limit"))
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(dst); err != nil {
		return newDecodeError(body, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return newDecodeError(body, ErrTrailingData)
		}
		return newDecodeError(body, fmt.Errorf("%w: %v", ErrTrailingData, err))
	}
	return nil
}
