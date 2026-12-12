// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package kvspec lexes and parses comma-separated key=value CLI specifications
// with quote-based path escaping that preserves Windows backslashes verbatim.
package kvspec

import (
	"fmt"
	"strings"
)

// TokenKind classifies a lexical token produced by Lexer.
type TokenKind int

const (
	TokenEOF TokenKind = iota
	TokenComma
	TokenEquals
	TokenText
	TokenQuoted
)

// Token is a single lexical unit with its starting byte offset in the input.
type Token struct {
	Kind TokenKind
	Text string
	Pos  int
}

// SyntaxError reports a malformed specification with its byte offset.
type SyntaxError struct {
	Pos int
	Msg string
}

func (e *SyntaxError) Error() string {
	return fmt.Sprintf("kvspec: %s at byte %d", e.Msg, e.Pos)
}

// Lexer scans a comma-separated key=value specification into tokens.
//
// Double quotes ("...") and single quotes ('...') at the start of a field or
// value enclose literal text that may contain commas, equals signs, and leading
// or trailing spaces. Doubling the active quote character ("" or ”) emits a
// literal quote. Quotes appearing mid-token inside unquoted text (such as
// apostrophes in /Users/O'Brien/work) are kept as literal text. Backslashes are
// never interpreted as escape characters, so Windows paths such as C:\dir\
// parse verbatim.
type Lexer struct {
	input       string
	pos         int
	atPartStart bool
}

// NewLexer returns a Lexer positioned at the start of input.
func NewLexer(input string) *Lexer {
	return &Lexer{input: input, atPartStart: true}
}

// Next returns the next token from the input stream.
func (l *Lexer) Next() (Token, error) {
	if l.pos >= len(l.input) {
		return Token{Kind: TokenEOF, Pos: l.pos}, nil
	}
	start := l.pos
	switch ch := l.input[l.pos]; ch {
	case ',':
		l.pos++
		l.atPartStart = true
		return Token{Kind: TokenComma, Text: ",", Pos: start}, nil
	case '=':
		l.pos++
		l.atPartStart = true
		return Token{Kind: TokenEquals, Text: "=", Pos: start}, nil
	case '"', '\'':
		if l.atPartStart {
			l.atPartStart = false
			return l.scanQuoted(ch)
		}
		return l.scanText(), nil
	case ' ', '\t':
		if l.atPartStart {
			for l.pos < len(l.input) && (l.input[l.pos] == ' ' || l.input[l.pos] == '\t') {
				l.pos++
			}
			return Token{Kind: TokenText, Text: l.input[start:l.pos], Pos: start}, nil
		}
		return l.scanText(), nil
	default:
		l.atPartStart = false
		return l.scanText(), nil
	}
}

func (l *Lexer) scanQuoted(quote byte) (Token, error) {
	start := l.pos
	l.pos++ // consume opening quote
	var b strings.Builder
	for l.pos < len(l.input) {
		ch := l.input[l.pos]
		if ch == quote {
			if l.pos+1 < len(l.input) && l.input[l.pos+1] == quote {
				b.WriteByte(quote)
				l.pos += 2
				continue
			}
			l.pos++ // consume closing quote
			return Token{Kind: TokenQuoted, Text: b.String(), Pos: start}, nil
		}
		b.WriteByte(ch)
		l.pos++
	}
	return Token{}, &SyntaxError{Pos: start, Msg: fmt.Sprintf("unterminated %c quote", quote)}
}

func (l *Lexer) scanText() Token {
	start := l.pos
	for l.pos < len(l.input) {
		switch l.input[l.pos] {
		case ',', '=':
			return Token{Kind: TokenText, Text: l.input[start:l.pos], Pos: start}
		}
		l.pos++
	}
	return Token{Kind: TokenText, Text: l.input[start:l.pos], Pos: start}
}
