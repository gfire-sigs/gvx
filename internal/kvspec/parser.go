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

package kvspec

import "strings"

// Field is one parsed comma-separated entry from a specification.
type Field struct {
	Key      string
	Value    string
	HasValue bool
	Pos      int
}

// Parse lexes and parses a comma-separated specification into Fields.
//
// It accepts bare keys (ro), key=value pairs (src=/tmp/a), value-quoted pairs
// (socket="/tmp/a,b/link.sock" or socket='/tmp/a,b/link.sock'), and
// Docker-style full-field quoted pairs ("src=/tmp/a,b"). Empty specifications
// and empty comma-delimited fields return a *SyntaxError.
func Parse(spec string) ([]Field, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, &SyntaxError{Pos: 0, Msg: "empty specification"}
	}
	lex := NewLexer(spec)
	var fields []Field
	for {
		f, more, err := parseField(lex)
		if err != nil {
			return nil, err
		}
		fields = append(fields, f)
		if !more {
			return fields, nil
		}
	}
}

func parseField(lex *Lexer) (Field, bool, error) {
	var (
		fieldStart          = -1
		hasToken            bool
		sawEquals           bool
		keyQuoted           bool
		keyNonSpaceUnquoted bool
		valQuoted           bool
		keyBuf              strings.Builder
		keyQuotedBuf        strings.Builder
		valBuf              strings.Builder
	)
	for {
		tok, err := lex.Next()
		if err != nil {
			return Field{}, false, err
		}
		if tok.Kind == TokenEOF || tok.Kind == TokenComma {
			if !hasToken {
				return Field{}, false, &SyntaxError{Pos: tok.Pos, Msg: "empty field"}
			}
			f, err := finalizeField(fieldStart, sawEquals, keyQuoted, keyNonSpaceUnquoted, valQuoted, keyBuf.String(), keyQuotedBuf.String(), valBuf.String())
			if err != nil {
				return Field{}, false, err
			}
			return f, tok.Kind == TokenComma, nil
		}
		if !hasToken {
			fieldStart = tok.Pos
			hasToken = true
		}
		switch tok.Kind {
		case TokenEquals:
			if !sawEquals {
				sawEquals = true
			} else {
				valBuf.WriteByte('=')
			}
		case TokenText:
			if !sawEquals {
				if strings.TrimSpace(tok.Text) != "" {
					keyNonSpaceUnquoted = true
				}
				keyBuf.WriteString(tok.Text)
			} else {
				valBuf.WriteString(tok.Text)
			}
		case TokenQuoted:
			if !sawEquals {
				keyQuoted = true
				keyBuf.WriteString(tok.Text)
				keyQuotedBuf.WriteString(tok.Text)
			} else {
				valQuoted = true
				valBuf.WriteString(tok.Text)
			}
		}
	}
}

func finalizeField(pos int, sawEquals, keyQuoted, keyNonSpaceUnquoted, valQuoted bool, rawKey, quotedKey, rawVal string) (Field, error) {
	// Preserve Docker CSV compatibility for full-field quoted entries such as
	// "src=/tmp/a,b" where no unquoted '=' was seen.
	if !sawEquals && keyQuoted && !keyNonSpaceUnquoted {
		if k, v, ok := strings.Cut(quotedKey, "="); ok {
			return Field{
				Key:      strings.TrimSpace(k),
				Value:    v,
				HasValue: true,
				Pos:      pos,
			}, nil
		}
		return Field{Key: quotedKey, Pos: pos}, nil
	}

	key := rawKey
	if !keyQuoted {
		key = strings.TrimSpace(key)
	} else if !keyNonSpaceUnquoted {
		key = quotedKey
	}
	if key == "" && !sawEquals {
		return Field{}, &SyntaxError{Pos: pos, Msg: "empty field"}
	}
	val := rawVal
	if sawEquals && !valQuoted {
		val = strings.TrimSpace(val)
	}
	return Field{
		Key:      key,
		Value:    val,
		HasValue: sawEquals,
		Pos:      pos,
	}, nil
}
