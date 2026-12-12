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

type partSegment struct {
	text   string
	quoted bool
}

func joinPartSegments(segs []partSegment) string {
	segs = trimOuterUnquoted(segs)
	if len(segs) == 0 {
		return ""
	}
	if len(segs) == 1 {
		return segs[0].text
	}
	var b strings.Builder
	for _, s := range segs {
		b.WriteString(s.text)
	}
	return b.String()
}

func parseField(lex *Lexer) (Field, bool, error) {
	var (
		fieldStart = -1
		hasToken   bool
		sawEquals  bool
		keySegs    []partSegment
		valSegs    []partSegment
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
			f, err := finalizeField(fieldStart, sawEquals, keySegs, valSegs)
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
				valSegs = append(valSegs, partSegment{text: "="})
			}
		case TokenText:
			if !sawEquals {
				keySegs = append(keySegs, partSegment{text: tok.Text})
			} else {
				valSegs = append(valSegs, partSegment{text: tok.Text})
			}
		case TokenQuoted:
			if !sawEquals {
				keySegs = append(keySegs, partSegment{text: tok.Text, quoted: true})
			} else {
				valSegs = append(valSegs, partSegment{text: tok.Text, quoted: true})
			}
		}
	}
}

func trimOuterUnquoted(segs []partSegment) []partSegment {
	for len(segs) > 0 && !segs[0].quoted {
		segs[0].text = strings.TrimLeft(segs[0].text, " \t\r\n")
		if segs[0].text != "" {
			break
		}
		segs = segs[1:]
	}
	for len(segs) > 0 && !segs[len(segs)-1].quoted {
		last := len(segs) - 1
		segs[last].text = strings.TrimRight(segs[last].text, " \t\r\n")
		if segs[last].text != "" {
			break
		}
		segs = segs[:last]
	}
	return segs
}

func finalizeField(pos int, sawEquals bool, keySegs, valSegs []partSegment) (Field, error) {
	keySegs = trimOuterUnquoted(keySegs)

	// Preserve Docker CSV compatibility for full-field quoted entries such as
	// "src=/tmp/a,b" where no unquoted '=' was seen.
	if !sawEquals && len(keySegs) == 1 && keySegs[0].quoted {
		if k, v, ok := strings.Cut(keySegs[0].text, "="); ok {
			k = strings.TrimSpace(k)
			if k == "" {
				return Field{}, &SyntaxError{Pos: pos, Msg: "empty key"}
			}
			return Field{
				Key:      k,
				Value:    v,
				HasValue: true,
				Pos:      pos,
			}, nil
		}
		if keySegs[0].text == "" {
			return Field{}, &SyntaxError{Pos: pos, Msg: "empty field"}
		}
		return Field{Key: keySegs[0].text, Pos: pos}, nil
	}

	key := joinPartSegments(keySegs)
	if key == "" {
		if sawEquals {
			return Field{}, &SyntaxError{Pos: pos, Msg: "empty key"}
		}
		return Field{}, &SyntaxError{Pos: pos, Msg: "empty field"}
	}
	val := joinPartSegments(valSegs)
	return Field{
		Key:      key,
		Value:    val,
		HasValue: sawEquals,
		Pos:      pos,
	}, nil
}
