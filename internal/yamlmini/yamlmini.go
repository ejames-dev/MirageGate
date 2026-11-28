// Package yamlmini provides a zero-dependency YAML 1.2 subset and JSON decoder
// tailored for configuration files and OpenAPI 3.x documents.
package yamlmini

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

const (
	maxInputBytes   = 10 << 20 // 10 MiB
	maxNestingDepth = 64
)

type line struct {
	num    int
	indent int
	text   string
}

// Unmarshal parses YAML (or JSON) bytes and decodes them into dst using JSON
// struct tags.
func Unmarshal(data []byte, dst any) error {
	return unmarshalInternal(data, dst, false)
}

// UnmarshalStrict behaves like Unmarshal but rejects unknown fields so
// security-critical configuration typos fail fast.
func UnmarshalStrict(data []byte, dst any) error {
	return unmarshalInternal(data, dst, true)
}

func unmarshalInternal(data []byte, dst any, strict bool) error {
	if len(data) > maxInputBytes {
		return fmt.Errorf("yamlmini: input exceeds maximum size of %d bytes", maxInputBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil
	}
	var encoded []byte
	if trimmed[0] == '{' || trimmed[0] == '[' {
		encoded = trimmed
	} else {
		v, err := Parse(data)
		if err != nil {
			return err
		}
		b, err := json.Marshal(v)
		if err != nil {
			return fmt.Errorf("yamlmini: marshal intermediate json: %w", err)
		}
		encoded = b
	}
	dec := json.NewDecoder(bytes.NewReader(encoded))
	if strict {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("yamlmini: decode into target: %w", err)
	}
	return nil
}

// Parse parses a YAML (or JSON) document into generic Go values
// (map[string]any, []any, string, int64, float64, bool, nil).
func Parse(data []byte) (any, error) {
	if len(data) > maxInputBytes {
		return nil, fmt.Errorf("yamlmini: input exceeds maximum size of %d bytes", maxInputBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return map[string]any{}, nil
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		var out any
		if err := json.Unmarshal(trimmed, &out); err != nil {
			return nil, err
		}
		return out, nil
	}
	lines := tokenizeLines(string(data))
	if len(lines) == 0 {
		return map[string]any{}, nil
	}
	p := &parser{lines: lines}
	val, err := p.parseBlock(lines[0].indent, 0)
	if err != nil {
		return nil, err
	}
	return val, nil
}

func tokenizeLines(input string) []line {
	rawLines := strings.Split(strings.ReplaceAll(input, "\r\n", "\n"), "\n")
	out := make([]line, 0, len(rawLines))
	for i, raw := range rawLines {
		cleaned := stripComment(raw)
		if strings.TrimSpace(cleaned) == "" {
			continue
		}
		if strings.TrimSpace(cleaned) == "---" || strings.TrimSpace(cleaned) == "..." {
			continue
		}
		indent := 0
		for indent < len(cleaned) && cleaned[indent] == ' ' {
			indent++
		}
		out = append(out, line{
			num:    i + 1,
			indent: indent,
			text:   strings.TrimSpace(cleaned[indent:]),
		})
	}
	return out
}

func stripComment(s string) string {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inDouble {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if c == '#' && !inSingle && !inDouble {
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return s[:i]
			}
		}
	}
	return s
}

type parser struct {
	lines []line
	pos   int
}

func (p *parser) parseBlock(baseIndent, depth int) (any, error) {
	if depth > maxNestingDepth {
		return nil, fmt.Errorf("yamlmini: maximum nesting depth (%d) exceeded", maxNestingDepth)
	}
	if p.pos >= len(p.lines) {
		return nil, nil
	}
	cur := p.lines[p.pos]
	if isSeqItem(cur.text) {
		return p.parseSequence(cur.indent, depth+1)
	}
	return p.parseMapping(cur.indent, depth+1)
}

func isSeqItem(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ")
}

func (p *parser) parseSequence(seqIndent, depth int) ([]any, error) {
	if depth > maxNestingDepth {
		return nil, fmt.Errorf("yamlmini: maximum nesting depth (%d) exceeded", maxNestingDepth)
	}
	result := make([]any, 0)
	for p.pos < len(p.lines) {
		cur := p.lines[p.pos]
		if cur.indent < seqIndent {
			break
		}
		if cur.indent > seqIndent {
			return nil, fmt.Errorf("yamlmini: line %d: unexpected indentation in sequence", cur.num)
		}
		if !isSeqItem(cur.text) {
			break
		}
		p.pos++
		rest := strings.TrimSpace(strings.TrimPrefix(cur.text, "-"))
		if rest == "" {
			if p.pos < len(p.lines) && p.lines[p.pos].indent > seqIndent {
				v, err := p.parseBlock(p.lines[p.pos].indent, depth+1)
				if err != nil {
					return nil, err
				}
				result = append(result, v)
			} else {
				result = append(result, nil)
			}
			continue
		}
		if k, vStr, ok := splitKeyValue(rest); ok {
			itemMap := make(map[string]any)
			key := unquoteKey(k)
			if vStr == "" {
				if p.pos < len(p.lines) && p.lines[p.pos].indent > seqIndent+2 {
					nested, err := p.parseBlock(p.lines[p.pos].indent, depth+1)
					if err != nil {
						return nil, err
					}
					itemMap[key] = nested
				} else {
					itemMap[key] = map[string]any{}
				}
			} else {
				val, err := parseScalarOrInline(vStr, depth+1)
				if err != nil {
					return nil, fmt.Errorf("yamlmini: line %d: %w", cur.num, err)
				}
				itemMap[key] = val
			}
			if p.pos < len(p.lines) && p.lines[p.pos].indent > seqIndent && !isSeqItem(p.lines[p.pos].text) {
				extra, err := p.parseMapping(p.lines[p.pos].indent, depth+1)
				if err != nil {
					return nil, err
				}
				for ek, ev := range extra {
					itemMap[ek] = ev
				}
			}
			result = append(result, itemMap)
			continue
		}
		val, err := parseScalarOrInline(rest, depth+1)
		if err != nil {
			return nil, fmt.Errorf("yamlmini: line %d: %w", cur.num, err)
		}
		result = append(result, val)
	}
	return result, nil
}

func (p *parser) parseMapping(mapIndent, depth int) (map[string]any, error) {
	if depth > maxNestingDepth {
		return nil, fmt.Errorf("yamlmini: maximum nesting depth (%d) exceeded", maxNestingDepth)
	}
	result := make(map[string]any)
	for p.pos < len(p.lines) {
		cur := p.lines[p.pos]
		if cur.indent < mapIndent {
			break
		}
		if cur.indent > mapIndent {
			return nil, fmt.Errorf("yamlmini: line %d: unexpected indentation in mapping", cur.num)
		}
		if isSeqItem(cur.text) {
			break
		}
		k, vStr, ok := splitKeyValue(cur.text)
		if !ok {
			return nil, fmt.Errorf("yamlmini: line %d: expected key: value, got %q", cur.num, cur.text)
		}
		key := unquoteKey(k)
		p.pos++
		if vStr == "" {
			if p.pos < len(p.lines) && p.lines[p.pos].indent > mapIndent {
				nested, err := p.parseBlock(p.lines[p.pos].indent, depth+1)
				if err != nil {
					return nil, err
				}
				result[key] = nested
			} else if p.pos < len(p.lines) && p.lines[p.pos].indent == mapIndent && isSeqItem(p.lines[p.pos].text) {
				nested, err := p.parseSequence(mapIndent, depth+1)
				if err != nil {
					return nil, err
				}
				result[key] = nested
			} else {
				result[key] = nil
			}
			continue
		}
		val, err := parseScalarOrInline(vStr, depth+1)
		if err != nil {
			return nil, fmt.Errorf("yamlmini: line %d: %w", cur.num, err)
		}
		result[key] = val
	}
	return result, nil
}

func splitKeyValue(s string) (key string, val string, ok bool) {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inDouble {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if c == ':' && !inSingle && !inDouble {
			if i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
				return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), true
			}
		}
	}
	return "", "", false
}

func unquoteKey(k string) string {
	if len(k) >= 2 && k[0] == '"' && k[len(k)-1] == '"' {
		if u, err := strconv.Unquote(k); err == nil {
			return u
		}
	}
	if len(k) >= 2 && k[0] == '\'' && k[len(k)-1] == '\'' {
		return strings.ReplaceAll(k[1:len(k)-1], "''", "'")
	}
	return k
}

func parseScalarOrInline(s string, depth int) (any, error) {
	if depth > maxNestingDepth {
		return nil, fmt.Errorf("yamlmini: maximum nesting depth (%d) exceeded", maxNestingDepth)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if s == "[]" {
		return []any{}, nil
	}
	if s == "{}" {
		return map[string]any{}, nil
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return parseInlineList(s[1:len(s)-1], depth+1)
	}
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
		return parseInlineMap(s[1:len(s)-1], depth+1)
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return strconv.Unquote(s)
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	}
	switch strings.ToLower(s) {
	case "null", "~":
		return nil, nil
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
		return iv, nil
	}
	if fv, err := strconv.ParseFloat(s, 64); err == nil {
		return fv, nil
	}
	return s, nil
}

func parseInlineList(inner string, depth int) ([]any, error) {
	parts := splitTopLevel(inner, ',')
	out := make([]any, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		v, err := parseScalarOrInline(part, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func parseInlineMap(inner string, depth int) (map[string]any, error) {
	parts := splitTopLevel(inner, ',')
	out := make(map[string]any, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, vStr, ok := splitKeyValue(part)
		if !ok {
			return nil, fmt.Errorf("invalid inline map entry %q", part)
		}
		v, err := parseScalarOrInline(vStr, depth+1)
		if err != nil {
			return nil, err
		}
		out[unquoteKey(k)] = v
	}
	return out, nil
}

func splitTopLevel(s string, sep byte) []string {
	var parts []string
	start := 0
	depth := 0
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inDouble {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle || inDouble {
			continue
		}
		switch c {
		case '[', '{':
			depth++
		case ']', '}':
			if depth > 0 {
				depth--
			}
		case sep:
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}
