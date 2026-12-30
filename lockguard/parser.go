package main

import (
	"regexp"
	"strings"
	"unicode"
)

// Statement represents a single parsed SQL statement with exact 1-based line metadata.
type Statement struct {
	File        string
	StartLine   int
	EndLine     int
	SQL         string          // Original trimmed SQL statement (without trailing semicolon)
	CleanSQL    string          // Comment-stripped SQL with normalized single spaces for analysis
	IgnoreAll   bool            // True if "-- lockguard:ignore" (no specific rule IDs) applies
	IgnoreRules map[string]bool // Specific rule IDs ignored (e.g., "LG001": true)
}

// ShouldIgnore reports whether the given rule ID is suppressed for this statement.
func (s Statement) ShouldIgnore(ruleID string) bool {
	if s.IgnoreAll {
		return true
	}
	if s.IgnoreRules == nil {
		return false
	}
	return s.IgnoreRules[strings.ToUpper(ruleID)]
}

var ignoreDirectiveRe = regexp.MustCompile(`(?i)lockguard:ignore\b(.*)$`)
var ruleIDRe = regexp.MustCompile(`(?i)\bLG\d{3}\b`)

type pendingIgnore struct {
	all   bool
	rules map[string]bool
}

func (p *pendingIgnore) merge(all bool, rules []string) {
	if all {
		p.all = true
		return
	}
	if p.rules == nil {
		p.rules = make(map[string]bool)
	}
	for _, r := range rules {
		p.rules[strings.ToUpper(r)] = true
	}
}

func (p *pendingIgnore) applyTo(s *Statement) {
	if p.all {
		s.IgnoreAll = true
	}
	if len(p.rules) > 0 {
		if s.IgnoreRules == nil {
			s.IgnoreRules = make(map[string]bool)
		}
		for k, v := range p.rules {
			s.IgnoreRules[k] = v
		}
	}
}

func (p *pendingIgnore) reset() {
	p.all = false
	p.rules = nil
}

func parseIgnoreComment(commentBody string) (found bool, all bool, rules []string) {
	m := ignoreDirectiveRe.FindStringSubmatch(commentBody)
	if m == nil {
		return false, false, nil
	}
	rest := strings.TrimSpace(m[1])
	ids := ruleIDRe.FindAllString(rest, -1)
	if len(ids) == 0 {
		return true, true, nil
	}
	return true, false, ids
}

// ParseSQL splits a SQL file into individual statements while tracking exact 1-based line numbers.
// It properly handles:
//   - -- single-line comments (including -- lockguard:ignore directives)
//   - /* ... */ block comments (including PostgreSQL nested block comments)
//   - '...' single-quoted string literals (with '' and E'...' backslash escapes)
//   - "..." double-quoted identifiers (with "" escapes)
//   - $tag$...$tag$ dollar-quoted blocks (including $$...$$)
//   - CRLF (\r\n) and LF (\n) line endings
func ParseSQL(file, content string) []Statement {
	// Normalize CRLF and CR line endings to LF for deterministic line counting.
	src := strings.ReplaceAll(content, "\r\n", "\n")
	src = strings.ReplaceAll(src, "\r", "\n")

	n := len(src)
	line := 1

	var statements []Statement
	var rawBuf strings.Builder
	var cleanBuf strings.Builder
	var pending pendingIgnore
	var stmtIgnore pendingIgnore

	inStmt := false
	startLine := 1
	endLine := 1
	lastStmtLine := 0

	flush := func() {
		raw := strings.TrimSpace(rawBuf.String())
		clean := normalizeWhitespace(cleanBuf.String())
		if clean != "" {
			st := Statement{
				File:      file,
				StartLine: startLine,
				EndLine:   endLine,
				SQL:       raw,
				CleanSQL:  clean,
			}
			stmtIgnore.applyTo(&st)
			statements = append(statements, st)
			lastStmtLine = endLine
		}
		rawBuf.Reset()
		cleanBuf.Reset()
		stmtIgnore.reset()
		inStmt = false
	}

	markTokenStart := func() {
		if !inStmt {
			inStmt = true
			startLine = line
			endLine = line
			// Consume any pending ignore directive attached to this upcoming statement.
			if pending.all || len(pending.rules) > 0 {
				stmtIgnore.merge(pending.all, mapKeys(pending.rules))
				pending.reset()
			}
		} else {
			endLine = line
		}
	}

	for i := 0; i < n; {
		ch := src[i]

		// Line comment: -- ...
		if ch == '-' && i+1 < n && src[i+1] == '-' {
			j := i + 2
			for j < n && src[j] != '\n' {
				j++
			}
			commentText := src[i+2 : j]
			if found, all, rules := parseIgnoreComment(commentText); found {
				if inStmt {
					stmtIgnore.merge(all, rules)
				} else if len(statements) > 0 && lastStmtLine == line {
					// Trailing inline comment on the same line right after `;`.
					var inline pendingIgnore
					inline.merge(all, rules)
					inline.applyTo(&statements[len(statements)-1])
				} else {
					pending.merge(all, rules)
				}
			}
			if inStmt {
				rawBuf.WriteString(src[i:j])
				cleanBuf.WriteByte(' ')
			}
			i = j
			continue
		}

		// Block comment: /* ... */ (supports nesting)
		if ch == '/' && i+1 < n && src[i+1] == '*' {
			depth := 1
			j := i + 2
			for j < n && depth > 0 {
				if src[j] == '/' && j+1 < n && src[j+1] == '*' {
					depth++
					j += 2
					continue
				}
				if src[j] == '*' && j+1 < n && src[j+1] == '/' {
					depth--
					j += 2
					continue
				}
				if src[j] == '\n' {
					line++
				}
				j++
			}
			commentBody := src[i+2 : j]
			if depth == 0 && len(commentBody) >= 2 {
				commentBody = commentBody[:len(commentBody)-2]
			}
			if found, all, rules := parseIgnoreComment(commentBody); found {
				if inStmt {
					stmtIgnore.merge(all, rules)
				} else {
					pending.merge(all, rules)
				}
			}
			if inStmt {
				rawBuf.WriteString(src[i:j])
				cleanBuf.WriteByte(' ')
				endLine = line
			}
			i = j
			continue
		}

		// Dollar-quoted string: $tag$ ... $tag$
		if ch == '$' {
			if tag, ok := scanDollarTag(src, i); ok {
				markTokenStart()
				tagEnd := i + len(tag)
				closeIdx := strings.Index(src[tagEnd:], tag)
				var j int
				if closeIdx >= 0 {
					j = tagEnd + closeIdx + len(tag)
				} else {
					j = n
				}
				segment := src[i:j]
				line += strings.Count(segment, "\n")
				rawBuf.WriteString(segment)
				cleanBuf.WriteString(segment)
				endLine = line
				i = j
				continue
			}
		}

		// Single-quoted string: '...' or E'...'
		if ch == '\'' {
			escapeBackslash := false
			if i > 0 && (src[i-1] == 'e' || src[i-1] == 'E') {
				if i == 1 || !isIdentChar(src[i-2]) {
					escapeBackslash = true
				}
			}
			markTokenStart()
			j := i + 1
			for j < n {
				c := src[j]
				if c == '\n' {
					line++
				}
				if escapeBackslash && c == '\\' && j+1 < n {
					if src[j+1] == '\n' {
						line++
					}
					j += 2
					continue
				}
				if c == '\'' {
					if j+1 < n && src[j+1] == '\'' {
						j += 2
						continue
					}
					j++
					break
				}
				j++
			}
			segment := src[i:j]
			rawBuf.WriteString(segment)
			cleanBuf.WriteString(segment)
			endLine = line
			i = j
			continue
		}

		// Double-quoted identifier: "..."
		if ch == '"' {
			markTokenStart()
			j := i + 1
			for j < n {
				c := src[j]
				if c == '\n' {
					line++
				}
				if c == '"' {
					if j+1 < n && src[j+1] == '"' {
						j += 2
						continue
					}
					j++
					break
				}
				j++
			}
			segment := src[i:j]
			rawBuf.WriteString(segment)
			cleanBuf.WriteString(segment)
			endLine = line
			i = j
			continue
		}

		// Statement terminator
		if ch == ';' {
			if inStmt {
				endLine = line
				flush()
			}
			i++
			continue
		}

		// Whitespace
		if ch == '\n' {
			if inStmt {
				rawBuf.WriteByte('\n')
				cleanBuf.WriteByte(' ')
			}
			line++
			i++
			continue
		}
		if unicode.IsSpace(rune(ch)) {
			if inStmt {
				rawBuf.WriteByte(ch)
				cleanBuf.WriteByte(' ')
			}
			i++
			continue
		}

		// Normal SQL token character
		markTokenStart()
		rawBuf.WriteByte(ch)
		cleanBuf.WriteByte(ch)
		i++
	}

	if inStmt {
		flush()
	}

	return statements
}

func scanDollarTag(src string, start int) (string, bool) {
	if start >= len(src) || src[start] != '$' {
		return "", false
	}
	if start+1 < len(src) && src[start+1] == '$' {
		return "$$", true
	}
	j := start + 1
	if j >= len(src) || !isIdentStart(src[j]) {
		return "", false
	}
	j++
	for j < len(src) && isIdentChar(src[j]) {
		j++
	}
	if j < len(src) && src[j] == '$' {
		return src[start : j+1], true
	}
	return "", false
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isIdentChar(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9')
}

func normalizeWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func mapKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}
