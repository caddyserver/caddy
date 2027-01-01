// Copyright 2015 Matthew Holt and The Caddy Authors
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

package caddyhttp

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"golang.org/x/net/idna"

	"github.com/caddyserver/caddy/v2"
)

// celMatcherRuntimeString is a string argument with runtime data. Its native
// representation remains a string, including for plugin factories.
type celMatcherRuntimeString struct {
	types.String

	// the argument as a template, with placeholders in place of their values
	template string

	// whether the template has any matcher syntax besides those placeholders
	pattern bool
}

type celMatcherLiteralLibrary struct{}

func (celMatcherLiteralLibrary) LibraryName() string { return "caddy.http.matcher_literals" }

func (celMatcherLiteralLibrary) CompileOptions() []cel.EnvOption {
	return []cel.EnvOption{
		cel.Function("caddyMatcherLiteral", cel.Overload("caddyMatcherLiteral_dyn_string_bool",
			[]*cel.Type{cel.DynType, cel.StringType, cel.BoolType}, cel.DynType,
			cel.FunctionBinding(func(args ...ref.Val) ref.Val {
				template, pattern := string(args[1].(types.String)), bool(args[2].(types.Bool))
				list, ok := args[0].(traits.Lister)
				if !ok {
					return celMatcherMarkRuntime(args[0], template, pattern)
				}
				var elems []ref.Val
				for i := types.Int(0); i < list.Size().(types.Int); i++ {
					elem := celMatcherMarkRuntime(list.Get(i), "", false)
					if types.IsError(elem) {
						return elem
					}
					elems = append(elems, elem)
				}
				return types.NewRefValList(types.DefaultTypeAdapter, elems)
			}))),
	}
}

func (celMatcherLiteralLibrary) ProgramOptions() []cel.ProgramOption { return nil }

func celMatcherMarkRuntime(v ref.Val, template string, pattern bool) ref.Val {
	s, ok := v.(types.String)
	if !ok {
		return types.ValOrErr(v, "matcher argument must be a string")
	}
	if template == "" {
		template = celMatcherEscapeBraces.Replace(string(s))
	}
	return celMatcherRuntimeString{s, template, pattern}
}

// CELMatcherTemplate returns a string argument in a form that is safe to expand
// once with a replacer. If literal is true, the argument has runtime data and no
// matcher syntax, so characters like wildcards in it have no special meaning.
func CELMatcherTemplate(v ref.Val) (template string, literal bool) {
	if s, ok := v.(celMatcherRuntimeString); ok {
		return s.template, !s.pattern
	}
	return v.Value().(string), false
}

func celMatcherIsRuntime(v ref.Val) bool {
	_, ok := v.(celMatcherRuntimeString)
	return ok
}

// celMatcherResolve returns the text of a string argument, and whether to compare
// it literally. If not, it is a template for the matcher. Values containing any
// of the wildcards make it literal, except for environment variables and files,
// which the operator controls.
func celMatcherResolve(v ref.Val, repl *caddy.Replacer, wildcards string) (text string, literal bool) {
	arg, ok := v.(celMatcherRuntimeString)
	if !ok {
		return v.Value().(string), false
	}
	if !arg.pattern {
		return string(arg.String), true
	}
	text, _ = repl.ReplaceFunc(arg.template, func(key string, val any) (any, error) {
		s := caddy.ToString(val)
		if !isOperatorPlaceholder(key) && strings.ContainsAny(s, wildcards) {
			literal = true
		}
		return s, nil
	})
	if literal {
		return text, true
	}
	return celMatcherEscapeBraces.Replace(text), false
}

// CELMatcherArgument preserves literal/template provenance within matcher input.
// Custom matcher macros should apply this to their data argument.
func CELMatcherArgument(eh cel.MacroExprFactory, e ast.Expr) ast.Expr {
	switch e.Kind() {
	case ast.MapKind:
		entries := make([]ast.EntryExpr, 0, len(e.AsMap().Entries()))
		for _, entry := range e.AsMap().Entries() {
			pair := entry.AsMapEntry()
			entries = append(entries, eh.NewMapEntry(
				CELMatcherArgument(eh, pair.Key()), CELMatcherArgument(eh, pair.Value()), pair.IsOptional()))
		}
		return eh.NewMap(entries...)
	case ast.ListKind:
		elems := make([]ast.Expr, 0, len(e.AsList().Elements()))
		for _, elem := range e.AsList().Elements() {
			elems = append(elems, CELMatcherArgument(eh, elem))
		}
		return eh.NewList(elems...)
	case ast.UnspecifiedExprKind, ast.CallKind, ast.ComprehensionKind, ast.IdentKind, ast.LiteralKind, ast.SelectKind, ast.StructKind:
		// String expressions are handled below.
	}
	if celMatcherStaticString(e) {
		return e
	}
	template, pattern, _ := celMatcherTemplate(e)
	return eh.NewCall("caddyMatcherLiteral", e,
		eh.NewLiteral(types.String(template)), eh.NewLiteral(types.Bool(pattern)))
}

// celMatcherTemplate converts a string expression to the equivalent template, if
// there is one. For example, {http.vars.base} + '/*' becomes "{http.vars.base}/*".
// It also returns whether the template has matcher syntax, not counting
// placeholders for runtime data.
func celMatcherTemplate(e ast.Expr) (template string, pattern, ok bool) {
	if isCELStringLiteral(e) {
		s := e.AsLiteral().Value().(string)
		// a placeholder can't start in one string and end in another
		if strings.Count(s, "{") != strings.Count(s, "}") {
			return "", false, false
		}
		return s, strings.ContainsAny(s, `{*?[\%`), true
	}
	if e.Kind() != ast.CallKind {
		return "", false, false
	}
	args := e.AsCall().Args()
	if isCELCaddyPlaceholderCall(e) {
		if len(args) != 2 || !isCELStringLiteral(args[1]) {
			return "", false, false
		}
		name := args[1].AsLiteral().Value().(string)
		if strings.ContainsAny(name, `{}\`) {
			return "", false, false
		}
		return "{" + name + "}", isOperatorPlaceholder(name), true
	}
	if e.AsCall().FunctionName() != operators.Add {
		return "", false, false
	}
	for _, arg := range args {
		argTemplate, argPattern, ok := celMatcherTemplate(arg)
		if !ok {
			return "", false, false
		}
		template += argTemplate
		pattern = pattern || argPattern
	}
	return template, pattern, true
}

func celMatcherStaticString(e ast.Expr) bool {
	if isCELStringLiteral(e) {
		return true
	}
	if e.Kind() != ast.CallKind || e.AsCall().FunctionName() != operators.Add {
		return false
	}
	for _, arg := range e.AsCall().Args() {
		if !celMatcherStaticString(arg) {
			return false
		}
	}
	return true
}

func celMatcherUntag(v ref.Val) ref.Val {
	switch val := v.(type) {
	case celMatcherRuntimeString:
		return val.String
	case traits.Lister:
		var elems []ref.Val
		for i := types.Int(0); i < val.Size().(types.Int); i++ {
			elem := celMatcherUntag(val.Get(i))
			if types.IsError(elem) {
				return elem
			}
			elems = append(elems, elem)
		}
		return types.NewRefValList(types.DefaultTypeAdapter, elems)
	case traits.Mapper:
		entries := make(map[ref.Val]ref.Val)
		for it := val.Iterator(); it.HasNext() == types.True; {
			key := it.Next()
			nativeKey := celMatcherUntag(key)
			if _, exists := entries[nativeKey]; exists {
				return types.NewErr("duplicate matcher map key: %v", nativeKey)
			}
			value := celMatcherUntag(val.Get(key))
			if types.IsError(value) {
				return value
			}
			entries[nativeKey] = value
		}
		return types.NewRefValMap(types.DefaultTypeAdapter, entries)
	}
	return v
}

// celMatchLiteral implements the literal branches of the built-in template
// matchers. Static leaves still go through their normal matcher implementation.
// Other factories receive the same native strings as before.
func celMatchLiteral(matcher any, data ref.Val, r *http.Request) (bool, bool, error) {
	if m, ok := matcher.(MatchVarsRE); ok {
		list, ok := data.(traits.Lister)
		if !ok || list.Size().(types.Int) < 2 {
			return false, false, nil
		}
		key := list.Get(list.Size().(types.Int) - 2)
		if !celMatcherIsRuntime(key) {
			return false, false, nil
		}
		name := key.Value().(string)
		regexpMatcher, ok := m[name]
		if !ok {
			return false, false, nil
		}
		actual, err := celMatcherVarString(GetVar(r.Context(), name))
		if err != nil {
			return false, true, err
		}
		repl := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
		return regexpMatcher.Match(actual, repl), true, nil
	}
	repl, _ := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer) // unset for some plugin matchers
	switch matcher.(type) {
	case MatchPath, MatchHost:
		list, ok := data.(traits.Lister)
		if !ok {
			return false, false, nil
		}
		for i := types.Int(0); i < list.Size().(types.Int); i++ {
			v := list.Get(i)
			if _, ok := v.Value().(string); !ok {
				return false, false, nil
			}
			var match bool
			var err error
			switch matcher.(type) {
			case MatchPath:
				s, literal := celMatcherResolve(v, repl, `*?[\%`)
				if literal {
					match = CleanPath(normalizeWindowsPath(lowerPath(r.URL.Path)), !strings.Contains(s, "//")) ==
						CleanPath(normalizeWindowsPath(lowerPath(s)), !strings.Contains(s, "//"))
				} else {
					m := MatchPath{s}
					if err = m.Provision(caddy.Context{}); err == nil {
						match, err = m.MatchWithError(r)
					}
				}
			case MatchHost:
				s, literal := celMatcherResolve(v, repl, "*")
				if literal {
					host, _, splitErr := splitHostPort(r.Host)
					if splitErr != nil {
						host = r.Host
					}
					normalized, convErr := idna.ToASCII(s)
					if convErr != nil {
						return false, true, convErr
					}
					match = strings.EqualFold(strings.Trim(host, "[]"), normalized)
				} else {
					m := MatchHost{s}
					if err = m.Provision(caddy.Context{}); err == nil {
						match, err = m.MatchWithError(r)
					}
				}
			}
			if match || err != nil {
				return match, true, err
			}
		}
		return false, true, nil
	case MatchHeader, MatchQuery, VarsMatcher:
		mapping, ok := data.(traits.Mapper)
		if !ok {
			return false, false, nil
		}
		var query url.Values
		if _, ok := matcher.(MatchQuery); ok {
			var err error
			query, err = url.ParseQuery(r.URL.RawQuery)
			if err != nil {
				return false, true, nil
			}
			if mapping.Size() == types.Int(0) {
				return len(query) == 0, true, nil
			}
		}
		for it := mapping.Iterator(); it.HasNext() == types.True; {
			key := it.Next()
			name := key.Value().(string)
			value := mapping.Get(key)
			values := []ref.Val{value}
			if list, ok := value.(traits.Lister); ok {
				values = nil
				for i := types.Int(0); i < list.Size().(types.Int); i++ {
					values = append(values, list.Get(i))
				}
			}
			var matched bool
			if _, ok := matcher.(MatchHeader); ok && len(values) == 0 {
				var err error
				matched, err = (MatchHeader{name: []string{}}).MatchWithError(r)
				if err != nil {
					return false, true, err
				}
			}
			for _, v := range values {
				s, literal := celMatcherResolve(v, repl, "*")
				var match bool
				var err error
				switch matcher.(type) {
				case MatchHeader:
					if literal {
						for _, actual := range getHeaderFieldVals(r.Header, name, r.Host, r.TransferEncoding) {
							match = match || actual == s
						}
					} else {
						match, err = (MatchHeader{name: []string{s}}).MatchWithError(r)
					}
				case MatchQuery:
					param, literalKey := celMatcherResolve(key, repl, "")
					if !literalKey {
						param = repl.ReplaceAll(param, "")
					}
					if literal {
						for _, actual := range query[param] {
							match = match || actual == s
						}
					} else {
						for _, actual := range query[param] {
							expanded := repl.ReplaceAll(s, "")
							match = match || actual == expanded || expanded == "*"
						}
					}
				case VarsMatcher:
					// Runtime keys name variables, never placeholders.
					if celMatcherIsRuntime(key) && strings.HasPrefix(name, "{") && strings.HasSuffix(name, "}") {
						expected := s
						if !literal {
							expected = repl.ReplaceAll(s, "")
						}
						actualString, err := celMatcherVarString(GetVar(r.Context(), name))
						if err != nil {
							return false, true, err
						}
						match = actualString == expected
					} else {
						if literal {
							s = celMatcherEscapeBraces.Replace(s)
						}
						match, err = (VarsMatcher{name: []string{s}}).MatchWithError(r)
					}
				}
				if err != nil {
					return false, true, err
				}
				matched = matched || match
			}
			if _, ok := matcher.(VarsMatcher); ok {
				if matched {
					return true, true, nil
				}
			} else if !matched {
				return false, true, nil
			}
		}
		_, vars := matcher.(VarsMatcher)
		return !vars, true, nil
	}
	return false, false, nil
}

var celMatcherEscapeBraces = strings.NewReplacer("{", `\{`, "}", `\}`)

// celMatcherEscapedStrings converts a list of arguments for a matcher that expands
// placeholders in its strings. Strings with runtime data are escaped to prevent that.
func celMatcherEscapedStrings(data ref.Val) ([]string, error) {
	native, err := celMatcherUntag(data).ConvertToNative(stringSliceType)
	if err != nil {
		return nil, err
	}
	strs, list := native.([]string), data.(traits.Lister)
	for i := range strs {
		if celMatcherIsRuntime(list.Get(types.Int(i))) {
			strs[i] = celMatcherEscapeBraces.Replace(strs[i])
		}
	}
	return strs, nil
}

func celMatcherVarString(value any) (string, error) {
	switch v := value.(type) {
	case nil:
		return "", nil
	case string:
		return v, nil
	case fmt.Stringer:
		return v.String(), nil
	case error:
		if bodyLimit, ok := errors.AsType[RequestBodyLimitError](v); ok {
			return "", HandlerError{Err: bodyLimit, StatusCode: bodyLimit.StatusCode()}
		}
		return v.Error(), nil
	}
	return fmt.Sprint(value), nil
}

// isCELStringExpr indicates whether the expression is a supported string expression
func isCELStringExpr(e ast.Expr) bool {
	return isCELStringLiteral(e) || isCELCaddyPlaceholderCall(e) || isCELConcatCall(e)
}

// isCELStringLiteral returns whether the expression is a CEL string literal.
func isCELStringLiteral(e ast.Expr) bool {
	switch e.Kind() {
	case ast.LiteralKind:
		constant := e.AsLiteral()
		switch constant.Type() {
		case types.StringType:
			return true
		}
	case ast.UnspecifiedExprKind, ast.CallKind, ast.ComprehensionKind, ast.IdentKind, ast.ListKind, ast.MapKind, ast.SelectKind, ast.StructKind:
		// appeasing the linter :)
	}
	return false
}

// isCELCaddyPlaceholderCall returns whether the expression is a caddy placeholder call.
func isCELCaddyPlaceholderCall(e ast.Expr) bool {
	switch e.Kind() {
	case ast.CallKind:
		call := e.AsCall()
		if call.FunctionName() == CELPlaceholderFuncName {
			return true
		}
	case ast.UnspecifiedExprKind, ast.ComprehensionKind, ast.IdentKind, ast.ListKind, ast.LiteralKind, ast.MapKind, ast.SelectKind, ast.StructKind:
		// appeasing the linter :)
	}
	return false
}

// isCELConcatCall tests whether the expression is a concat function (+) with string, placeholder, or
// other concat call arguments.
func isCELConcatCall(e ast.Expr) bool {
	switch e.Kind() {
	case ast.CallKind:
		call := e.AsCall()
		if call.Target().Kind() != ast.UnspecifiedExprKind {
			return false
		}
		if call.FunctionName() != operators.Add {
			return false
		}
		for _, arg := range call.Args() {
			if !isCELStringExpr(arg) {
				return false
			}
		}
		return true
	case ast.UnspecifiedExprKind, ast.ComprehensionKind, ast.IdentKind, ast.ListKind, ast.LiteralKind, ast.MapKind, ast.SelectKind, ast.StructKind:
		// appeasing the linter :)
	}
	return false
}

// isCELStringListLiteral returns whether the expression resolves to a list literal
// containing only string constants or a placeholder call.
func isCELStringListLiteral(e ast.Expr) bool {
	switch e.Kind() {
	case ast.ListKind:
		list := e.AsList()
		for _, elem := range list.Elements() {
			if !isCELStringExpr(elem) {
				return false
			}
		}
		return true
	case ast.UnspecifiedExprKind, ast.CallKind, ast.ComprehensionKind, ast.IdentKind, ast.LiteralKind, ast.MapKind, ast.SelectKind, ast.StructKind:
		// appeasing the linter :)
	}
	return false
}
