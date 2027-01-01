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
	"net/http"
	"reflect"
	"slices"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"

	"github.com/caddyserver/caddy/v2"
)

// This file keeps values from requests literal when they are arguments of
// matcher functions. Without that, a request could choose what an expression
// matches, or read secrets with a value like {env.SECRET}, because matchers
// expand placeholders and wildcards in their strings:
//
//   - path('/api/*') has a wildcard, which the matcher needs to see
//   - path({http.request.header.X}) must match only exactly that path,
//     even if the header is * or {env.SECRET}
//   - path({http.vars.base} + '/*') has a wildcard, but the value of the
//     variable must not add another
//
// CEL evaluates all of these to plain strings, so the difference has to be kept
// from the start:
//
//  1. When an expression is parsed, [CELMatcherArgument] wraps arguments with a
//     placeholder in a call of caddyMatcherLiteral. It also passes the argument
//     as a template, like "{http.vars.base}/*", and whether that has syntax.
//  2. For a request, caddyMatcherLiteral returns the evaluated string as a
//     [celMatcherRuntimeString], which remembers the template.
//  3. [CELMatcherRuntimeFunction] creates the matcher with plain strings, which
//     validates them, and then calls [celMatchRuntime] with the remembered ones.
//  4. Matchers with syntax in their strings compare each argument literally, or
//     as a template if its author wrote syntax and the values have none. Either
//     way, it is expanded at most once. [celMatcherResolve] decides that.
//
// Factories that are a [CELMatcherLiteralFactory] do step 4 on their own, with
// [CELMatcherTemplate], or with [celMatcherEscapedStrings] if the matcher already
// expands its strings when it's provisioned.

// CELMatcherArgument preserves literal/template provenance within matcher input.
// Custom matcher macros should apply this to their data argument. It returns e
// with every string that isn't static wrapped in a call of caddyMatcherLiteral.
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
		// string expressions are handled below
	}
	if celMatcherStaticString(e) {
		return e
	}
	template, pattern, _ := celMatcherTemplate(e)
	return eh.NewCall("caddyMatcherLiteral", e,
		eh.NewLiteral(types.String(template)), eh.NewLiteral(types.Bool(pattern)))
}

// CELMatcherStringArgs returns whether all of args are strings that a matcher
// function accepts: literals, placeholders, or several of those joined with +.
//
// EXPERIMENTAL: Subject to change or removal.
func CELMatcherStringArgs(args ...ast.Expr) bool {
	for _, arg := range args {
		if isCELStringLiteral(arg) || isCELCaddyPlaceholderCall(arg) {
			continue
		}
		call := arg.AsCall()
		if call.FunctionName() != operators.Add || !CELMatcherStringArgs(call.Args()...) {
			return false
		}
	}
	return true
}

// isCELStringListLiteral returns whether e is a list literal of strings that
// a matcher function accepts.
func isCELStringListLiteral(e ast.Expr) bool {
	return e.Kind() == ast.ListKind && CELMatcherStringArgs(e.AsList().Elements()...)
}

// isCELStringLiteral returns whether e is a CEL string literal.
func isCELStringLiteral(e ast.Expr) bool {
	_, ok := e.AsLiteral().(types.String)
	return ok
}

// isCELCaddyPlaceholderCall returns whether e is a call of the function that
// placeholders are replaced with.
func isCELCaddyPlaceholderCall(e ast.Expr) bool {
	return e.AsCall().FunctionName() == CELPlaceholderFuncName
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
		// has the wildcards of all matchers, and placeholders
		return s, strings.ContainsAny(s, `{*?[\%`), true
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

// celMatcherStaticString returns whether e is a string without any placeholders.
func celMatcherStaticString(e ast.Expr) bool {
	if isCELStringLiteral(e) {
		return true
	}
	call := e.AsCall()
	return call.FunctionName() == operators.Add && !slices.ContainsFunc(call.Args(), func(arg ast.Expr) bool {
		return !celMatcherStaticString(arg)
	})
}

// celMatcherRuntimeString is a string argument with runtime data, which means
// that it has the value of a placeholder. Strings of any other type were written
// by the author of the expression. Its native representation remains a string,
// including for plugin factories.
type celMatcherRuntimeString struct {
	types.String

	// the argument as a template, with placeholders in place of their values
	template string

	// whether the template has any matcher syntax besides those placeholders
	pattern bool
}

// celMatcherLiteralLibrary has the function caddyMatcherLiteral(argument,
// template, pattern), which returns the argument, or each element if it is a
// list, as a celMatcherRuntimeString. It is a library with a name so that CEL
// adds it only once, as the library of each matcher includes it.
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
				elems := celListElements(list)
				for i, elem := range elems {
					elems[i] = celMatcherMarkRuntime(elem, "", false)
					if types.IsError(elems[i]) {
						return elems[i]
					}
				}
				return types.NewRefValList(types.DefaultTypeAdapter, elems)
			}))),
	}
}

func (celMatcherLiteralLibrary) ProgramOptions() []cel.ProgramOption { return nil }

// celMatcherMarkRuntime returns the string v as a celMatcherRuntimeString. Without
// a template, its text is used as one, with braces escaped.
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

// celMatcherIsRuntime returns whether a string argument has runtime data.
func celMatcherIsRuntime(v ref.Val) bool {
	_, ok := v.(celMatcherRuntimeString)
	return ok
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

// celMatcherEscapeBraces escapes text so that a replacer returns it unchanged.
var celMatcherEscapeBraces = strings.NewReplacer("{", `\{`, "}", `\}`)

// celMatcherEscapedStrings converts a list of arguments for a matcher that expands
// placeholders in its strings. Strings with runtime data are escaped to prevent that.
func celMatcherEscapedStrings(data ref.Val) ([]string, error) {
	native, err := celMatcherUntag(data).ConvertToNative(reflect.TypeFor[[]string]())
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

// celMatcherUntag returns v with plain strings in place of those with runtime
// data, for factories that don't know about them.
func celMatcherUntag(v ref.Val) ref.Val {
	switch val := v.(type) {
	case celMatcherRuntimeString:
		return val.String
	case traits.Lister:
		elems := celListElements(val)
		for i, elem := range elems {
			elems[i] = celMatcherUntag(elem)
			if types.IsError(elems[i]) {
				return elems[i]
			}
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

// celMatchRuntime returns whether r matches matcher, which was made from args.
// Those have runtime data, which must not become matcher syntax. Matchers whose
// strings have a syntax, like wildcards or placeholders, need to be in one of
// the cases here. The cases also apply to plugins that return a matcher of
// exactly these types, which then has to be made from args as they are.
func celMatchRuntime(matcher RequestMatcherWithError, args ref.Val, r *http.Request) (bool, error) {
	repl, _ := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer) // unset for some plugin matchers
	switch matcher.(type) {
	case MatchHost, MatchPath, MatchVarsRE:
		if list, ok := args.(traits.Lister); ok {
			elems := celListElements(list)
			if !slices.ContainsFunc(elems, func(elem ref.Val) bool { return elem.Type() != types.StringType }) {
				return matcher.(celListMatcher).matchCELList(r, repl, elems)
			}
		}
	case MatchHeader, MatchQuery, VarsMatcher:
		if mapping, ok := args.(traits.Mapper); ok {
			var entries []celMapArg
			for it := mapping.Iterator(); it.HasNext() == types.True; {
				key := it.Next()
				value := mapping.Get(key)
				values := []ref.Val{value}
				if list, ok := value.(traits.Lister); ok {
					values = celListElements(list)
				}
				entries = append(entries, celMapArg{key, values})
			}
			return matcher.(celMapMatcher).matchCELMap(r, repl, entries)
		}
	}
	return matcher.MatchWithError(r)
}

// celListMatcher is a matcher made from a list of strings.
type celListMatcher interface {
	// matchCELList is like MatchWithError, but for args, which tell whether
	// they have runtime data, instead of the strings in the matcher.
	matchCELList(r *http.Request, repl *caddy.Replacer, args []ref.Val) (bool, error)
}

// celMapMatcher is like celListMatcher, but for matchers made from a map.
type celMapMatcher interface {
	matchCELMap(r *http.Request, repl *caddy.Replacer, args []celMapArg) (bool, error)
}

// celMapArg is an entry of the map that a matcher is made from. In
// header({'Field': 'value'}), the key is 'Field' and the only value is 'value'.
type celMapArg struct {
	key    ref.Val
	values []ref.Val
}

func (a celMapArg) name() string { return a.key.Value().(string) }

// celMatchAny returns whether any of args matches. It calls matchTemplate for
// those with syntax of the matcher, and matchLiteral for the others, whose text
// must be compared as it is. See celMatcherResolve for the wildcards.
func celMatchAny(args []ref.Val, repl *caddy.Replacer, wildcards string, matchLiteral, matchTemplate func(string) (bool, error)) (bool, error) {
	for _, arg := range args {
		text, literal := celMatcherResolve(arg, repl, wildcards)
		match := matchTemplate
		if literal {
			match = matchLiteral
		}
		if matched, err := match(text); matched || err != nil {
			return matched, err
		}
	}
	return false, nil
}

// celListElements returns the elements of list as a new slice.
func celListElements(list traits.Lister) []ref.Val {
	elems := make([]ref.Val, list.Size().(types.Int))
	for i := range elems {
		elems[i] = list.Get(types.Int(i))
	}
	return elems
}
