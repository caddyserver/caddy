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
	"reflect"
	"slices"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/interpreter"
	"cel.dev/cel-go/interpreter/functions"
	"cel.dev/cel-go/parser"

	"github.com/caddyserver/caddy/v2"
)

// CELLibraryProducer provide CEL libraries that expose a Matcher
// implementation as a first class function within the CEL expression
// matcher.
type CELLibraryProducer interface {
	// CELLibrary creates a cel.Library which makes it possible to use the
	// target object within CEL expression matchers.
	CELLibrary(caddy.Context) (cel.Library, error)
}

// celListFunction returns a library with a function that takes one or more
// strings, like path('/a', '/b'). Parameter funcName is the name of the
// generated function.
func celListFunction(name, funcName string, newMatcher func(args []string) (RequestMatcherWithError, error)) (cel.Library, error) {
	return CELMatcherImpl(name, funcName, []*cel.Type{cel.ListType(cel.StringType)}, celListFactory(newMatcher))
}

// celEscapedListFunction is like celListFunction, but for matchers which expand
// placeholders in their strings when they are provisioned. Strings with runtime
// data are escaped to prevent that.
func celEscapedListFunction(name, funcName string, newMatcher func(args []string) (RequestMatcherWithError, error)) (cel.Library, error) {
	return CELMatcherImpl(name, funcName, []*cel.Type{cel.ListType(cel.StringType)}, CELMatcherLiteralFactory(func(data ref.Val) (RequestMatcherWithError, error) {
		args, err := celMatcherEscapedStrings(data)
		if err != nil {
			return nil, err
		}
		return newMatcher(args)
	}))
}

// celMapFunction returns a library with a function that takes a map, like
// header({'Field': 'value', 'Other-Field': ['a', 'b']}). Parameter funcName is
// the name of the generated function.
func celMapFunction(name, funcName string, newMatcher func(args map[string][]string) (RequestMatcherWithError, error)) (cel.Library, error) {
	return CELMatcherImpl(name, funcName, []*cel.Type{CELTypeJSON}, func(data ref.Val) (RequestMatcherWithError, error) {
		args, err := CELValueToMapStrList(data)
		if err != nil {
			return nil, err
		}
		return newMatcher(args)
	})
}

// celStringsFunction returns a library with a function that takes at least
// minArgs and at most maxArgs strings, like protocol('https'). There is a
// generated function for each number of arguments: <name>_request_string,
// <name>_request_string_string, and so on.
func celStringsFunction(name string, minArgs, maxArgs int, newMatcher func(args []string) (RequestMatcherWithError, error)) (cel.Library, error) {
	var envOptions []cel.EnvOption
	var programOptions []cel.ProgramOption
	for n := minArgs; n <= maxArgs; n++ {
		factory := celListFactory(newMatcher)
		if n == 1 {
			// CEL passes a single argument as it is, not in a list
			factory = func(data ref.Val) (RequestMatcherWithError, error) {
				arg, ok := data.(types.String)
				if !ok { // the value of a placeholder can be a list
					return nil, fmt.Errorf("%s argument was not a string", name)
				}
				return newMatcher([]string{string(arg)})
			}
		}
		lib, err := CELMatcherImpl(name, name+"_request"+strings.Repeat("_string", n),
			slices.Repeat([]*cel.Type{cel.StringType}, n), factory)
		if err != nil {
			return nil, err
		}
		envOptions = append(envOptions, lib.CompileOptions()...)
		programOptions = append(programOptions, lib.ProgramOptions()...)
	}
	return NewMatcherCELLibrary(envOptions, programOptions), nil
}

// celRegexpFunction returns a library with a function for a regexp matcher. It
// takes numArgs strings after an optional name for the capture groups, which
// is the name of the expression matcher by default.
func celRegexpFunction(ctx caddy.Context, name string, numArgs int, newMatcher func(regexpName string, args []string) (RequestMatcherWithError, error)) (cel.Library, error) {
	return celStringsFunction(name, numArgs, numArgs+1, func(args []string) (RequestMatcherWithError, error) {
		var regexpName string
		if len(args) > numArgs {
			regexpName, args = args[0], args[1:]
		}
		if regexpName == "" {
			regexpName = ctx.Value(MatcherNameCtxKey).(string)
		}
		return newMatcher(regexpName, args)
	})
}

// celListFactory returns a factory for matchers that are made from a CEL list
// of strings.
func celListFactory(newMatcher func(args []string) (RequestMatcherWithError, error)) CELMatcherWithErrorFactory {
	return func(data ref.Val) (RequestMatcherWithError, error) {
		args, err := data.ConvertToNative(reflect.TypeFor[[]string]())
		if err != nil {
			return nil, err
		}
		return newMatcher(args.([]string))
	}
}

// CELMatcherImpl creates a new cel.Library based on the following pieces of
// data:
//
//   - macroName: the function name to be used within CEL. This will be a macro
//     and not a function proper.
//   - funcName: the function overload name generated by the CEL macro used to
//     represent the matcher.
//   - matcherDataTypes: the argument types to the macro.
//   - fac: a matcherFactory implementation which converts from CEL constant
//     values to a Matcher instance.
//
// Note, macro names and function names must not collide with other macros or
// functions exposed within CEL expressions, or an error will be produced
// during the expression matcher plan time.
//
// The existing CELMatcherImpl support methods are configured to support a
// limited set of function signatures. For strong type validation you may need
// to provide a custom macro which does a more detailed analysis of the CEL
// literal provided to the macro as an argument.
func CELMatcherImpl(macroName, funcName string, matcherDataTypes []*cel.Type, fac any) (cel.Library, error) {
	typeNames := make([]string, len(matcherDataTypes))
	onlyStrings := true
	for i, dataType := range matcherDataTypes {
		typeNames[i] = dataType.String()
		onlyStrings = onlyStrings && typeNames[i] == "string"
	}

	var macro cel.Macro
	var argType *cel.Type
	switch signature := strings.Join(typeNames, ", "); {
	case signature == "list(string)":
		macro = parser.NewGlobalVarArgMacro(macroName, celMatcherStringListMacroExpander(funcName))
		argType = cel.ListType(cel.StringType)
	case signature == "string":
		macro = parser.NewGlobalMacro(macroName, 1, celMatcherStringMacroExpander(funcName))
		argType = cel.StringType
	case onlyStrings && len(matcherDataTypes) > 1:
		macro = parser.NewGlobalMacro(macroName, len(matcherDataTypes), celMatcherStringListMacroExpander(funcName))
		argType = cel.ListType(cel.StringType)
	case signature == CELTypeJSON.String():
		macro = parser.NewGlobalMacro(macroName, 1, celMatcherJSONMacroExpander(funcName))
		argType = CELTypeJSON
	default:
		return nil, fmt.Errorf("unsupported matcher data type: %s", signature)
	}

	envOptions := []cel.EnvOption{
		cel.Macros(macro),
		cel.Function(funcName,
			cel.Overload(funcName, []*cel.Type{httpRequestObjectType, argType}, cel.BoolType),
			cel.SingletonBinaryBinding(CELMatcherRuntimeFunction(funcName, fac))),
	}
	programOptions := []cel.ProgramOption{
		cel.CustomDecorator(CELMatcherDecorator(funcName, fac)),
	}
	return NewMatcherCELLibrary(envOptions, programOptions), nil
}

// CELMatcherFactory converts a constant CEL value into a RequestMatcher.
// Deprecated: Use CELMatcherWithErrorFactory instead.
type CELMatcherFactory = func(data ref.Val) (RequestMatcher, error)

// CELMatcherWithErrorFactory converts a constant CEL value into a RequestMatcherWithError.
type CELMatcherWithErrorFactory = func(data ref.Val) (RequestMatcherWithError, error)

// CELMatcherLiteralFactory is a factory that handles literal/template provenance
// itself. Use CELMatcherTemplate to inspect strings before native conversion.
// Other factories continue to receive ordinary CEL strings.
type CELMatcherLiteralFactory func(data ref.Val) (RequestMatcherWithError, error)

// celMatcherFactory converts fac, which can have any of the factory types, to
// a CELMatcherWithErrorFactory. It returns nil if fac is not a factory.
func celMatcherFactory(fac any) CELMatcherWithErrorFactory {
	switch factory := fac.(type) {
	case CELMatcherWithErrorFactory:
		return factory
	case CELMatcherLiteralFactory:
		return CELMatcherWithErrorFactory(factory)
	case CELMatcherFactory:
		return func(data ref.Val) (RequestMatcherWithError, error) {
			matcher, err := factory(data)
			if err != nil {
				return nil, err
			}
			if m, ok := matcher.(RequestMatcherWithError); ok {
				return m, nil
			}
			return celMatcherWithoutError{matcher}, nil
		}
	}
	return nil
}

// celMatcherWithoutError is a matcher which only has the deprecated interface.
type celMatcherWithoutError struct{ RequestMatcher }

func (m celMatcherWithoutError) MatchWithError(r *http.Request) (bool, error) {
	return m.Match(r), nil
}

// matcherCELLibrary is a simplistic configurable cel.Library implementation.
type matcherCELLibrary struct {
	envOptions     []cel.EnvOption
	programOptions []cel.ProgramOption
}

// NewMatcherCELLibrary creates a matcherLibrary from option sets.
func NewMatcherCELLibrary(envOptions []cel.EnvOption, programOptions []cel.ProgramOption) cel.Library {
	return &matcherCELLibrary{
		envOptions:     append([]cel.EnvOption{cel.Lib(celMatcherLiteralLibrary{})}, envOptions...),
		programOptions: programOptions,
	}
}

func (lib *matcherCELLibrary) CompileOptions() []cel.EnvOption {
	return lib.envOptions
}

func (lib *matcherCELLibrary) ProgramOptions() []cel.ProgramOption {
	return lib.programOptions
}

// CELMatcherDecorator matches a call overload generated by a CEL macro
// that takes a single argument, and optimizes the implementation to precompile
// the matcher and return a function that references the precompiled and
// provisioned matcher.
func CELMatcherDecorator(funcName string, fac any) interpreter.InterpretableDecorator {
	factory := celMatcherFactory(fac)
	return func(i interpreter.Interpretable) (interpreter.Interpretable, error) {
		call, ok := i.(interpreter.InterpretableCall)
		if !ok || call.OverloadID() != funcName {
			return i, nil
		}
		callArgs := call.Args()
		reqAttr, ok := callArgs[0].(interpreter.InterpretableAttribute)
		if !ok {
			return nil, errors.New("missing 'req' argument")
		}
		nsAttr, ok := reqAttr.Attr().(interpreter.NamespacedAttribute)
		if !ok || !slices.Equal(nsAttr.CandidateVariableNames(), []string{CELRequestVarName}) {
			return nil, errors.New("missing 'req' argument")
		}
		matcherData, ok := callArgs[1].(interpreter.InterpretableConst)
		if !ok {
			// If the matcher arguments are not constant, then this means
			// they contain a Caddy placeholder reference and the evaluation
			// and matcher provisioning should be handled at dynamically.
			return i, nil
		}

		if factory == nil {
			return nil, fmt.Errorf("invalid matcher factory, must be CELMatcherFactory or CELMatcherWithErrorFactory: %T", fac)
		}
		matcher, err := factory(matcherData.Value())
		if err != nil {
			return nil, err
		}
		return interpreter.NewCall(
			i.ID(), funcName, funcName+"_opt",
			[]interpreter.InterpretableV2{reqAttr},
			func(args ...ref.Val) ref.Val {
				return celMatcherResult(matcher.MatchWithError(celRequest(args[0])))
			},
		), nil
	}
}

// CELMatcherRuntimeFunction creates a function binding for when the input to the matcher
// is dynamically resolved rather than a set of static constant values.
func CELMatcherRuntimeFunction(funcName string, fac any) functions.BinaryOp {
	factory := celMatcherFactory(fac)
	_, literalFactory := fac.(CELMatcherLiteralFactory)
	return func(celReq, matcherData ref.Val) ref.Val {
		factoryData := celMatcherUntag(matcherData)
		if types.IsError(factoryData) {
			return factoryData
		}
		if literalFactory {
			factoryData = matcherData
		}
		if factory == nil {
			return types.NewErr("CELMatcherRuntimeFunction invalid matcher factory: %T", fac)
		}
		matcher, err := factory(factoryData)
		if err != nil {
			return types.WrapErr(err)
		}
		r := celRequest(celReq)
		match, handled, err := celMatchLiteral(matcher, matcherData, r)
		if !handled {
			match, err = matcher.MatchWithError(r)
		}
		return celMatcherResult(match, err)
	}
}

// celRequest returns the HTTP request in the first argument of a matcher function.
func celRequest(v ref.Val) *http.Request {
	return v.Value().(celHTTPRequest).Request
}

// celMatcherResult converts the result of a matcher to a CEL value.
func celMatcherResult(match bool, err error) ref.Val {
	if err != nil {
		return types.WrapErr(err)
	}
	return types.Bool(match)
}

// celMatcherStringListMacroExpander validates that the macro is called
// with a variable number of string arguments (at least one).
//
// The arguments are collected into a single list argument the following
// function call returned: <funcName>(request, [args])
func celMatcherStringListMacroExpander(funcName string) cel.MacroFactory {
	return func(eh cel.MacroExprFactory, target ast.Expr, args []ast.Expr) (ast.Expr, *common.Error) {
		matchArgs := []ast.Expr{}
		if len(args) == 0 {
			return nil, eh.NewError(0, "matcher requires at least one argument")
		}
		for _, arg := range args {
			if CELMatcherStringArgs(arg) {
				matchArgs = append(matchArgs, arg)
			} else {
				return nil, eh.NewError(arg.ID(), "matcher arguments must be string constants")
			}
		}
		return eh.NewCall(funcName, eh.NewIdent(CELRequestVarName), CELMatcherArgument(eh, eh.NewList(matchArgs...))), nil
	}
}

// celMatcherStringMacroExpander validates that the macro is called a single
// string argument.
//
// The following function call is returned: <funcName>(request, arg)
func celMatcherStringMacroExpander(funcName string) parser.MacroExpander {
	return func(eh cel.MacroExprFactory, target ast.Expr, args []ast.Expr) (ast.Expr, *common.Error) {
		if len(args) != 1 {
			return nil, eh.NewError(0, "matcher requires one argument")
		}
		if CELMatcherStringArgs(args[0]) {
			return eh.NewCall(funcName, eh.NewIdent(CELRequestVarName), CELMatcherArgument(eh, args[0])), nil
		}
		return nil, eh.NewError(args[0].ID(), "matcher argument must be a string literal")
	}
}

// celMatcherJSONMacroExpander validates that the macro is called a single
// map literal argument.
//
// The following function call is returned: <funcName>(request, arg)
func celMatcherJSONMacroExpander(funcName string) parser.MacroExpander {
	return func(eh cel.MacroExprFactory, target ast.Expr, args []ast.Expr) (ast.Expr, *common.Error) {
		if len(args) != 1 {
			return nil, eh.NewError(0, "matcher requires a map literal argument")
		}
		arg := args[0]

		switch arg.Kind() {
		case ast.StructKind:
			return nil, eh.NewError(arg.ID(),
				fmt.Sprintf("matcher input must be a map literal, not a %s", arg.AsStruct().TypeName()))
		case ast.MapKind:
			mapExpr := arg.AsMap()
			for _, entry := range mapExpr.Entries() {
				if entry == nil { // CEL has already reported an error for it
					return nil, eh.NewError(arg.ID(), "invalid map entry")
				}
				isStringPlaceholder := CELMatcherStringArgs(entry.AsMapEntry().Key())
				if !isStringPlaceholder {
					return nil, eh.NewError(entry.ID(), "matcher map keys must be string literals")
				}
				isStringListPlaceholder := CELMatcherStringArgs(entry.AsMapEntry().Value()) ||
					isCELStringListLiteral(entry.AsMapEntry().Value())
				if !isStringListPlaceholder {
					return nil, eh.NewError(entry.AsMapEntry().Value().ID(), "matcher map values must be string or list literals")
				}
			}
			return eh.NewCall(funcName, eh.NewIdent(CELRequestVarName), CELMatcherArgument(eh, arg)), nil
		case ast.UnspecifiedExprKind, ast.CallKind, ast.ComprehensionKind, ast.IdentKind, ast.ListKind, ast.LiteralKind, ast.SelectKind:
			// appeasing the linter :)
		}

		return nil, eh.NewError(arg.ID(), "matcher requires a map literal argument")
	}
}

// CELValueToMapStrList converts a CEL value to a map[string][]string
//
// Earlier validation stages should guarantee that the value has this type
// at compile time, and that the runtime value type is map[string]any.
// The reason for the slight difference in value type is that CEL allows for
// map literals containing heterogeneous values, in this case string and list
// of string.
func CELValueToMapStrList(data ref.Val) (map[string][]string, error) {
	// Prefer map[string]any, but newer cel-go versions may return map[any]any
	mapStrType := reflect.TypeFor[map[string]any]()
	mapStrRaw, err := data.ConvertToNative(mapStrType)
	var mapStrIface map[string]any
	if err != nil {
		// Try map[any]any and convert keys to strings
		mapAnyType := reflect.TypeFor[map[any]any]()
		mapAnyRaw, err2 := data.ConvertToNative(mapAnyType)
		if err2 != nil {
			return nil, err
		}
		mapAnyIface := mapAnyRaw.(map[any]any)
		mapStrIface = make(map[string]any, len(mapAnyIface))
		for k, v := range mapAnyIface {
			ks, ok := k.(string)
			if !ok {
				return nil, fmt.Errorf("unsupported map key type in header match: %T", k)
			}
			mapStrIface[ks] = v
		}
	} else {
		mapStrIface = mapStrRaw.(map[string]any)
	}
	mapStrListStr := make(map[string][]string, len(mapStrIface))
	for k, v := range mapStrIface {
		switch val := v.(type) {
		case string:
			mapStrListStr[k] = []string{val}
		case types.String:
			mapStrListStr[k] = []string{string(val)}
		case []string:
			mapStrListStr[k] = val
		case []ref.Val:
			convVals := make([]string, len(val))
			for i, elem := range val {
				strVal, ok := elem.(types.String)
				if !ok {
					return nil, fmt.Errorf("unsupported value type in matcher input: %T", val)
				}
				convVals[i] = string(strVal)
			}
			mapStrListStr[k] = convVals
		case []any:
			convVals := make([]string, len(val))
			for i, elem := range val {
				switch e := elem.(type) {
				case string:
					convVals[i] = e
				case types.String:
					convVals[i] = string(e)
				default:
					return nil, fmt.Errorf("unsupported element type in matcher input list: %T", elem)
				}
			}
			mapStrListStr[k] = convVals
		default:
			return nil, fmt.Errorf("unsupported value type in matcher input: %T", val)
		}
	}
	return mapStrListStr, nil
}
