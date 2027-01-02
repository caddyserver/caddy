package logging

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/internal"
)

func TestIPMaskSingleValue(t *testing.T) {
	f := IPMaskFilter{IPv4MaskRaw: 16, IPv6MaskRaw: 32}
	f.Provision(caddy.Context{})

	out := f.Filter(zapcore.Field{String: "255.255.255.255"})
	if out.String != "255.255.0.0" {
		t.Fatalf("field has not been filtered: %s", out.String)
	}

	out = f.Filter(zapcore.Field{String: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"})
	if out.String != "ffff:ffff::" {
		t.Fatalf("field has not been filtered: %s", out.String)
	}

	out = f.Filter(zapcore.Field{String: "not-an-ip"})
	if out.String != "not-an-ip" {
		t.Fatalf("field has been filtered: %s", out.String)
	}
}

func TestIPMaskInvalidCIDR(t *testing.T) {
	for _, f := range []IPMaskFilter{
		{IPv4MaskRaw: 33},
		{IPv4MaskRaw: -1},
		{IPv6MaskRaw: 129},
		{IPv6MaskRaw: -8},
	} {
		if err := f.Provision(caddy.Context{}); err == nil {
			t.Errorf("expected error for ipv4=%d ipv6=%d", f.IPv4MaskRaw, f.IPv6MaskRaw)
		}
	}

	f := IPMaskFilter{IPv4MaskRaw: 32, IPv6MaskRaw: 128}
	if err := f.Provision(caddy.Context{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := f.Filter(zapcore.Field{String: "1.2.3.4, 2001:db8::1"})
	if out.String != "1.2.3.4, 2001:db8::1" {
		t.Fatalf("field changed with full masks: %s", out.String)
	}
}

// An address family whose CIDR is not set must be masked entirely,
// not logged as "<nil>" (see net.IP.Mask with a nil mask).
func TestIPMaskUnsetFamily(t *testing.T) {
	v4Only := IPMaskFilter{IPv4MaskRaw: 16}
	if err := v4Only.Provision(caddy.Context{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := v4Only.Filter(zapcore.Field{String: "1.2.3.4, 2001:db8::1, [2001:db8::1]:8080"})
	if expected := "1.2.0.0, ::, [::]:8080"; out.String != expected {
		t.Errorf("ipv4-only: expected %q, got %q", expected, out.String)
	}

	v6Only := IPMaskFilter{IPv6MaskRaw: 32}
	if err := v6Only.Provision(caddy.Context{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out = v6Only.Filter(zapcore.Field{String: "1.2.3.4, 1.2.3.4:80, 2001:db8::1"})
	if expected := "0.0.0.0, 0.0.0.0:80, 2001:db8::"; out.String != expected {
		t.Errorf("ipv6-only: expected %q, got %q", expected, out.String)
	}
}

func TestIPMaskCaddyfile(t *testing.T) {
	for input, expected := range map[string]IPMaskFilter{
		"ip_mask":                {IPv4MaskRaw: 16, IPv6MaskRaw: 32},
		"ip_mask 24":             {IPv4MaskRaw: 24, IPv6MaskRaw: 32},
		"ip_mask 0 0":            {},
		"ip_mask {\n ipv6 48\n}": {IPv4MaskRaw: 16, IPv6MaskRaw: 48},
	} {
		var actual IPMaskFilter
		if err := actual.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err != nil {
			t.Errorf("%s: %v", input, err)
		}
		if !reflect.DeepEqual(actual, expected) {
			t.Errorf("%s: expected %+v, got %+v", input, expected, actual)
		}
	}
}

func TestIPMaskCommaValue(t *testing.T) {
	f := IPMaskFilter{IPv4MaskRaw: 16, IPv6MaskRaw: 32}
	f.Provision(caddy.Context{})

	out := f.Filter(zapcore.Field{String: "255.255.255.255, 244.244.244.244"})
	if out.String != "255.255.0.0, 244.244.0.0" {
		t.Fatalf("field has not been filtered: %s", out.String)
	}

	out = f.Filter(zapcore.Field{String: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff, ff00:ffff:ffff:ffff:ffff:ffff:ffff:ffff"})
	if out.String != "ffff:ffff::, ff00:ffff::" {
		t.Fatalf("field has not been filtered: %s", out.String)
	}

	out = f.Filter(zapcore.Field{String: "not-an-ip, 255.255.255.255"})
	if out.String != "not-an-ip, 255.255.0.0" {
		t.Fatalf("field has not been filtered: %s", out.String)
	}
}

func TestIPMaskMultiValue(t *testing.T) {
	f := IPMaskFilter{IPv4MaskRaw: 16, IPv6MaskRaw: 32}
	f.Provision(caddy.Context{})

	out := f.Filter(zapcore.Field{Interface: internal.LoggableStringArray{
		"255.255.255.255",
		"244.244.244.244",
	}})
	arr, ok := out.Interface.(internal.LoggableStringArray)
	if !ok {
		t.Fatalf("field is wrong type: %T", out.Integer)
	}
	if arr[0] != "255.255.0.0" {
		t.Fatalf("field entry 0 has not been filtered: %s", arr[0])
	}
	if arr[1] != "244.244.0.0" {
		t.Fatalf("field entry 1 has not been filtered: %s", arr[1])
	}

	out = f.Filter(zapcore.Field{Interface: internal.LoggableStringArray{
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"ff00:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	}})
	arr, ok = out.Interface.(internal.LoggableStringArray)
	if !ok {
		t.Fatalf("field is wrong type: %T", out.Integer)
	}
	if arr[0] != "ffff:ffff::" {
		t.Fatalf("field entry 0 has not been filtered: %s", arr[0])
	}
	if arr[1] != "ff00:ffff::" {
		t.Fatalf("field entry 1 has not been filtered: %s", arr[1])
	}
}

func TestQueryFilterSingleValue(t *testing.T) {
	f := QueryFilter{[]queryFilterAction{
		{replaceAction, "foo", "REDACTED"},
		{replaceAction, "notexist", "REDACTED"},
		{deleteAction, "bar", ""},
		{deleteAction, "notexist", ""},
		{hashAction, "hash", ""},
	}}

	if f.Validate() != nil {
		t.Fatalf("the filter must be valid")
	}

	out := f.Filter(zapcore.Field{String: "/path?foo=a&foo=b&bar=c&bar=d&baz=e&hash=hashed"})
	if out.String != "/path?baz=e&foo=REDACTED&foo=REDACTED&hash=1a06df82" {
		t.Fatalf("query parameters have not been filtered: %s", out.String)
	}
}

func TestQueryFilterHashInRequestURI(t *testing.T) {
	f := QueryFilter{[]queryFilterAction{
		{replaceAction, "token", "REDACTED"},
	}}

	// A request-target has no fragment, so '#' is part of the query.
	for uri, expected := range map[string]string{
		"/path?x=1#&token=secret": "/path?token=REDACTED&x=1%23",
		"/path?token=secret#%zz":  "/path",
	} {
		out := f.Filter(zapcore.Field{String: uri})
		if out.String != expected {
			t.Errorf("filtering %q: got %q, expected %q", uri, out.String, expected)
		}
	}
}

func TestQueryFilterMultiValue(t *testing.T) {
	f := QueryFilter{
		Actions: []queryFilterAction{
			{Type: replaceAction, Parameter: "foo", Value: "REDACTED"},
			{Type: replaceAction, Parameter: "notexist", Value: "REDACTED"},
			{Type: deleteAction, Parameter: "bar"},
			{Type: deleteAction, Parameter: "notexist"},
			{Type: hashAction, Parameter: "hash"},
		},
	}

	if f.Validate() != nil {
		t.Fatalf("the filter must be valid")
	}

	out := f.Filter(zapcore.Field{Interface: internal.LoggableStringArray{
		"/path1?foo=a&foo=b&bar=c&bar=d&baz=e&hash=alpha",
		"/path2?foo=c&foo=d&bar=e&bar=f&baz=g&hash=beta",
	}})
	arr, ok := out.Interface.(internal.LoggableStringArray)
	if !ok {
		t.Fatalf("field is wrong type: %T", out.Interface)
	}

	expected1 := "/path1?baz=e&foo=REDACTED&foo=REDACTED&hash=8ed3f6ad"
	expected2 := "/path2?baz=g&foo=REDACTED&foo=REDACTED&hash=f44e64e7"
	if arr[0] != expected1 {
		t.Fatalf("query parameters in entry 0 have not been filtered correctly: got %s, expected %s", arr[0], expected1)
	}
	if arr[1] != expected2 {
		t.Fatalf("query parameters in entry 1 have not been filtered correctly: got %s, expected %s", arr[1], expected2)
	}
}

func TestValidateQueryFilter(t *testing.T) {
	f := QueryFilter{[]queryFilterAction{
		{},
	}}
	if f.Validate() == nil {
		t.Fatalf("empty action type must be invalid")
	}

	f = QueryFilter{[]queryFilterAction{
		{Type: "foo"},
	}}
	if f.Validate() == nil {
		t.Fatalf("unknown action type must be invalid")
	}
}

func TestCookieFilter(t *testing.T) {
	f := CookieFilter{[]cookieFilterAction{
		{replaceAction, "foo", "REDACTED"},
		{deleteAction, "bar", ""},
		{hashAction, "hash", ""},
	}}

	out := f.Filter(zapcore.Field{Interface: internal.LoggableStringArray{
		"foo=a; foo=b; bar=c; bar=d; baz=e; hash=hashed",
	}})
	outval := out.Interface.(internal.LoggableStringArray)
	expected := internal.LoggableStringArray{
		"foo=REDACTED; foo=REDACTED; baz=e; hash=1a06df82",
	}
	if outval[0] != expected[0] {
		t.Fatalf("cookies have not been filtered: %s", out.String)
	}
}

func TestValidateCookieFilter(t *testing.T) {
	f := CookieFilter{[]cookieFilterAction{
		{},
	}}
	if f.Validate() == nil {
		t.Fatalf("empty action type must be invalid")
	}

	f = CookieFilter{[]cookieFilterAction{
		{Type: "foo"},
	}}
	if f.Validate() == nil {
		t.Fatalf("unknown action type must be invalid")
	}
}

func TestSetCookieFilter(t *testing.T) {
	f := SetCookieFilter{[]cookieFilterAction{
		{replaceAction, "foo", "REDACTED"},
		{deleteAction, "bar", ""},
		{hashAction, "hash", ""},
	}}

	out := f.Filter(zapcore.Field{Interface: internal.LoggableStringArray{
		`foo="a"; Path=/; Priority=High`,
		"bar=c; Path=/; Secure",
		"hash=hashed; Path=/; HttpOnly",
		"baz=e; Path=/; SameSite=Strict",
	}})
	outval := out.Interface.(internal.LoggableStringArray)
	expected := internal.LoggableStringArray{
		`foo="REDACTED"; Path=/; Priority=High`,
		"hash=1a06df82; Path=/; HttpOnly",
		"baz=e; Path=/; SameSite=Strict",
	}
	if len(outval) != len(expected) {
		t.Fatalf("unexpected number of Set-Cookie values: got %d, want %d", len(outval), len(expected))
	}
	for i := range expected {
		if outval[i] != expected[i] {
			t.Fatalf("Set-Cookie entry %d has not been filtered correctly: got %q, want %q", i, outval[i], expected[i])
		}
	}
}

func TestSetCookieFilterInvalidHeaderPassesThrough(t *testing.T) {
	f := SetCookieFilter{[]cookieFilterAction{
		{hashAction, "session", ""},
	}}

	out := f.Filter(zapcore.Field{Interface: internal.LoggableStringArray{
		"not-a-cookie",
	}})
	outval := out.Interface.(internal.LoggableStringArray)
	if outval[0] != "not-a-cookie" {
		t.Fatalf("invalid Set-Cookie line should pass through unchanged: got %q", outval[0])
	}
}

func TestSetCookieFilterValueRejectedByParser(t *testing.T) {
	f := SetCookieFilter{[]cookieFilterAction{
		{replaceAction, "session", "REDACTED"},
		{hashAction, "token", ""},
		{deleteAction, "prefs", ""},
	}}

	// browsers accept these values, but http.ParseSetCookie rejects them
	out := f.Filter(zapcore.Field{Interface: internal.LoggableStringArray{
		`session={"id":"secret"}; Path=/; HttpOnly`,
		`token=secret\x; Path=/`,
		`prefs=sécret; Path=/`,
		`other={"a":1}; Path=/`,
		`session= "a\b" ; Path=/`,
		`session=""; Path=/`,
		`session`,
	}})
	outval := out.Interface.(internal.LoggableStringArray)
	expected := internal.LoggableStringArray{
		`session=REDACTED; Path=/; HttpOnly`,
		"token=" + hash(`secret\x`) + "; Path=/",
		`other={"a":1}; Path=/`,
		`session= "REDACTED" ; Path=/`,
		`session="REDACTED"; Path=/`,
		`session`,
	}
	if len(outval) != len(expected) {
		t.Fatalf("unexpected number of Set-Cookie values: got %q, want %q", outval, expected)
	}
	for i := range expected {
		if outval[i] != expected[i] {
			t.Fatalf("Set-Cookie entry %d has not been filtered correctly: got %q, want %q", i, outval[i], expected[i])
		}
	}
}

func TestSetCookieFilterHashWithoutAttributes(t *testing.T) {
	f := SetCookieFilter{[]cookieFilterAction{
		{hashAction, "session", ""},
	}}

	out := f.Filter(zapcore.Field{Interface: internal.LoggableStringArray{
		"session=secret",
	}})
	outval := out.Interface.(internal.LoggableStringArray)
	expected := "session=2bb80d53"
	if outval[0] != expected {
		t.Fatalf("cookie value was not hashed as expected: got %q, want %q", outval[0], expected)
	}
}

func TestSetCookieFilterCookieNameMatchingIsCaseSensitive(t *testing.T) {
	f := SetCookieFilter{[]cookieFilterAction{
		{hashAction, "session", ""},
	}}

	out := f.Filter(zapcore.Field{Interface: internal.LoggableStringArray{
		"Session=secret; Path=/",
	}})
	outval := out.Interface.(internal.LoggableStringArray)
	expected := "Session=secret; Path=/"
	if outval[0] != expected {
		t.Fatalf("Set-Cookie value should remain unchanged when the cookie name does not match exactly: got %q, want %q", outval[0], expected)
	}
}

func TestSetCookieFilterFirstMatchWins(t *testing.T) {
	f := SetCookieFilter{[]cookieFilterAction{
		{deleteAction, "session", ""},
		{hashAction, "session", ""},
	}}

	out := f.Filter(zapcore.Field{Interface: internal.LoggableStringArray{
		"session=secret; Path=/",
	}})
	outval := out.Interface.(internal.LoggableStringArray)
	if len(outval) != 0 {
		t.Fatalf("expected cookie to be deleted by first matching action, got %q", outval)
	}
}

func TestSetCookieFilterHashEmptyValue(t *testing.T) {
	f := SetCookieFilter{[]cookieFilterAction{
		{hashAction, "session", ""},
	}}

	out := f.Filter(zapcore.Field{Interface: internal.LoggableStringArray{
		"session=; Max-Age=0; Path=/; HttpOnly",
	}})
	outval := out.Interface.(internal.LoggableStringArray)
	expected := "session=e3b0c442; Max-Age=0; Path=/; HttpOnly"
	if outval[0] != expected {
		t.Fatalf("empty cookie value was not hashed as expected: got %q, want %q", outval[0], expected)
	}
}

func TestValidateSetCookieFilter(t *testing.T) {
	f := SetCookieFilter{[]cookieFilterAction{
		{},
	}}
	if f.Validate() == nil {
		t.Fatalf("empty action type must be invalid")
	}

	f = SetCookieFilter{[]cookieFilterAction{
		{Type: "foo"},
	}}
	if f.Validate() == nil {
		t.Fatalf("unknown action type must be invalid")
	}
}

func TestRegexpFilterSingleValue(t *testing.T) {
	f := RegexpFilter{RawRegexp: `secret`, Value: "REDACTED"}
	f.Provision(caddy.Context{})

	out := f.Filter(zapcore.Field{String: "foo-secret-bar"})
	if out.String != "foo-REDACTED-bar" {
		t.Fatalf("field has not been filtered: %s", out.String)
	}
}

func TestRegexpFilterMultiValue(t *testing.T) {
	f := RegexpFilter{RawRegexp: `secret`, Value: "REDACTED"}
	f.Provision(caddy.Context{})

	out := f.Filter(zapcore.Field{Interface: internal.LoggableStringArray{"foo-secret-bar", "bar-secret-foo"}})
	arr, ok := out.Interface.(internal.LoggableStringArray)
	if !ok {
		t.Fatalf("field is wrong type: %T", out.Integer)
	}
	if arr[0] != "foo-REDACTED-bar" {
		t.Fatalf("field entry 0 has not been filtered: %s", arr[0])
	}
	if arr[1] != "bar-REDACTED-foo" {
		t.Fatalf("field entry 1 has not been filtered: %s", arr[1])
	}
}

func TestHashFilterSingleValue(t *testing.T) {
	f := HashFilter{}

	out := f.Filter(zapcore.Field{String: "foo"})
	if out.String != "2c26b46b" {
		t.Fatalf("field has not been filtered: %s", out.String)
	}
}

func TestHashFilterMultiValue(t *testing.T) {
	f := HashFilter{}

	out := f.Filter(zapcore.Field{Interface: internal.LoggableStringArray{"foo", "bar"}})
	arr, ok := out.Interface.(internal.LoggableStringArray)
	if !ok {
		t.Fatalf("field is wrong type: %T", out.Integer)
	}
	if arr[0] != "2c26b46b" {
		t.Fatalf("field entry 0 has not been filtered: %s", arr[0])
	}
	if arr[1] != "fcde2b2e" {
		t.Fatalf("field entry 1 has not been filtered: %s", arr[1])
	}
}

func TestMultiRegexpFilterSingleOperation(t *testing.T) {
	f := MultiRegexpFilter{
		Operations: []regexpFilterOperation{
			{RawRegexp: `secret`, Value: "REDACTED"},
		},
	}
	err := f.Provision(caddy.Context{})
	if err != nil {
		t.Fatalf("unexpected error provisioning: %v", err)
	}

	out := f.Filter(zapcore.Field{String: "foo-secret-bar"})
	if out.String != "foo-REDACTED-bar" {
		t.Fatalf("field has not been filtered: %s", out.String)
	}
}

func TestMultiRegexpFilterMultipleOperations(t *testing.T) {
	f := MultiRegexpFilter{
		Operations: []regexpFilterOperation{
			{RawRegexp: `secret`, Value: "REDACTED"},
			{RawRegexp: `password`, Value: "HIDDEN"},
			{RawRegexp: `token`, Value: "XXX"},
		},
	}
	err := f.Provision(caddy.Context{})
	if err != nil {
		t.Fatalf("unexpected error provisioning: %v", err)
	}

	// Test sequential application
	out := f.Filter(zapcore.Field{String: "my-secret-password-token-data"})
	expected := "my-REDACTED-HIDDEN-XXX-data"
	if out.String != expected {
		t.Fatalf("field has not been filtered correctly: got %s, expected %s", out.String, expected)
	}
}

func TestMultiRegexpFilterMultiValue(t *testing.T) {
	f := MultiRegexpFilter{
		Operations: []regexpFilterOperation{
			{RawRegexp: `secret`, Value: "REDACTED"},
			{RawRegexp: `\d+`, Value: "NUM"},
		},
	}
	err := f.Provision(caddy.Context{})
	if err != nil {
		t.Fatalf("unexpected error provisioning: %v", err)
	}

	out := f.Filter(zapcore.Field{Interface: internal.LoggableStringArray{
		"foo-secret-123",
		"bar-secret-456",
	}})
	arr, ok := out.Interface.(internal.LoggableStringArray)
	if !ok {
		t.Fatalf("field is wrong type: %T", out.Interface)
	}
	if arr[0] != "foo-REDACTED-NUM" {
		t.Fatalf("field entry 0 has not been filtered: %s", arr[0])
	}
	if arr[1] != "bar-REDACTED-NUM" {
		t.Fatalf("field entry 1 has not been filtered: %s", arr[1])
	}
}

func TestMultiRegexpFilterAddOperation(t *testing.T) {
	f := MultiRegexpFilter{}
	err := f.AddOperation("secret", "REDACTED")
	if err != nil {
		t.Fatalf("unexpected error adding operation: %v", err)
	}
	err = f.AddOperation("password", "HIDDEN")
	if err != nil {
		t.Fatalf("unexpected error adding operation: %v", err)
	}
	err = f.Provision(caddy.Context{})
	if err != nil {
		t.Fatalf("unexpected error provisioning: %v", err)
	}

	if len(f.Operations) != 2 {
		t.Fatalf("expected 2 operations, got %d", len(f.Operations))
	}

	out := f.Filter(zapcore.Field{String: "my-secret-password"})
	expected := "my-REDACTED-HIDDEN"
	if out.String != expected {
		t.Fatalf("field has not been filtered correctly: got %s, expected %s", out.String, expected)
	}
}

func TestMultiRegexpFilterSecurityLimits(t *testing.T) {
	f := MultiRegexpFilter{}

	// Test maximum operations limit
	for i := 0; i < 51; i++ {
		err := f.AddOperation(fmt.Sprintf("pattern%d", i), "replacement")
		if i < 50 {
			if err != nil {
				t.Fatalf("unexpected error adding operation %d: %v", i, err)
			}
		} else {
			if err == nil {
				t.Fatalf("expected error when adding operation %d (exceeds limit)", i)
			}
		}
	}

	// Test empty pattern validation
	f2 := MultiRegexpFilter{}
	err := f2.AddOperation("", "replacement")
	if err == nil {
		t.Fatalf("expected error for empty pattern")
	}

	// Test pattern length limit
	f3 := MultiRegexpFilter{}
	longPattern := strings.Repeat("a", 1001)
	err = f3.AddOperation(longPattern, "replacement")
	if err == nil {
		t.Fatalf("expected error for pattern exceeding length limit")
	}
}

func TestMultiRegexpFilterValidation(t *testing.T) {
	// Test validation with empty operations
	f := MultiRegexpFilter{}
	err := f.Validate()
	if err == nil {
		t.Fatalf("expected validation error for empty operations")
	}

	// Test validation with valid operations
	err = f.AddOperation("valid", "replacement")
	if err != nil {
		t.Fatalf("unexpected error adding operation: %v", err)
	}
	err = f.Provision(caddy.Context{})
	if err != nil {
		t.Fatalf("unexpected error provisioning: %v", err)
	}
	err = f.Validate()
	if err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
}

func TestMultiRegexpFilterInputSizeLimit(t *testing.T) {
	f := MultiRegexpFilter{
		Operations: []regexpFilterOperation{
			{RawRegexp: `test`, Value: "REPLACED"},
		},
	}
	err := f.Provision(caddy.Context{})
	if err != nil {
		t.Fatalf("unexpected error provisioning: %v", err)
	}

	// Test with very large input (should be truncated)
	largeInput := strings.Repeat("test", 300000) // Creates ~1.2MB string
	out := f.Filter(zapcore.Field{String: largeInput})

	// The input should be truncated to 1MB and still processed
	if len(out.String) > 1000000 {
		t.Fatalf("output string not truncated: length %d", len(out.String))
	}

	// Should still contain replacements within the truncated portion
	if !strings.Contains(out.String, "REPLACED") {
		t.Fatalf("replacements not applied to truncated input")
	}
}

func TestMultiRegexpFilterOverlappingPatterns(t *testing.T) {
	f := MultiRegexpFilter{
		Operations: []regexpFilterOperation{
			{RawRegexp: `secret.*password`, Value: "SENSITIVE"},
			{RawRegexp: `password`, Value: "HIDDEN"},
		},
	}
	err := f.Provision(caddy.Context{})
	if err != nil {
		t.Fatalf("unexpected error provisioning: %v", err)
	}

	// The first pattern should match and replace the entire "secret...password" portion
	// Then the second pattern should not find "password" anymore since it was already replaced
	out := f.Filter(zapcore.Field{String: "my-secret-data-password-end"})
	expected := "my-SENSITIVE-end"
	if out.String != expected {
		t.Fatalf("field has not been filtered correctly: got %s, expected %s", out.String, expected)
	}
}

type testObject map[string]string

func (o testObject) MarshalLogObject(enc zapcore.ObjectEncoder) error {
	for k, v := range o {
		enc.AddString(k, v)
	}
	return nil
}

func TestFilterEncoderNestedObjectInTreeEncoder(t *testing.T) {
	tree := zapcore.NewMapObjectEncoder()
	fe := FilterEncoder{
		Fields:  map[string]LogFieldFilter{"request>remote_ip": DeleteFilter{}},
		wrapped: asEncoder(tree),
	}

	zap.Object("request", testObject{"remote_ip": "192.0.2.1", "host": "example.com"}).AddTo(fe)

	if len(tree.Fields) != 1 {
		t.Fatalf("expected only the request object at the top level, got %v", tree.Fields)
	}
	if got := tree.Fields["request"]; !reflect.DeepEqual(got, map[string]any{"host": "example.com"}) {
		t.Errorf("unexpected request object %v", got)
	}
}

func TestQueryFilterUnparseableValueFailsClosed(t *testing.T) {
	f := QueryFilter{[]queryFilterAction{
		{replaceAction, "token", "REDACTED"},
		{deleteAction, "session", ""},
		{hashAction, "hash", ""},
	}}
	for in, expected := range map[string]string{
		"/path?token=secret&x=%zz":              "/path?token=REDACTED&x=%zz",
		"https://example.com/cb?x=%zz&token=secret": "https://example.com/cb?x=%zz&token=REDACTED",
		"/path?session=secret&x=%zz":            "/path?x=%zz",
		"/path?hash=hashed&x=%zz":               "/path?hash=1a06df82&x=%zz",
		"/path?tok%65n=secret&x=%zz":            "/path?tok%65n=REDACTED&x=%zz",
	} {
		out := f.Filter(zapcore.Field{Type: zapcore.StringType, String: in})
		if out.String != expected {
			t.Errorf("filtering %q: got %q, expected %q", in, out.String, expected)
		}
	}
}

func TestCookieAndSetCookieFiltersStringValue(t *testing.T) {
	cf := CookieFilter{[]cookieFilterAction{
		{replaceAction, "session", "REDACTED"},
		{deleteAction, "prefs", ""},
	}}
	out := cf.Filter(zapcore.Field{Type: zapcore.StringType, String: "session=secret; prefs=x; theme=dark"})
	if out.String != "session=REDACTED; theme=dark" {
		t.Fatalf("cookie string not filtered: %q", out.String)
	}

	sf := SetCookieFilter{[]cookieFilterAction{
		{replaceAction, "session", "REDACTED"},
		{deleteAction, "prefs", ""},
	}}
	out = sf.Filter(zapcore.Field{Type: zapcore.StringType, String: "session=secret; Path=/; HttpOnly"})
	if out.String != "session=REDACTED; Path=/; HttpOnly" {
		t.Fatalf("set-cookie string not filtered: %q", out.String)
	}
	out = sf.Filter(zapcore.Field{Type: zapcore.StringType, String: "prefs=secret; Path=/"})
	if out.Type != zapcore.SkipType {
		t.Fatalf("deleted set-cookie string should be skipped, got type %v value %q", out.Type, out.String)
	}
}

func TestPrivacyFiltersFailClosedOnUnknownShapes(t *testing.T) {
	// Reflected/number values must not pass through a privacy filter.
	out := (&HashFilter{}).Filter(zap.Reflect("private", map[string]string{"token": "secret"}))
	if out.Type != zapcore.SkipType {
		t.Fatalf("reflected value should be skipped, got type %v", out.Type)
	}
	out = (&HashFilter{}).Filter(zap.Int64("private", 12345))
	if out.Type != zapcore.SkipType {
		t.Fatalf("numeric value should be skipped, got type %v", out.Type)
	}
	// Byte strings are filtered as strings.
	out = (&HashFilter{}).Filter(zap.ByteString("private", []byte("hashed")))
	if out.String != hash("hashed") {
		t.Fatalf("byte string not hashed: %q", out.String)
	}
	// Query filter applies to plain string slices too.
	qf := QueryFilter{[]queryFilterAction{{replaceAction, "token", "REDACTED"}}}
	out = qf.Filter(zapcore.Field{Interface: []string{"/path?token=secret"}})
	arr, ok := out.Interface.(internal.LoggableStringArray)
	if !ok || len(arr) != 1 || arr[0] != "/path?token=REDACTED" {
		t.Fatalf("query string slice not filtered: %#v", out.Interface)
	}
}
