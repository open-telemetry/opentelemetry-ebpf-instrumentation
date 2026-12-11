// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublicAPIConsumers(t *testing.T) {
	const publicConfig = `package public
import "go.opentelemetry.io/obi/pkg/internal/options"
type Config struct { Options options.Options }
`
	for _, tc := range []struct {
		name         string
		publicBefore string
		publicAfter  string
		before       string
		after        string
		consumer     string
		declarations string
		newConsumer  string
		want         releaseClass
	}{
		{
			name:         "relaxed method constraint",
			publicBefore: "package public;func F[T interface{M()}](v T){}",
			publicAfter:  "package public;func F[T any](v T){}",
			declarations: "type value struct{};func(value)M(){}",
			consumer:     "public.F(value{})",
			newConsumer:  "public.F(1)",
			want:         releaseMinor,
		},
		{
			name:         "relaxed method constraint with changed parameter",
			publicBefore: "package public;func F[T interface{M()}](v T, n int){}",
			publicAfter:  "package public;func F[T any](v T, n string){}",
			declarations: "type value struct{};func(value)M(){}",
			consumer:     "public.F(value{}, 1)",
			want:         releaseMajor,
		},
		{
			name:         "private constraint term rename",
			publicBefore: "package public;type count int;type C interface{~[]count}",
			publicAfter:  "package public;type renamed int;type C interface{~[]renamed}",
			declarations: "func Next[T public.C](v T){_=v[0]+1}",
			want:         releasePatch,
		},
		{
			name:         "private constraint term rename with changed element",
			publicBefore: "package public;type count int;type C interface{~[]count}",
			publicAfter:  "package public;type renamed string;type C interface{~[]renamed}",
			declarations: "func Next[T public.C](v T){_=v[0]+1}",
			want:         releaseMajor,
		},
		{
			name:         "private constraint term rename with repeated term",
			publicBefore: "package public;type count int;func F[T ~[]count,U ~[]count](t T,u U){};func Values()[]count{return nil}",
			publicAfter:  "package public;type renamed int;func F[T ~[]renamed,U ~[]renamed](t T,u U){};func Values()[]renamed{return nil}",
			consumer:     "public.F(public.Values(),public.Values())",
			want:         releasePatch,
		},
		{
			name:         "private constraint term rename with removed field",
			publicBefore: "package public;type item struct{Value int};type C interface{~[]item}",
			publicAfter:  "package public;type renamed struct{};type C interface{~[]renamed}",
			declarations: "func Read[T public.C](v T){_=v[0].Value}",
			want:         releaseMajor,
		},
		{
			name:         "private constraint term rename loses comparability",
			publicBefore: "package public;type item struct{Value int};type C interface{~[]item}",
			publicAfter:  "package public;type renamed struct{Value int;hidden []int};type C interface{~[]renamed}",
			declarations: "func Equal[T public.C](v T){_=v[0]==v[0]}",
			want:         releaseMajor,
		},
		{
			name:         "private constraint term rename with removed method",
			publicBefore: "package public;type item int;func(item)Read(){};type C interface{~[]item}",
			publicAfter:  "package public;type renamed int;type C interface{~[]renamed}",
			declarations: "func Read[T public.C](v T){v[0].Read()}",
			want:         releaseMajor,
		},
		{
			name:         "private constraint term changes exposed identity",
			publicBefore: "package public;type count int;type C interface{~[]count};func Values()[]count{return nil}",
			publicAfter:  "package public;type count int;type renamed int;type C interface{~[]renamed};func Values()[]count{return nil}",
			declarations: "func Copy[T public.C](v T){v[0]=public.Values()[0]}",
			want:         releaseMajor,
		},
		{
			name:         "private constraint term inconsistent rename in return",
			publicBefore: "package public;type count int;type C interface{~[]count};func Values()[]count{return nil}",
			publicAfter:  "package public;type other int;type renamed int;type C interface{~[]renamed};func Values()[]other{return nil}",
			declarations: "func Copy[T public.C](v T){v[0]=public.Values()[0]}",
			want:         releaseMajor,
		},
		{
			name:         "private constraint term inconsistent rename",
			publicBefore: "package public;type count int;type C interface{~[]count};type D interface{~[]count}",
			publicAfter:  "package public;type first int;type second int;type C interface{~[]first};type D interface{~[]second}",
			declarations: "func Copy[T public.C,U public.D](v T,u U){v[0]=u[0]}",
			want:         releaseMajor,
		},
		{
			name:         "nameable constraint term substitution",
			publicBefore: "package public;type A int;type B int;type C interface{~[]A}",
			publicAfter:  "package public;type A int;type B int;type C interface{~[]B}",
			declarations: "func Set[T public.C](v T){v[0]=public.A(1)}",
			want:         releaseMajor,
		},
		{
			name:         "private type rename",
			publicBefore: `package public;import "go.opentelemetry.io/obi/pkg/internal/options";var Options=options.New()`,
			before:       "type hidden struct{Value int};func New()*hidden{return nil}",
			after:        "type renamed struct{Value int};func New()*renamed{return nil}",
			consumer:     "_=public.Options.Value",
			want:         releasePatch,
		},
		{
			name:         "recursive constraint parameter rename",
			publicBefore: "package public;type Self struct{};func(Self) M(Self){};func F[T interface{M(T)}](v T){}",
			publicAfter:  "package public;type Self struct{};func(Self) M(Self){};func F[U interface{M(U)}](v U){}",
			consumer:     "public.F(public.Self{})",
			want:         releasePatch,
		},
		{
			name:         "concrete method addition",
			publicBefore: "package public;type T struct{};func(T) Existing(){}",
			publicAfter:  "package public;type T struct{};func(T) Existing(){};func(T) Added(){}",
			consumer:     "public.T{}.Existing()",
			want:         releaseMinor,
		},
		{
			name:         "removed exported function",
			publicBefore: "package public;func F(){}",
			publicAfter:  "package public",
			consumer:     "public.F()",
			want:         releaseMajor,
		},
		{
			name:         "removed exported type",
			publicBefore: "package public;type T struct{}",
			publicAfter:  "package public",
			consumer:     "var value public.T;_=value",
			want:         releaseMajor,
		},
		{
			name:         "removed exported constant",
			publicBefore: "package public;const C=1",
			publicAfter:  "package public",
			consumer:     "_=public.C",
			want:         releaseMajor,
		},
		{
			name:         "removed concrete method",
			publicBefore: "package public;type T struct{};func(T) M(){}",
			publicAfter:  "package public;type T struct{}",
			consumer:     "public.T{}.M()",
			want:         releaseMajor,
		},
		{
			name:         "function parameter type",
			publicBefore: "package public;func F(int){}",
			publicAfter:  "package public;func F(string){}",
			consumer:     "public.F(1)",
			want:         releaseMajor,
		},
		{
			name:         "function result type",
			publicBefore: "package public;func F()int{return 0}",
			publicAfter:  `package public;func F()string{return ""}`,
			consumer:     "var value int=public.F();_=value",
			want:         releaseMajor,
		},
		{
			name:         "variadic signature",
			publicBefore: "package public;func F(int){}",
			publicAfter:  "package public;func F(...int){}",
			consumer:     "var f func(int)=public.F;_=f",
			want:         releaseMajor,
		},
		{
			name:         "exported interface method addition",
			publicBefore: "package public;type I interface{A()}",
			publicAfter:  "package public;type I interface{A();B()}",
			consumer:     "var target public.I;var old interface{A()};target=old;_=target",
			want:         releaseMajor,
		},
		{
			name:         "ABI-only private layout",
			publicBefore: "package public;type T struct{Value int;hidden [1]byte}",
			publicAfter:  "package public;type T struct{hidden [64]byte;Value int}",
			consumer:     "_=public.T{Value:1}.Value",
			want:         releasePatch,
		},
		{
			name: "package rename", publicBefore: "package public; func F() {}", publicAfter: "package renamed; func F() {}",
			consumer: "public.F()", want: releaseMajor,
		},
		{
			name: "internal field removed", publicBefore: publicConfig,
			before: "type Options struct { Value int }", after: "type Options struct {}",
			consumer: "_ = public.Config{}.Options.Value", want: releaseMajor,
		},
		{
			name: "internal field type", publicBefore: publicConfig,
			before: "type Options struct { Value int }", after: "type Options struct { Value string }",
			consumer: "var value int = public.Config{}.Options.Value; _ = value", want: releaseMajor,
		},
		{
			name:         "unexported internal type method",
			publicBefore: `package public; import "go.opentelemetry.io/obi/pkg/internal/options"; var Options = options.New()`,
			before:       "type hidden struct{}; func New() *hidden { return nil }; func (*hidden) Value() int { return 0 }",
			after:        "type hidden struct{}; func New() *hidden { return nil }",
			consumer:     "_ = public.Options.Value()", want: releaseMajor,
		},
		{
			name:         "internal generic instance",
			publicBefore: `package public; import "go.opentelemetry.io/obi/pkg/internal/options"; type Config struct { Options options.Options[int] }`,
			before:       "type Options[T any] struct { Value T }", after: "type Options[T any] struct { Value string }",
			consumer: "var value int = public.Config{}.Options.Value; _ = value", want: releaseMajor,
		},
		{
			name: "internal interface method", publicBefore: publicConfig,
			before: "type Options interface { A() }", after: "type Options interface { A(); B() }",
			consumer: "var c public.Config; var v interface { A() }; c.Options = v; _ = c", want: releaseMajor,
		},
		{
			name:         "internal generic method",
			publicBefore: `package public; import "go.opentelemetry.io/obi/pkg/internal/options"; type Config struct { Options options.Options[int] }`,
			before:       "type Options[T any] struct{}; func (*Options[T]) Value() T { var zero T; return zero }",
			after:        "type Options[T any] struct{}; func (*Options[T]) Value() string { return \"\" }",
			consumer:     "var c public.Config; var value int = c.Options.Value(); _ = value", want: releaseMajor,
		},
		{
			name:         "internal alias",
			publicBefore: `package public; import "go.opentelemetry.io/obi/pkg/internal/options"; type Config = options.Options`,
			before:       "type Options struct { Value int }", after: "type Options struct {}",
			consumer: "_ = public.Config{}.Value", want: releaseMajor,
		},
		{
			name: "recursive internal type", publicBefore: publicConfig,
			before: "type Options struct { Next *Options; Value int }", after: "type Options struct { Next *Options }",
			consumer: "_ = public.Config{}.Options.Next.Value", want: releaseMajor,
		},

		{
			name:         "generic parameter rename with field removal",
			publicBefore: `package public; import "go.opentelemetry.io/obi/pkg/internal/options"; type Config struct { Options options.Options[int] }`,
			before:       "type Options[T any] struct { Value T }", after: "type Options[U any] struct {}",
			consumer: "_ = public.Config{}.Options.Value", want: releaseMajor,
		},
		{
			name:         "constraint term parameter rename",
			publicBefore: "package public;type count int;type pair[T any] struct{Value count;Other T};type C[T any] interface{~[]pair[T]}",
			publicAfter:  "package public;type count int;type pair[U any] struct{Value count;Other U};type C[U any] interface{~[]pair[U]}",
			declarations: "func Next[T public.C[int]](v T){_=v[0].Value+1}",
			want:         releasePatch,
		},
		{
			name:         "constraint term parameter rename with field change",
			publicBefore: "package public;type count int;type pair[T any] struct{Value count;Other T};type C[T any] interface{~[]pair[T]}",
			publicAfter:  "package public;type count string;type pair[U any] struct{Value count;Other U};type C[U any] interface{~[]pair[U]}",
			declarations: "func Next[T public.C[int]](v T){_=v[0].Value+1}",
			want:         releaseMajor,
		},
		{
			name:         "private-only nested constraint type",
			publicBefore: "package public;type other struct{Exposed int};type item struct{Value int;hidden other};type C interface{~[]item}",
			publicAfter:  "package public;type other struct{};type item struct{Value int;hidden other};type C interface{~[]item}",
			declarations: "func Read[T public.C](v T){_=v[0].Value;_=v[0]==v[0]}",
			want:         releasePatch,
		},
		{
			name:         "accessible nested constraint type",
			publicBefore: "package public;type other struct{Exposed int};type item struct{Value other};type C interface{~[]item}",
			publicAfter:  "package public;type other struct{};type item struct{Value other};type C interface{~[]item}",
			declarations: "func Read[T public.C](v T){_=v[0].Value.Exposed}",
			want:         releaseMajor,
		},
		{
			name:         "private nested constraint comparability",
			publicBefore: "package public;type other struct{Exposed int};type item struct{Value int;hidden other};type C interface{~[]item}",
			publicAfter:  "package public;type other struct{Exposed []int};type item struct{Value int;hidden other};type C interface{~[]item}",
			declarations: "func Equal[T public.C](v T){_=v[0]==v[0]}",
			want:         releaseMajor,
		},
		{
			name:         "changed private constraint element",
			publicBefore: "package public;type count int;type C interface{~[]count}",
			publicAfter:  "package public;type count string;type C interface{~[]count}",
			declarations: "func Next[T public.C](v T){_=v[0]+1}",
			want:         releaseMajor,
		},
		{
			name:         "changed internal constraint element",
			publicBefore: `package public;import "go.opentelemetry.io/obi/pkg/internal/options";type C interface{~[]options.Count}`,
			before:       "type Count int", after: "type Count string",
			declarations: "func Next[T public.C](v T){_=v[0]+1}",
			want:         releaseMajor,
		},
		{
			name:         "changed private constraint field",
			publicBefore: "package public;type item struct{Value int};type C interface{~[]item}",
			publicAfter:  "package public;type item struct{Value string};type C interface{~[]item}",
			declarations: "func Read[T public.C](v T){var value int=v[0].Value;_=value}",
			want:         releaseMajor,
		},
		{
			name:         "private constraint element method removal",
			publicBefore: "package public;type count int;func(count) Existing(){};type C interface{~[]count}",
			publicAfter:  "package public;type count int;type C interface{~[]count}",
			declarations: "func Read[T public.C](v T){v[0].Existing()}",
			want:         releaseMajor,
		},
		{
			name:         "private constraint element method addition",
			publicBefore: "package public;type count int;type C interface{~[]count}",
			publicAfter:  "package public;type count int;func(count) Added(){};type C interface{~[]count}",
			declarations: "func Next[T public.C](v T){_=v[0]+1}",
			want:         releaseMinor,
		},
		{
			name:         "unchanged private constraint element",
			publicBefore: "package public;type count int;type C interface{~[]count}",
			declarations: "func Next[T public.C](v T){_=v[0]+1}",
			want:         releasePatch,
		},
		{
			name:         "relaxed constraint removes private term",
			publicBefore: "package public;type count int;func F[T ~[]count](v T){};func Values()[]count{return nil}",
			publicAfter:  "package public;type count int;func F[T any](v T){};func Values()[]count{return nil}",
			consumer:     "public.F(public.Values())",
			want:         releaseMinor,
		},
		{
			name: "narrowed generic constraint", publicBefore: "package public; func F[T ~int | ~string](v T) {}",
			publicAfter: "package public; func F[T ~int](v T) {}",
			consumer:    `public.F("value")`, want: releaseMajor,
		},
		{
			name: "narrowed named constraint", publicBefore: "package public; type Number interface { ~int | ~string }; func F[T Number](v T) {}",
			publicAfter: "package public; type Number interface { ~int }; func F[T Number](v T) {}",
			consumer:    `public.F("value")`, want: releaseMajor,
		},
		{
			name: "widened named constraint", publicBefore: "package public;type Number interface{~int}",
			publicAfter:  "package public;type Number interface{~int | ~string}",
			declarations: "func Negate[T public.Number](v T) T {return -v}",
			consumer:     "_=Negate(1)", want: releaseMajor,
		},
		{
			name: "widened constraint alias", publicBefore: "package public;type Number = interface{~int}",
			publicAfter:  "package public;type Number = interface{~int | ~string}",
			declarations: "func Negate[T public.Number](v T) T {return -v}",
			consumer:     "_=Negate(1)", want: releaseMajor,
		},
		{
			name:         "widened exposed internal constraint",
			publicBefore: `package public;import "go.opentelemetry.io/obi/pkg/internal/options";type Number interface{options.Number}`,
			before:       "type Number interface{~int}", after: "type Number interface{~int | ~string}",
			declarations: "func Negate[T public.Number](v T) T {return -v}",
			consumer:     "_=Negate(1)", want: releaseMajor,
		},
		{
			name: "equivalent named constraint", publicBefore: "package public;type Number interface{~int | ~string}",
			publicAfter:  "package public;type Number interface{~string | ~int}",
			declarations: "func Identity[T public.Number](v T) T {return v}",
			consumer:     "_=Identity(1)", want: releasePatch,
		},
		{
			name: "nested named constraint", publicBefore: "package public; type Inner interface { ~int | ~string }; type Number interface { Inner }; func F[T Number](v T) {}",
			publicAfter: "package public; type Inner interface { ~int }; type Number interface { Inner }; func F[T Number](v T) {}",
			consumer:    `public.F("value")`, want: releaseMajor,
		},
		{
			name: "relaxed generic constraint", publicBefore: "package public; func F[T ~int](v T) {}",
			publicAfter: "package public; func F[U ~int | ~string](v U) {}",
			consumer:    "public.F(1)", newConsumer: `public.F("value")`, want: releaseMinor,
		},
		{
			name: "relaxed private named constraint", publicBefore: "package public;type number interface{~int};func F[T number](v T){}",
			publicAfter: "package public;type number interface{~int | ~string};func F[T number](v T){}",
			consumer:    "public.F(1)", newConsumer: `public.F("value")`, want: releaseMinor,
		},
		{
			name:         "narrowed internal union constraint",
			publicBefore: `package public;import "go.opentelemetry.io/obi/pkg/internal/options";func F[T interface{options.Number | ~float64}](v T){}`,
			before:       "type Number interface{~int | ~string}",
			after:        "type Number interface{~int}",
			consumer:     `public.F("value")`, want: releaseMajor,
		},
		{
			name:         "narrowed nested internal union constraint",
			publicBefore: `package public;import "go.opentelemetry.io/obi/pkg/internal/options";func F[T interface{options.Number | ~float64}](v T){}`,
			before:       "type Inner interface{~int | ~string};type Number interface{Inner | ~bool}",
			after:        "type Inner interface{~int};type Number interface{Inner | ~bool}",
			consumer:     `public.F("value")`, want: releaseMajor,
		},
		{
			name:         "relaxed internal union constraint",
			publicBefore: `package public;import "go.opentelemetry.io/obi/pkg/internal/options";func F[T interface{options.Number | ~float64}](v T){}`,
			before:       "type Number interface{~int}",
			after:        "type Number interface{~int | ~string}",
			consumer:     "public.F(1)", newConsumer: `public.F("value")`, want: releaseMinor,
		},
		{
			name: "narrowed named comparable constraint", publicBefore: "package public; type C interface{}; func F[T C](v T) {}",
			publicAfter: "package public; type C interface{comparable}; func F[T C](v T) {}",
			consumer:    "public.F([]int{1})", want: releaseMajor,
		},
		{
			name: "widened named comparable constraint", publicBefore: "package public; type C interface{comparable}; func F[T C](v T) {}",
			publicAfter:  "package public; type C interface{}; func F[T C](v T) {}",
			declarations: "func Equal[T public.C](a,b T) bool {return a==b}",
			consumer:     "_=Equal(1,1)", newConsumer: "public.F([]int{1})", want: releaseMajor,
		},
		{
			name: "nested comparable constraint", publicBefore: "package public; type C interface{}; type D interface{C}; func F[T D](v T) {}",
			publicAfter: "package public; type C interface{comparable}; type D interface{C}; func F[T D](v T) {}",
			consumer:    "public.F([]int{1})", want: releaseMajor,
		},
		{
			name: "narrowed direct comparable constraint", publicBefore: "package public; func F[T any](v T) {}",
			publicAfter: "package public; func F[T comparable](v T) {}",
			consumer:    "public.F([]int{1})", want: releaseMajor,
		},
		{
			name: "relaxed direct comparable constraint", publicBefore: "package public; func F[T comparable](v T) {}",
			publicAfter: "package public; func F[T any](v T) {}",
			consumer:    "public.F(1)", newConsumer: "public.F([]int{1})", want: releaseMinor,
		},
		{
			name: "unchanged comparable constraint", publicBefore: "package public; type C interface{comparable}; func F[T C](v T) {}",
			publicAfter: "package public; type C interface{comparable}; func F[U C](v U) {}",
			consumer:    "public.F(1)", want: releasePatch,
		},
		{
			name: "generic parameter rename", publicBefore: "package public; func F[T any](v T) {}",
			publicAfter: "package public; func F[U any](v U) {}",
			consumer:    "public.F(1)", want: releasePatch,
		},
		{
			name: "array field length", publicBefore: "package public; type Event struct { Pad [11]byte }",
			publicAfter: "package public; type Event struct { Pad [9]byte }",
			consumer:    "var p [11]byte = public.Event{}.Pad; _ = p", want: releaseMajor,
		},
		{
			name: "comparability", publicBefore: "package public; type Snapshot struct { Value int }",
			publicAfter: "package public; type Snapshot struct { Value []int }",
			consumer:    "_ = public.Snapshot{} == public.Snapshot{}", want: releaseMajor,
		},
		{
			name: "unrelated internal declaration", publicBefore: publicConfig,
			before: "type Options struct { Value int }; func Unrelated() {}", after: "type Options struct { Value int }",
			consumer: "_ = public.Config{}.Options.Value", want: releasePatch,
		},
		{
			name: "unreachable internal field", publicBefore: publicConfig,
			before:   "type Options struct { hidden Unrelated }; type Unrelated struct { Value int }",
			after:    "type Options struct { hidden Unrelated }; type Unrelated struct{}",
			consumer: "_ = public.Config{}", want: releasePatch,
		},
		{
			name: "internal field addition", publicBefore: publicConfig,
			before: "type Options struct { Value int }", after: "type Options struct { Value, Added int }",
			consumer: "_ = public.Config{}.Options.Value", want: releaseMinor,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.publicAfter == "" {
				tc.publicAfter = tc.publicBefore
			}
			beforeRoot := publicAPIFixture(t, tc.publicBefore, tc.before)
			afterRoot := publicAPIFixture(t, tc.publicAfter, tc.after)
			before, err := loadAPI(t.Context(), beforeRoot, "amd64")
			if err != nil {
				t.Fatal(err)
			}
			after, err := loadAPI(t.Context(), afterRoot, "amd64")
			if err != nil {
				t.Fatal(err)
			}
			changes, compareErr := compareAPI(before, after, "v1.0.0", "linux/amd64")
			if compareErr != nil {
				t.Fatal(compareErr)
			}
			source := "package main\nimport \"go.opentelemetry.io/obi/pkg/public\"\n" + tc.declarations + "\nfunc main(){" + tc.consumer + "}\n"
			compileConsumerSource(t, beforeRoot, source, true)
			compileConsumerSource(t, afterRoot, source, tc.want != releaseMajor)
			if got := minimumRelease(changes, "v1.0.0"); got != tc.want {
				t.Fatalf("minimum release=%s, want %s; changes=%+v", got, tc.want, changes)
			}
			if tc.newConsumer != "" {
				compileConsumer(t, beforeRoot, tc.newConsumer, false)
				compileConsumer(t, afterRoot, tc.newConsumer, true)
			}
		})
	}
}

func TestConstraintInference(t *testing.T) {
	const method = "package public;func F[T interface{M(U)},U any](t T){}"
	const relaxed = "package public;func F[T any,U any](t T){}"
	for _, tc := range []struct {
		name, before, after, declarations, consumer string
		candidateCompiles                           bool
		want                                        releaseClass
	}{
		{name: "method argument", before: method, after: relaxed, declarations: "type input struct{};func(input)M(int){}", consumer: "public.F(input{})", want: releaseIncomplete},
		{name: "explicit arguments", before: method, after: relaxed, declarations: "type input struct{};func(input)M(int){}", consumer: "public.F[input,int](input{})", candidateCompiles: true, want: releaseIncomplete},
		{name: "slice element", before: "package public;func F[S ~[]E,E any](s S){}", after: "package public;func F[S any,E any](s S){}", consumer: "public.F([]int{})", want: releaseIncomplete},
		{name: "named constraint", before: "package public;type C[U any]interface{M(U)};func F[T C[U],U any](t T){}", after: "package public;type C[U any]interface{M(U)};func F[T any,U any](t T){}", declarations: "type input struct{};func(input)M(int){}", consumer: "public.F(input{})", want: releaseIncomplete},
		{name: "nil argument", before: "package public;func F[T interface{M(U)},U any](t T,u U){}", after: "package public;func F[T any,U any](t T,u U){}", declarations: "type input struct{};func(input)M(*int){}", consumer: "public.F(input{},nil)", want: releaseIncomplete},
		{name: "exact type", before: "package public;func F[T int](){}", after: "package public;func F[T any](){}", consumer: "public.F()", want: releaseIncomplete},
		{name: "independent parameters", before: "package public;func F[T ~int,U any](t T,u U){}", after: "package public;func F[T any,U any](t T,u U){}", consumer: "public.F(1, false)", candidateCompiles: true, want: releaseMinor},
		{name: "parameter rename", before: method, after: "package public;func F[V interface{M(W)},W any](v V){}", declarations: "type input struct{};func(input)M(int){}", consumer: "public.F(input{})", candidateCompiles: true, want: releasePatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var snapshots []*apiSnapshot
			for i, api := range []string{tc.before, tc.after} {
				root := publicAPIFixture(t, api, "")
				source := "package main\nimport \"go.opentelemetry.io/obi/pkg/public\"\n" + tc.declarations + "\nfunc main(){" + tc.consumer + "}"
				compileConsumerSource(t, root, source, i == 0 || tc.candidateCompiles)
				snapshot, err := loadAPI(t.Context(), root, "amd64")
				if err != nil {
					t.Fatal(err)
				}
				snapshots = append(snapshots, snapshot)
			}
			changes, err := compareAPI(snapshots[0], snapshots[1], "v1.0.0", "linux/amd64")
			if err != nil {
				t.Fatal(err)
			}
			findings, unresolved := actionableChanges(changes)
			got := minimumRelease(changes, "v1.0.0")
			if len(unresolved) > 0 {
				got = releaseIncomplete
			}
			if got != tc.want {
				t.Fatalf("release=%s, want %s; changes=%+v", got, tc.want, changes)
			}
			wantUnresolved := 0
			if tc.want == releaseIncomplete {
				wantUnresolved = 1
			}
			if len(findings) != 0 || len(unresolved) != wantUnresolved {
				t.Fatalf("findings=%+v; unresolved=%+v", findings, unresolved)
			}
			if len(unresolved) == 1 && !strings.Contains(unresolved[0].Reason, "type argument inference") {
				t.Fatalf("missing inference explanation: %+v", unresolved[0])
			}
		})
	}
}

func TestHandwrittenBPFMethods(t *testing.T) {
	const stable = "func(bpfEvent) Stable(){}"
	for _, tc := range []struct {
		name, before, after, consumer string
		public, declarations          string
		rename                        bool
		exportedRoot                  bool
		want                          releaseClass
	}{
		{name: "exported root layout only", exportedRoot: true, before: stable, after: stable, consumer: "public.BpfEvent{}.Stable()", want: releasePatch},
		{name: "exported root generated methods only", exportedRoot: true, consumer: "var _ public.BpfEvent", want: releasePatch},
		{name: "exported root remove value method", exportedRoot: true, before: stable, consumer: "public.BpfEvent{}.Stable()", want: releaseMajor},
		{name: "exported root remove pointer method", exportedRoot: true, before: "func(*bpfEvent) Stable(){}", consumer: "var event public.BpfEvent;event.Stable()", want: releaseMajor},
		{name: "exported root change signature", exportedRoot: true, before: "func(bpfEvent) Stable(int){}", after: "func(bpfEvent) Stable(string){}", consumer: "public.BpfEvent{}.Stable(1)", want: releaseMajor},
		{name: "exported root add first method", exportedRoot: true, after: stable, consumer: "var _ public.BpfEvent", want: releaseMinor},
		{name: "layout only", before: stable, after: stable, consumer: "public.Event{}.Stable()", want: releasePatch},
		{name: "defined wrapper does not inherit methods", public: "type Event bpfEvent", before: stable, consumer: "var _ public.Event", want: releasePatch},
		{name: "defined wrapper owns methods", public: "type Event bpfEvent", before: "func(Event) Stable(){}", consumer: "public.Event{}.Stable()", want: releaseMajor},
		{name: "add first method", after: stable, consumer: "var _ public.Event", want: releaseMinor},
		{name: "remove value method", before: stable, consumer: "public.Event{}.Stable()", want: releaseMajor},
		{name: "remove pointer method", before: "func(*bpfEvent) Stable(){}", consumer: "var event public.Event;event.Stable()", want: releaseMajor},
		{name: "change method signature", before: "func(bpfEvent) Stable(int){}", after: "func(bpfEvent) Stable(string){}", consumer: "public.Event{}.Stable(1)", want: releaseMajor},
		{name: "add value method", before: stable, after: stable + ";func(bpfEvent) Added(){}", consumer: "public.Event{}.Stable()", want: releaseMinor},
		{name: "add pointer method", before: stable, after: stable + ";func(*bpfEvent) Added(){}", consumer: "public.Event{}.Stable()", want: releaseMinor},
		{name: "method through field", before: stable, consumer: "public.Envelope{}.Event.Stable()", want: releaseMajor},
		{name: "recursive method signature", before: "func(bpfEvent) Stable(bpfEvent){}", consumer: "public.Event{}.Stable(public.Event{})", want: releaseMajor},
		{name: "change receiver to pointer", before: stable, after: "func(*bpfEvent) Stable(){}", consumer: "public.Event{}.Stable()", want: releaseMajor},
		{name: "rename generated type", before: stable, after: stable, consumer: "public.Event{}.Stable()", rename: true, want: releasePatch},
		{name: "constraint method removal", public: "type C interface{~[]bpfEvent}", before: stable, declarations: "func Read[T public.C](v T){v[0].Stable()}", rename: true, want: releaseMajor},
		{name: "constraint with renamed generated type", public: "type C interface{~[]bpfEvent}", before: stable, after: stable, declarations: "func Read[T public.C](v T){v[0].Stable()}", rename: true, want: releasePatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var snapshots []*apiSnapshot
			for i, methods := range []string{tc.before, tc.after} {
				public := tc.public
				if public == "" && !tc.exportedRoot {
					public = "type Event=bpfEvent;type Envelope struct{Event bpfEvent}"
				}
				layout := "type bpfEvent struct{Pad [11]byte};func(bpfEvent) Generated(){}"
				if i == 1 {
					layout = "type bpfEvent struct{Pad [9]byte;Values []int}"
				}
				if i == 1 && tc.rename {
					public = strings.ReplaceAll(public, "bpfEvent", "bpfRenamed")
					methods = strings.ReplaceAll(methods, "bpfEvent", "bpfRenamed")
					layout = strings.ReplaceAll(layout, "bpfEvent", "bpfRenamed")
				}
				if tc.exportedRoot {
					methods = strings.ReplaceAll(methods, "bpfEvent", "BpfEvent")
					layout = strings.ReplaceAll(layout, "bpfEvent", "BpfEvent")
				}
				root := publicAPIFixture(t, "package public\n"+public+"\n"+methods, "")
				writeFile(t, filepath.Join(root, "pkg/public/bindings.go"), "// Code generated by bpf2go; DO NOT EDIT.\npackage public;"+layout)
				compileConsumerSource(t, root, "package main\nimport \"go.opentelemetry.io/obi/pkg/public\"\n"+tc.declarations+"\nfunc main(){"+tc.consumer+"}", i == 0 || tc.want != releaseMajor)
				api, err := loadAPI(t.Context(), root, "amd64")
				if err != nil {
					t.Fatal(err)
				}
				snapshots = append(snapshots, api)
			}
			changes, err := compareAPI(snapshots[0], snapshots[1], "v1.0.0", "linux/amd64")
			if err != nil {
				t.Fatal(err)
			}
			if got := minimumRelease(changes, "v1.0.0"); got != tc.want {
				t.Fatalf("minimum release=%s, want %s; changes=%+v", got, tc.want, changes)
			}
			findings, unresolved := actionableChanges(changes)
			if len(unresolved) != 0 || (len(findings) != 0) != (tc.want == releaseMajor) || (tc.want == releasePatch && len(changes) != 0) {
				t.Fatalf("unexpected findings or generated changes: %+v", changes)
			}
		})
	}
}

func publicAPIFixture(t *testing.T, public, internal string) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module "+coreModule+"\n\ngo 1.26.0\n")
	writeFile(t, filepath.Join(root, "pkg/public/api.go"), public)
	if internal != "" {
		writeFile(t, filepath.Join(root, "pkg/internal/options/api.go"), "package options; "+internal)
	}
	return root
}

func compileConsumer(t *testing.T, root, statement string, wantSuccess bool, replacements ...string) {
	t.Helper()
	compileConsumerSource(t, root, `package main; import "go.opentelemetry.io/obi/pkg/public"; func main() { `+statement+" }\n", wantSuccess, replacements...)
}

func compileConsumerSource(t *testing.T, root, source string, wantSuccess bool, replacements ...string) {
	t.Helper()
	consumer := t.TempDir()
	writeFile(t, filepath.Join(consumer, "go.mod"), "module example.com/consumer\n\ngo 1.26.0\n\nrequire "+coreModule+" v1.0.0\nreplace "+coreModule+" => "+root+"\n"+strings.Join(replacements, "\n"))
	writeFile(t, filepath.Join(consumer, "main.go"), source)
	cmd := exec.CommandContext(t.Context(), "go", "build", ".")
	cmd.Dir = consumer
	cmd.Env = goEnvironment("amd64")
	out, err := cmd.CombinedOutput()
	if (err == nil) != wantSuccess {
		t.Fatalf("consumer success=%t, want %t: %s", err == nil, wantSuccess, out)
	}
}

func TestAliasMoveConsumers(t *testing.T) {
	for _, broken := range []bool{false, true} {
		t.Run(map[bool]string{false: "preserved", true: "field removed"}[broken], func(t *testing.T) {
			before := publicAPIFixture(t, `package public; type Config struct { Value int }; func F(Config) {}`, "")
			after := publicAPIFixture(t, `package public; import "go.opentelemetry.io/obi/pkg/metadata"; type Config = metadata.Config; func F(Config) {}`, "")
			writeFile(t, filepath.Join(before, "pkg/metadata/api.go"), "package metadata; const Existing = 1")
			body := "package metadata; const Existing = 1; type Config struct { Value int }"
			if broken {
				body = "package metadata; const Existing = 1; type Config struct {}"
			}
			writeFile(t, filepath.Join(after, "pkg/metadata/api.go"), body)
			oldAPI, err := loadAPI(t.Context(), before, "amd64")
			if err != nil {
				t.Fatal(err)
			}
			newAPI, err := loadAPI(t.Context(), after, "amd64")
			if err != nil {
				t.Fatal(err)
			}
			changes, err := compareAPI(oldAPI, newAPI, "v1.0.0", "linux/amd64")
			if err != nil {
				t.Fatal(err)
			}
			want := releaseMinor
			if broken {
				want = releaseMajor
			}
			if got := minimumRelease(changes, "v1.0.0"); got != want {
				t.Fatalf("release=%s, want %s: %+v", got, want, changes)
			}
			consumer := `var c public.Config; c.Value = 1; public.F(c)`
			compileConsumer(t, before, consumer, true)
			compileConsumer(t, after, consumer, !broken)
		})
	}
}

func TestUnclassifiedPrivateStructIdentity(t *testing.T) {
	before := publicAPIFixture(t, `package public; type Event struct { Pid struct { _ int; ID int } }`, "")
	after := publicAPIFixture(t, `package public; type PID struct { _ int; ID int }; type Event struct { Pid PID }`, "")
	oldAPI, err := loadAPI(t.Context(), before, "amd64")
	if err != nil {
		t.Fatal(err)
	}
	newAPI, err := loadAPI(t.Context(), after, "amd64")
	if err != nil {
		t.Fatal(err)
	}
	changes, err := compareAPI(oldAPI, newAPI, "v1.0.0", "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range changes {
		if f.Identifier == "Event.Pid" {
			found = f.Unsupported
		}
	}
	if !found {
		t.Fatalf("ambiguous nominal type change classified as proven break: %+v", changes)
	}
	compileConsumer(t, before, "var event public.Event; event.Pid.ID = 1", true)
	compileConsumer(t, after, "var event public.Event; event.Pid.ID = 1", true)
}

func TestDependencyUpdateClassification(t *testing.T) {
	for _, dependency := range []string{"example.com/dependency", coreModule + "/collector"} {
		for _, declaration := range []struct{ name, source string }{
			{"direct", "var Value dependency.Value"},
			{"defined type", "type Derived dependency.Value;var Value Derived"},
			{"embedded type", "type Wrapper struct{dependency.Value};var Value Wrapper"},
		} {
			for _, breaking := range []bool{false, true} {
				t.Run(dependency+"/"+declaration.name+"/"+map[bool]string{false: "compatible addition", true: "exposed field break"}[breaking], func(t *testing.T) {
					var roots []string
					var apis []*apiSnapshot
					for _, candidate := range []bool{false, true} {
						root := publicAPIFixture(t, `package public;import "`+dependency+`";`+declaration.source, "")
						writeFile(t, filepath.Join(root, "go.mod"), "module "+coreModule+"\n\ngo 1.26.0\nrequire "+dependency+" v0.1.0\nreplace "+dependency+" => ./dependency\n")
						writeFile(t, filepath.Join(root, "dependency/go.mod"), "module "+dependency+"\n\ngo 1.26.0\n")
						body := "package dependency;type Value struct{Existing int}"
						if candidate {
							body = "package dependency;type Value struct{Existing int;Added int};func(Value) AddedMethod(){}"
							if breaking {
								body = "package dependency;type Value struct{Existing string}"
							}
						}
						writeFile(t, filepath.Join(root, "dependency/value.go"), body)
						api, err := loadAPI(t.Context(), root, "amd64")
						if err != nil {
							t.Fatal(err)
						}
						roots = append(roots, root)
						apis = append(apis, api)
					}
					changes, err := compareAPI(apis[0], apis[1], "v1.0.0", "linux/amd64")
					if err != nil {
						t.Fatal(err)
					}
					want := releasePatch
					if breaking {
						want = releaseMajor
					}
					if got := minimumRelease(changes, "v1.0.0"); got != want {
						t.Fatalf("release=%s, want %s: %+v", got, want, changes)
					}
					findings, unknown := actionableChanges(changes)
					if len(unknown) != 0 || (len(findings) > 0) != breaking {
						t.Fatalf("unexpected classification: %+v %+v", findings, unknown)
					}
					for i, root := range roots {
						compileConsumer(t, root, "var value int=public.Value.Existing;_=value", i == 0 || !breaking, "require "+dependency+" v0.1.0\nreplace "+dependency+" => "+filepath.Join(root, "dependency"))
					}
				})
			}
		}
	}
}

func TestAliasReplacedByDefinedType(t *testing.T) {
	before := publicAPIFixture(t, `package public;import "go.opentelemetry.io/obi/pkg/metadata";type Config = metadata.Config;func Consume(metadata.Config){}`, "")
	after := publicAPIFixture(t, `package public;import "go.opentelemetry.io/obi/pkg/metadata";type Config metadata.Config;func Consume(metadata.Config){}`, "")
	var snapshots []*apiSnapshot
	for _, root := range []string{before, after} {
		writeFile(t, filepath.Join(root, "pkg/metadata/api.go"), "package metadata;type Config struct{Value int}")
		api, err := loadAPI(t.Context(), root, "amd64")
		if err != nil {
			t.Fatal(err)
		}
		snapshots = append(snapshots, api)
	}
	changes, err := compareAPI(snapshots[0], snapshots[1], "v1.0.0", "linux/amd64")
	if err != nil {
		t.Fatal(err)
	}
	if minimumRelease(changes, "v1.0.0") != releaseMajor {
		t.Fatalf("alias identity break missed: %+v", changes)
	}
	compileConsumer(t, before, "public.Consume(public.Config{})", true)
	compileConsumer(t, after, "public.Consume(public.Config{})", false)
}

func TestNamedDependencyIdentityConsumers(t *testing.T) {
	const dependency = "example.com/dependency"
	for _, tc := range []struct {
		name, before, after, declarations, consumer string
		want                                        releaseClass
	}{
		{name: "parameter", before: "func F(dependency.A) {}", after: "func F(dependency.B) {}", consumer: "public.F(dependency.A(1))", want: releaseMajor},
		{name: "alias", before: "type T = dependency.A", after: "type T = dependency.B", consumer: "var value public.T = dependency.A(1);_ = value", want: releaseMajor},
		{name: "field", before: "type T struct{Value dependency.A}", after: "type T struct{Value dependency.B}", consumer: "_ = public.T{Value:dependency.A(1)}", want: releaseMajor},
		{name: "dependency alias", before: "func F(dependency.A) {}", after: "func F(dependency.B) {}", declarations: "type A int;type B = A", consumer: "public.F(dependency.A(1))", want: releasePatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.declarations == "" {
				tc.declarations = "type A int;type B int"
			}
			var snapshots []*apiSnapshot
			var roots []string
			for _, declaration := range []string{tc.before, tc.after} {
				root := publicAPIFixture(t, `package public;import "`+dependency+`";`+declaration, "")
				writeFile(t, filepath.Join(root, "go.mod"), "module "+coreModule+"\n\ngo 1.26.0\nrequire "+dependency+" v0.1.0\nreplace "+dependency+" => ./dependency\n")
				writeFile(t, filepath.Join(root, "dependency/go.mod"), "module "+dependency+"\n\ngo 1.26.0\n")
				writeFile(t, filepath.Join(root, "dependency/api.go"), "package dependency;"+tc.declarations)
				snapshot, err := loadAPI(t.Context(), root, "amd64")
				if err != nil {
					t.Fatal(err)
				}
				snapshots = append(snapshots, snapshot)
				roots = append(roots, root)
			}
			for i, root := range roots {
				consumer := t.TempDir()
				writeFile(t, filepath.Join(consumer, "go.mod"), "module example.com/consumer\n\ngo 1.26.0\nrequire (\n"+coreModule+" v1.0.0\n"+dependency+" v0.1.0\n)\nreplace "+coreModule+" => "+root+"\nreplace "+dependency+" => "+filepath.Join(root, "dependency")+"\n")
				writeFile(t, filepath.Join(consumer, "main.go"), `package main;import("go.opentelemetry.io/obi/pkg/public";"example.com/dependency");func main(){`+tc.consumer+`}`)
				cmd := exec.CommandContext(t.Context(), "go", "build", ".")
				cmd.Dir, cmd.Env = consumer, goEnvironment("amd64")
				out, err := cmd.CombinedOutput()
				wantSuccess := i == 0 || tc.want != releaseMajor
				if (err == nil) != wantSuccess {
					t.Fatalf("consumer success=%t, want %t: %s", err == nil, wantSuccess, out)
				}
			}
			changes, err := compareAPI(snapshots[0], snapshots[1], "v1.0.0", "linux/amd64")
			if err != nil {
				t.Fatal(err)
			}
			if got := minimumRelease(changes, "v1.0.0"); got != tc.want {
				t.Fatalf("release=%s, want %s: %+v", got, tc.want, changes)
			}
		})
	}
}
