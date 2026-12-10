package syntax

import (
	"go.opentelemetry.io/obi/internal/legacyglob/syntax/ast"
	"go.opentelemetry.io/obi/internal/legacyglob/syntax/lexer"
)

func Parse(s string) (*ast.Node, error) {
	return ast.Parse(lexer.NewLexer(s))
}

func Special(b byte) bool {
	return lexer.Special(b)
}
