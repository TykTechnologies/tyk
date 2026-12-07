package crypto

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tlsDefaultsExceptions lists code that builds a TLS config or an HTTP transport
// without the legacy TLS defaults helpers, keyed by "path:function:construct", with the reason.
var tlsDefaultsExceptions = map[string]string{
	// The transport gets its TLS config from httpTransport, which applies the defaults.
	"gateway/reverse_proxy.go:defaultTransport:http.Transport": "TLS config set by the caller (httpTransport)",
	// In-memory connections to internal APIs, no TLS.
	"gateway/reverse_proxy.go:memConnClient:http.Transport": "in-memory transport, no TLS",
	// CreateClient sets the TLS config of these transports from getTLSConfig, which applies
	// ClientTLSDefaults. Wrapping them as well would turn on HTTP/2, which these clients
	// never used.
	"internal/httpclient/factory.go:getServiceTransport:http.Transport": "TLS config set by CreateClient (getTLSConfig)",
}

// skipTLSDefaultsDir reports directories that hold only test helpers or other modules.
func skipTLSDefaultsDir(rel string) bool {
	switch rel {
	case "vendor", "test", "ci", ".git", "smoke-tests", "testdata":
		return true
	}
	return strings.HasSuffix(rel, "/testdata") || strings.HasPrefix(rel, "test/") || strings.HasPrefix(rel, "ci/")
}

// TestTLSDefaultsCoverage fails when non-test code builds a tls.Config, an
// http.Transport or a TLS connection without going through ServerTLSDefaults,
// ClientTLSDefaults or TransportTLSDefaults, so that legacy_tls_defaults reaches
// every TLS connection the Gateway makes or accepts.
func TestTLSDefaultsCoverage(t *testing.T) {
	root := moduleRoot(t)
	var problems []string

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && (skipTLSDefaultsDir(rel) || fileExists(filepath.Join(path, "go.mod"))) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") ||
			strings.HasSuffix(rel, "testutil.go") || rel == "internal/crypto/tls_defaults.go" {
			return nil
		}
		problems = append(problems, checkTLSDefaultsFile(t, root, rel)...)
		return nil
	})
	require.NoError(t, err)
	assert.Empty(t, problems, "wrap these with crypto.ServerTLSDefaults, ClientTLSDefaults or TransportTLSDefaults, or add them to tlsDefaultsExceptions with a reason")
}

func checkTLSDefaultsFile(t *testing.T, root, rel string) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(root, rel), nil, parser.SkipObjectResolution)
	require.NoError(t, err)

	tlsName, httpName := importName(f, "crypto/tls"), importName(f, "net/http")
	if tlsName == "" && httpName == "" {
		return nil
	}

	var problems []string

	// The setting is only known once the configuration is loaded, so the helpers must
	// not run at package initialisation: not in a package-level var, and not in a
	// function of this file that a package-level var calls.
	helpers := []string{"ServerTLSDefaults", "ClientTLSDefaults", "TransportTLSDefaults"}
	initCalls := map[string]bool{}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		ast.Inspect(gd, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok {
					initCalls[id.Name] = true
				}
				if calls(call, helpers...) {
					problems = append(problems, fset.Position(call.Pos()).String()+": legacy TLS helper called at package initialisation")
				}
			}
			return true
		})
	}
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Recv != nil || !initCalls[fd.Name.Name] {
			continue
		}
		ast.Inspect(fd, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok && calls(call, helpers...) {
				problems = append(problems, fset.Position(call.Pos()).String()+" ("+fd.Name.Name+"): legacy TLS helper in a function called at package initialisation")
			}
			return true
		})
	}

	report := func(n ast.Node, owner, construct, what string) {
		key := rel + ":" + owner + ":" + construct
		if _, ok := tlsDefaultsExceptions[key]; ok {
			return
		}
		problems = append(problems, fset.Position(n.Pos()).String()+" ("+owner+"): "+what)
	}

	for _, decl := range f.Decls {
		owner := declName(decl)
		var stack []ast.Node
		ast.Inspect(decl, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			parent := ast.Node(nil)
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
			}
			stack = append(stack, n)

			switch x := n.(type) {
			case *ast.CompositeLit:
				switch {
				case isSel(x.Type, tlsName, "Config"):
					if !wrappedBy(stack, "ServerTLSDefaults", "ClientTLSDefaults") &&
						!passedLater(parent, stack, "ServerTLSDefaults", "ClientTLSDefaults") &&
						!inWrappedTransport(stack, httpName) {
						report(x, owner, "tls.Config", "tls.Config without the legacy TLS defaults")
					}
				case isSel(x.Type, httpName, "Transport"):
					if !transportWrapped(stack) && !hasField(x, "TLSClientConfig") {
						report(x, owner, "http.Transport", "http.Transport without a TLS config")
					}
				}
			case *ast.CallExpr:
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && isIdent(sel.X, tlsName) {
					switch sel.Sel.Name {
					case "Dial", "DialWithDialer", "Client", "Server", "Listen":
						if len(x.Args) > 0 && isIdent(x.Args[len(x.Args)-1], "nil") {
							report(x, owner, "tls."+sel.Sel.Name, "tls."+sel.Sel.Name+" with a nil config")
						}
					}
				}
			}
			return true
		})
	}
	return problems
}

// passedLater accepts `v := <literal>` (or `v := &<literal>`) when a later statement of
// the same block passes v or &v to one of the helpers (the Gateway and Dashboard
// listeners build their config this way, dcrp its transports).
func passedLater(parent ast.Node, stack []ast.Node, helpers ...string) bool {
	// The literal may sit under a & operator: v := &T{...}.
	if u, ok := parent.(*ast.UnaryExpr); ok && u.Op == token.AND && len(stack) >= 3 {
		parent = stack[len(stack)-3]
	}
	assign, ok := parent.(*ast.AssignStmt)
	if !ok || len(assign.Lhs) != 1 {
		return false
	}
	name, ok := assign.Lhs[0].(*ast.Ident)
	if !ok {
		return false
	}
	for i := len(stack) - 1; i >= 0; i-- {
		block, ok := stack[i].(*ast.BlockStmt)
		if !ok {
			continue
		}
		found := false
		ast.Inspect(block, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || !calls(call, helpers...) || len(call.Args) != 1 {
				return true
			}
			arg := call.Args[0]
			if u, ok := arg.(*ast.UnaryExpr); ok && u.Op == token.AND {
				arg = u.X
			}
			if isIdent(arg, name.Name) {
				found = true
			}
			return true
		})
		return found
	}
	return false
}

// transportWrapped reports whether the http.Transport literal at the end of stack
// goes through TransportTLSDefaults, directly or through a variable.
func transportWrapped(stack []ast.Node) bool {
	parent := ast.Node(nil)
	if len(stack) >= 2 {
		parent = stack[len(stack)-2]
	}
	return wrappedBy(stack, "TransportTLSDefaults") || passedLater(parent, stack, "TransportTLSDefaults")
}

// inWrappedTransport accepts a tls.Config literal that is the TLSClientConfig of an
// http.Transport literal going through TransportTLSDefaults, which applies the
// client defaults to it. This keeps lines such as InsecureSkipVerify unchanged.
func inWrappedTransport(stack []ast.Node, httpName string) bool {
	n := len(stack)
	// ... Transport{TLSClientConfig: &tls.Config{...}} or TLSClientConfig: tls.Config literal
	i := n - 2
	if i >= 0 {
		if u, ok := stack[i].(*ast.UnaryExpr); ok && u.Op == token.AND {
			i--
		}
	}
	if i < 1 {
		return false
	}
	kv, ok := stack[i].(*ast.KeyValueExpr)
	if !ok || !isIdent(kv.Key, "TLSClientConfig") {
		return false
	}
	tr, ok := stack[i-1].(*ast.CompositeLit)
	if !ok || !isSel(tr.Type, httpName, "Transport") {
		return false
	}
	return transportWrapped(stack[:i])
}

func wrappedBy(stack []ast.Node, names ...string) bool {
	// stack ends with the literal; look at the enclosing nodes, skipping a & operator.
	for i := len(stack) - 2; i >= 0; i-- {
		switch n := stack[i].(type) {
		case *ast.UnaryExpr:
			continue
		case *ast.CallExpr:
			return calls(n, names...)
		default:
			return false
		}
	}
	return false
}

func calls(call *ast.CallExpr, names ...string) bool {
	var name string
	switch f := call.Fun.(type) {
	case *ast.SelectorExpr:
		name = f.Sel.Name
	case *ast.Ident:
		name = f.Name
	}
	for _, n := range names {
		if n == name {
			return true
		}
	}
	return false
}

func hasField(lit *ast.CompositeLit, field string) bool {
	for _, e := range lit.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok && isIdent(kv.Key, field) {
			return true
		}
	}
	return false
}

func isSel(e ast.Expr, pkg, name string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	return ok && pkg != "" && isIdent(sel.X, pkg) && sel.Sel.Name == name
}

func isIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}

func importName(f *ast.File, path string) string {
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if p != path {
			continue
		}
		if imp.Name != nil {
			return imp.Name.Name
		}
		return path[strings.LastIndex(path, "/")+1:]
	}
	return ""
}

func declName(d ast.Decl) string {
	switch x := d.(type) {
	case *ast.FuncDecl:
		return x.Name.Name
	case *ast.GenDecl:
		for _, s := range x.Specs {
			if vs, ok := s.(*ast.ValueSpec); ok && len(vs.Names) > 0 {
				return vs.Names[0].Name
			}
		}
	}
	return "?"
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	require.NoError(t, err)
	for !fileExists(filepath.Join(dir, "go.mod")) {
		parent := filepath.Dir(dir)
		require.NotEqual(t, parent, dir, "go.mod not found")
		dir = parent
	}
	return dir
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
