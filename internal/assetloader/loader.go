// Package assetloader loads files that API definitions reference on the
// gateway host, confining them to a configured root directory.
package assetloader

import (
	"errors"
	"fmt"
	"os"

	"github.com/TykTechnologies/tyk/pkg/osutil"
)

// ErrPathRejected marks a path that resolves outside the root. The wrapped
// osutil error names the offending path, so callers that must not disclose
// it match on this sentinel instead of logging the error.
var ErrPathRejected = errors.New("asset path rejected")

// Loader resolves and reads files under a root directory.
type Loader struct {
	rootPath    string
	allowUnsafe bool
	rootOptions []osutil.RootOption
}

type Option func(*Loader)

// WithAllowUnsafe makes the Loader use paths verbatim, without confinement,
// restoring the historical unconfined behaviour.
func WithAllowUnsafe(allow bool) Option {
	return func(l *Loader) { l.allowUnsafe = allow }
}

// WithRootOptions configures how the underlying osutil.Root reads relative paths.
func WithRootOptions(opts ...osutil.RootOption) Option {
	return func(l *Loader) { l.rootOptions = append(l.rootOptions, opts...) }
}

// New builds a Loader rooted at rootPath. The error reports a root that cannot
// be opened now; the Loader fails closed until it can.
func New(rootPath string, opts ...Option) (*Loader, error) {
	l := &Loader{rootPath: rootPath}
	for _, opt := range opts {
		opt(l)
	}

	if l.allowUnsafe {
		return l, nil
	}

	_, err := l.openRoot()

	return l, err
}

func (l *Loader) openRoot() (*osutil.Root, error) {
	root, err := osutil.NewRoot(l.rootPath, l.rootOptions...)
	if err != nil {
		return nil, fmt.Errorf("asset root %q is not available: %w", l.rootPath, err)
	}

	return root, nil
}

// ResolvePath returns the path the gateway will read, confined to the root via
// osutil.Root, which also resolves symlinks and relative segments.
func (l *Loader) ResolvePath(path string) (string, error) {
	if l.allowUnsafe {
		return path, nil
	}

	root, err := l.openRoot()
	if err != nil {
		return "", err
	}

	resolved, err := root.Ensure(path)
	if errors.Is(err, osutil.ErrPathEscapesRoot) {
		return "", fmt.Errorf("%w: %w", ErrPathRejected, err)
	}

	return resolved, err
}

// Load resolves path and reads the file behind it.
func (l *Loader) Load(path string) ([]byte, error) {
	resolved, err := l.ResolvePath(path)
	if err != nil {
		return nil, err
	}

	return os.ReadFile(resolved)
}
