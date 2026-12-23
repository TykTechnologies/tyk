// Package assetloader loads files that API definitions reference on the
// gateway host, confining them to a configured root directory.
package assetloader

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"

	"github.com/TykTechnologies/tyk/pkg/osutil"
)

// ErrPathRejected marks a path that resolves outside the root. The wrapped
// osutil error names the offending path, so callers that must not disclose
// it match on this sentinel instead of logging the error.
var ErrPathRejected = errors.New("asset path rejected")

// Loader resolves and reads files under a root directory.
type Loader struct {
	rootPath           string
	unavailableMessage string
	allowUnsafe        bool
	rootOptions        []osutil.RootOption
	startupRoot        *osutil.Root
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

// WithUnavailableMessage sets the error text used while the root cannot be opened.
func WithUnavailableMessage(message string) Option {
	return func(l *Loader) { l.unavailableMessage = message }
}

// New builds a Loader rooted at rootPath. The error reports a root that cannot
// be opened now; unless unsafe paths are allowed, lookups fail until it can.
func New(rootPath string, opts ...Option) (*Loader, error) {
	l := &Loader{rootPath: rootPath}
	for _, opt := range opts {
		opt(l)
	}

	root, err := l.openRoot()
	l.startupRoot = root

	return l, err
}

// openRoot reopens the root on each call and falls back to the one opened by New.
func (l *Loader) openRoot() (*osutil.Root, error) {
	root, err := osutil.NewRoot(l.rootPath, l.rootOptions...)
	if err == nil {
		return root, nil
	}

	if l.startupRoot != nil {
		return l.startupRoot, nil
	}

	if l.unavailableMessage != "" {
		return nil, &unavailableError{message: l.unavailableMessage, cause: err}
	}

	return nil, fmt.Errorf("asset root %q is not available: %w", l.rootPath, err)
}

type unavailableError struct {
	message string
	cause   error
}

func (e *unavailableError) Error() string { return e.message }

func (e *unavailableError) Unwrap() error { return e.cause }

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

	return ensure(root, path)
}

func ensure(root *osutil.Root, path string) (string, error) {
	resolved, err := root.Ensure(path)
	if errors.Is(err, osutil.ErrPathEscapesRoot) {
		return "", fmt.Errorf("%w: %w", ErrPathRejected, err)
	}

	return resolved, err
}

// Load resolves path and reads the file behind it. File errors name path as given.
func (l *Loader) Load(path string) ([]byte, error) {
	resolved := path
	if !l.allowUnsafe && path != "" {
		root, err := l.openRoot()
		if err != nil {
			return nil, err
		}

		if resolved, err = ensure(root, path); err != nil {
			return nil, asGiven(err, path)
		}
	}

	data, err := os.ReadFile(resolved)
	if err != nil {
		return nil, asGiven(err, path)
	}

	return data, nil
}

// asGiven replaces the resolved host path in a file error with the path the caller asked for.
func asGiven(err error, path string) error {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return err
	}

	op := "open"
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) && pathErr.Op == "read" {
		op = pathErr.Op
	}

	return &fs.PathError{Op: op, Path: path, Err: errno}
}
