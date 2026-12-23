package osutil

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// ErrPathEscapesRoot matches errors for paths that resolve outside the root.
var ErrPathEscapesRoot = errors.New("path escapes root directory")

type escapeError struct {
	target string
	// unresolved marks a path that could not be evaluated, so its file cannot be checked.
	unresolved bool
}

func (e escapeError) Error() string {
	return fmt.Sprintf("invalid path: '%s' attempts to escape root directory", e.target)
}

func (e escapeError) Is(target error) bool { return target == ErrPathEscapesRoot }

type Root struct {
	rootPath   string
	workingDir workingDirMode
}

type workingDirMode int

const (
	workingDirIgnored workingDirMode = iota
	workingDirFallback
	workingDirFirst
)

// RootOption changes how Ensure reads relative paths. Confinement is not affected.
type RootOption func(*Root)

// WithWorkingDirFallback also accepts relative paths written from the working directory, tried after the root.
func WithWorkingDirFallback() RootOption {
	return func(r *Root) { r.workingDir = workingDirFallback }
}

// WithWorkingDirFirst also accepts relative paths written from the working directory, tried before the root.
func WithWorkingDirFirst() RootOption {
	return func(r *Root) { r.workingDir = workingDirFirst }
}

// NewRoot creates a Root scoped to the given directory path.
// This is the flexible and recommended way to create a scoped file system.
func NewRoot(path string, opts ...RootOption) (*Root, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("failed to get absolute path: %w", err)
	}

	// CRITICAL: Resolve physical path of the root directory.
	realRoot, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return nil, fmt.Errorf("failed to evaluate root symlinks: %w", err)
	}

	info, err := os.Stat(realRoot)
	if err != nil {
		return nil, fmt.Errorf("failed to stat path: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("path '%s' is not a directory", realRoot)
	}

	root := &Root{rootPath: realRoot}
	for _, opt := range opts {
		opt(root)
	}

	return root, nil
}

// Ensure that relative path is inside root directory.
// Methods detects escapes out of root directory.
func (r *Root) Ensure(target string) (string, error) {
	if r.workingDir == workingDirIgnored || filepath.IsAbs(target) {
		return r.ensure(target)
	}

	fromWorkingDir, err := filepath.Abs(target)
	if err != nil {
		if r.workingDir == workingDirFallback {
			return r.ensure(target)
		}
		return "", fmt.Errorf("failed to get absolute path: %w", err)
	}

	candidates := []string{target, fromWorkingDir}
	if r.workingDir == workingDirFirst {
		candidates = []string{fromWorkingDir, target}
	}

	var fromWorkingDirErr error
	var fromWorkingDirFolder string
	for _, candidate := range candidates {
		resolved, err := r.ensure(candidate)
		if err == nil && exists(resolved, false) {
			return resolved, nil
		}
		if candidate == fromWorkingDir && r.reportsFromWorkingDir(err, fromWorkingDir) {
			fromWorkingDirErr = err
		}
		if candidate == fromWorkingDir && r.workingDir == workingDirFirst && err == nil && exists(resolved, true) {
			fromWorkingDirFolder = resolved
		}
	}

	if r.workingDir == workingDirFallback && fromWorkingDirErr != nil {
		return "", fromWorkingDirErr
	}

	resolved, err := r.ensure(target)
	if err != nil {
		return "", err
	}
	if fromWorkingDirErr != nil {
		return "", fromWorkingDirErr
	}

	if fromWorkingDirFolder != "" && !exists(resolved, true) {
		return fromWorkingDirFolder, nil
	}

	return resolved, nil
}

// reportsFromWorkingDir keeps evaluation errors quiet in fallback mode, where a missing file is reported instead.
func (r *Root) reportsFromWorkingDir(err error, path string) bool {
	var escape escapeError
	if errors.As(err, &escape) {
		return escape.unresolved || exists(path, false)
	}

	return err != nil && r.workingDir == workingDirFirst
}

// exists reports whether path is a folder when folder is set, or anything but a folder otherwise.
func exists(path string, folder bool) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir() == folder
}

func (r *Root) ensure(target string) (string, error) {
	var fullPath string
	if filepath.IsAbs(target) {
		fullPath = filepath.Clean(target)
	} else {
		fullPath = filepath.Join(r.rootPath, target)
	}

	// Find the longest existing physical path prefix.
	existingPath := fullPath
	var uncreatedTail string

	for {
		realPath, err := filepath.EvalSymlinks(existingPath)
		if err == nil {
			// Reconstruct the physical path by appending non-existent components.
			if uncreatedTail != "" {
				fullPath = filepath.Join(realPath, uncreatedTail)
			} else {
				fullPath = realPath
			}
			break
		}

		if !os.IsNotExist(err) {
			if r.workingDir == workingDirFirst && r.ancestorOutsideRoot(existingPath) {
				return "", escapeError{target: target, unresolved: true}
			}
			return "", fmt.Errorf("path evaluation failed: %w", err)
		}

		// Strip the last component and loop to check the parent.
		base := filepath.Base(existingPath)
		if uncreatedTail == "" {
			uncreatedTail = base
		} else {
			uncreatedTail = filepath.Join(base, uncreatedTail)
		}

		parent := filepath.Dir(existingPath)
		if parent == existingPath {
			return "", fmt.Errorf("failed to resolve any existing parent directory")
		}
		existingPath = parent
	}

	if !r.contains(fullPath) {
		return "", escapeError{target: target}
	}

	return fullPath, nil
}

func (r *Root) contains(path string) bool {
	rootWithSep := r.rootPath
	if !strings.HasSuffix(rootWithSep, string(os.PathSeparator)) {
		rootWithSep += string(os.PathSeparator)
	}

	return path == r.rootPath || strings.HasPrefix(path, rootWithSep)
}

// ancestorOutsideRoot reports whether the closest ancestor of path that resolves lies outside the root.
func (r *Root) ancestorOutsideRoot(path string) bool {
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		realPath, err := filepath.EvalSymlinks(dir)
		if err == nil || dir == filepath.Dir(dir) {
			return err == nil && !r.contains(realPath)
		}
	}
}

// WriteFile writes data into file which locates inside of root directory.
func (r *Root) WriteFile(filePath string, data []byte, perm fs.FileMode) error {
	fullPath, err := r.Ensure(filePath)

	if err != nil {
		return err
	}

	return os.WriteFile(fullPath, data, perm)
}

// Remove file which is inside root path.
func (r *Root) Remove(filePath string) error {
	fullPath, err := r.Ensure(filePath)

	if err != nil {
		return err
	}

	return os.Remove(fullPath)
}

// Stat invokes os.Stat in safe scope
func (r *Root) Stat(filePath string) (os.FileInfo, error) {
	fullPath, err := r.Ensure(filePath)

	if err != nil {
		return nil, err
	}

	return os.Stat(fullPath)
}

// RootPath internal state getter.
func (r *Root) RootPath() string {
	return r.rootPath
}
