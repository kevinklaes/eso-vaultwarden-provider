// Package secretfile reads files whose configured path must not be repeated:
// a setting that names a secret's file can hold the secret itself by mistake.
package secretfile

import (
	"errors"
	"io/fs"
	"os"
)

// Read is os.ReadFile, except that its error holds only the cause and not the
// path. The caller says which setting or file it was.
func Read(name string) ([]byte, error) {
	data, err := os.ReadFile(name)
	if err == nil {
		return data, nil
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return nil, pathErr.Err
	}
	return nil, errors.New("cannot be read")
}
