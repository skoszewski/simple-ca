// Package lib is the code the migration programs share. A released migration depends on it, so it
// only gains functions.
package lib

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
)

// ReadJSON reads the JSON file name into v, refusing members v does not have; it reports false for
// a missing or empty file.
func ReadJSON(name string, v any) (bool, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) || err == nil && len(bytes.TrimSpace(data)) == 0 {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	err = d.Decode(v)
	if err == nil {
		if _, end := d.Token(); end != io.EOF {
			err = errors.New("data after the JSON value")
		}
	}
	if err != nil {
		return false, fmt.Errorf("could not read %q: %w", name, err)
	}
	return true, nil
}

// WriteJSON writes v to the file name in place, keeping its mode and owner; a new file gets mode.
func WriteJSON(name string, v any, mode os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, missing := os.Stat(name)
	if err := os.WriteFile(name, append(data, '\n'), mode); err != nil || missing == nil {
		return err
	}
	return os.Chmod(name, mode)
}

// CADirs returns the CA directories of the tree of root: root, then its subdirectories with
// ca_cert.pem.
func CADirs(root string) ([]string, error) {
	if _, err := os.Stat(filepath.Join(root, "ca_cert.pem")); err != nil {
		return nil, fmt.Errorf("no CA certificate in %q: %w", root, err)
	}
	certs, err := fs.Glob(os.DirFS(root), "*/ca_cert.pem")
	if err != nil {
		return nil, err
	}
	dirs := []string{root}
	for _, cert := range certs {
		dirs = append(dirs, filepath.Join(root, path.Dir(cert)))
	}
	return dirs, nil
}

// Main runs the migration program on the root CA directory of --ca-dir, the usage showing
// description, and exits with 2 for a refused command line and with 1 when run fails.
func Main(program, description string, run func(root string) error) {
	caDir := flag.String("ca-dir", "", "the root CA `directory` of the tree (required)")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: %s --ca-dir DIR\n\n%s\n\n", program, description)
		flag.PrintDefaults()
	}
	flag.Parse()
	if *caDir == "" || flag.NArg() > 0 {
		flag.Usage()
		os.Exit(2)
	}
	root, err := filepath.Abs(*caDir)
	if err == nil {
		err = run(root)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", program, err)
		os.Exit(1)
	}
}
