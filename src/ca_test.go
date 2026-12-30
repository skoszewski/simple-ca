package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cert"
)

func TestReservedNames(t *testing.T) {
	var pages []string
	for _, path := range []string{helpPath, "/docs/", tokensPath, certsPath, auditPagePath, secretsPath, downloadsPath, aptPath, dnfPath} {
		pages = append(pages, strings.Trim(path, "/"))
	}
	if !slices.Equal(cert.ReservedNames, pages) {
		t.Errorf("cert.ReservedNames = %v, want the paths of the pages of serve and docs, %v", cert.ReservedNames, pages)
	}
}
