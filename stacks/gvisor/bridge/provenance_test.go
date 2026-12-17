//go:build bridge_test

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// source-provenance.json's vendor.files_sha256 records every vendored file
// as committed, the patched ones included.
func TestVendorHashesMatchTheVendoredFiles(t *testing.T) {
	data, err := os.ReadFile("../source-provenance.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Vendor struct {
			FilesSHA256 map[string]string `json:"files_sha256"`
		} `json:"vendor"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Vendor.FilesSHA256) == 0 {
		t.Fatal("vendor.files_sha256 is empty")
	}
	for name, want := range manifest.Vendor.FilesSHA256 {
		file, err := os.ReadFile(filepath.Join("../vendor", name))
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(file); hex.EncodeToString(sum[:]) != want {
			t.Errorf("vendor/%s: sha256 %x, vendor.files_sha256 %s", name, sum, want)
		}
	}
}
