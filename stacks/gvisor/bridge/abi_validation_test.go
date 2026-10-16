//go:build bridge_test

package main

import "testing"

func TestCABIValidationAndLayouts(t *testing.T) {
	setup(t)
	if err := checkABI(); err != nil {
		t.Fatal(err)
	}
}
