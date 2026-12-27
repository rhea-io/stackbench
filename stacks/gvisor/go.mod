module stackbench.local/gvisor

go 1.27.4

require (
	golang.org/x/sys v0.50.0
	gvisor.dev/gvisor v0.0.0-20261225202214-40ea6580c3f7
)

require (
	github.com/google/btree v1.1.2 // indirect
	golang.org/x/exp v0.0.0-20250711185948-6ae5c78190dc // indirect
	golang.org/x/time v0.15.0 // indirect
)

replace gvisor.dev/gvisor => ./upstream
