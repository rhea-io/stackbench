module stackbench.local/gvisor

go 1.21.1

require (
	golang.org/x/sys v0.17.0
	gvisor.dev/gvisor v0.0.0-20240305031246-d272e9e5524d
)

require (
	github.com/google/btree v1.1.2 // indirect
	golang.org/x/time v0.5.0 // indirect
)

replace gvisor.dev/gvisor => ./upstream
