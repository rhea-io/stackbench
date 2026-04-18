PROJECT(nf C)

# VPN is omitted: it targets older cryptodev/security APIs; re-enable after porting to DPDK 24+.
SET (ALL_NF
	ACL NOOP Router Skeleton Monitor NAT Skeleton-Dispersion VPN
)

add_subdirectory(common)

foreach (NF ${ALL_NF})
	add_subdirectory(${NF})
endforeach()