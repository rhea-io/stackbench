# ntcp's shim (ntcp-mux.pc) links its DPDK 26.03 statically and
# whole-archived: the drivers register from constructors. pkg-config's
# IMPORTED_TARGET would move -Wl,--whole-archive away from the archives it
# wraps, so NtcpMux::ntcp_mux keeps the flags in their order. That DPDK is
# the process's only one: libevent-mux links no other.
find_package(PkgConfig REQUIRED)
pkg_check_modules(NTCP_MUX QUIET ntcp-mux)
include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(NtcpMux REQUIRED_VARS NTCP_MUX_LDFLAGS NTCP_MUX_INCLUDE_DIRS
    VERSION_VAR NTCP_MUX_VERSION)
if(NtcpMux_FOUND AND NOT TARGET NtcpMux::ntcp_mux)
    add_library(NtcpMux::ntcp_mux INTERFACE IMPORTED)
    set_target_properties(NtcpMux::ntcp_mux PROPERTIES
        INTERFACE_INCLUDE_DIRECTORIES "${NTCP_MUX_INCLUDE_DIRS}"
        INTERFACE_LINK_LIBRARIES "${NTCP_MUX_LDFLAGS}")
endif()
