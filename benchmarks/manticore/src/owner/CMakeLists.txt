# Owner core of Manticore's socket-mux variants (added to Manticore's src/ as mux_owner/). Socket-mux
# headers, the USE_<BACKEND> definition and worker-only compile options (socket-mux's usage requirements)
# apply to this C library only; Manticore's C++ sees mso_owner.h alone.
find_package ( SocketMux CONFIG REQUIRED )
if ( NOT BACKEND STREQUAL MANTICORE_MUX_BACKEND )
	message ( FATAL_ERROR "SocketMux backend ${BACKEND} does not match the requested ${MANTICORE_MUX_BACKEND}" )
endif ()

# Managed workers (Seastar, Caladan) run searchd's request code behind the executor's libc wrappers: every
# object needs the executor's worker compile options, which socket_mux_configure_workers() sets on the owner
# core only. The build passes them to every compile through the compiler wrapper (variant.nix).
get_target_property ( worker_options StackExecutor::workers INTERFACE_COMPILE_OPTIONS )
if ( worker_options )
	separate_arguments ( wrapper_flags UNIX_COMMAND "$ENV{NIX_CFLAGS_COMPILE}" )
	foreach ( option IN LISTS worker_options )
		if ( NOT option IN_LIST wrapper_flags )
			message ( FATAL_ERROR "searchd's objects are compiled without the worker option ${option}" )
		endif ()
	endforeach ()
endif ()

add_library ( mso_owner STATIC owner.c mso_owner.h )
set_target_properties ( mso_owner PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS ON )
# Optimisation and debug info: searchd's build type.
target_compile_options ( mso_owner PRIVATE -Wall -Wextra -Werror )
socket_mux_configure_workers ( mso_owner )
