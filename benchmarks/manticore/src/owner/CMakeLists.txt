# Owner core of Manticore's socket-mux variants (added to Manticore's src/ as mux_owner/). Socket-mux
# headers, the USE_<BACKEND> definition and worker-only compile options (socket-mux's usage requirements)
# apply to this C library only; Manticore's C++ sees mso_owner.h alone.
find_package ( SocketMux CONFIG REQUIRED )
if ( NOT BACKEND STREQUAL MANTICORE_MUX_BACKEND )
	message ( FATAL_ERROR "SocketMux backend ${BACKEND} does not match the requested ${MANTICORE_MUX_BACKEND}" )
endif ()

add_library ( mso_owner STATIC owner.c mso_owner.h )
set_target_properties ( mso_owner PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS ON )
target_compile_options ( mso_owner PRIVATE -O2 -g -Wall -Wextra -Werror )
socket_mux_configure_workers ( mso_owner )
