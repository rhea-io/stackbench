# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
# The rdma shim (rdma-mux.pc). Its flags are kept as they are: pkg-config's
# IMPORTED_TARGET would make -lrdmacm and -libverbs paths, whose run path
# CMake drops from an installed program.
find_package(PkgConfig REQUIRED)
pkg_check_modules(RDMA_MUX QUIET rdma-mux)
include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(RdmaMux REQUIRED_VARS RDMA_MUX_LDFLAGS RDMA_MUX_INCLUDE_DIRS
    VERSION_VAR RDMA_MUX_VERSION)
if(RdmaMux_FOUND AND NOT TARGET RdmaMux::rdma_mux)
    add_library(RdmaMux::rdma_mux INTERFACE IMPORTED)
    set_target_properties(RdmaMux::rdma_mux PROPERTIES
        INTERFACE_INCLUDE_DIRECTORIES "${RDMA_MUX_INCLUDE_DIRS}"
        INTERFACE_LINK_LIBRARIES "${RDMA_MUX_LDFLAGS}")
endif()
