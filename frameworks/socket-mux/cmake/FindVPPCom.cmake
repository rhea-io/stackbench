find_path(VPPCom_INCLUDE_DIR NAMES vcl/vppcom.h)
find_library(VPPCom_LIBRARY NAMES vppcom)
include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(VPPCom REQUIRED_VARS VPPCom_INCLUDE_DIR VPPCom_LIBRARY)
if(VPPCom_FOUND AND NOT TARGET VPP::vppcom)
    add_library(VPP::vppcom UNKNOWN IMPORTED)
    set_target_properties(VPP::vppcom PROPERTIES
        IMPORTED_LOCATION "${VPPCom_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${VPPCom_INCLUDE_DIR}")
endif()
mark_as_advanced(VPPCom_INCLUDE_DIR VPPCom_LIBRARY)
