# - Find HugeTLBFS
# Find the hugetlbfs includes and libraries
# This module defines
#  hugetlbfs_INCLUDE_DIR, where to find hugetlbfs.h
#  hugetlbfs_LIBRARY, hugetlbfs.so for UNIX
#  hugetlbfs_FOUND, If false, do not try to use HugeTLBFS.
#
# Available targets:
#  hugetlbfs::hugetlbfs

find_path(HUGETLBFS_INCLUDE_DIR hugetlbfs.h
  PATHS
    ENV HUGETLBFS_ROOT
    ENV HUGETLBFS_INCLUDE_DIR
    ${HUGETLBFS_ROOT}
    /usr
    /usr/local
    $ENV{HOME}/.local
  PATH_SUFFIXES
    include
  )

find_library(HUGETLBFS_LIBRARY
  NAMES
    hugetlbfs
  PATHS
    ENV HUGETLBFS_ROOT
    ENV HUGETLBFS_LIB_DIR
    ${HUGETLBFS_ROOT}
    /usr
    /usr/local
  PATH_SUFFIXES
    lib
  )

mark_as_advanced(HUGETLBFS_INCLUDE_DIR HUGETLBFS_LIBRARY)

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(hugetlbfs
  REQUIRED_VARS
    HUGETLBFS_INCLUDE_DIR
    HUGETLBFS_LIBRARY
  )

if(hugetlbfs_FOUND AND NOT TARGET hugetlbfs::hugetlbfs)
  add_library(hugetlbfs::hugetlbfs UNKNOWN IMPORTED)
  set_target_properties(hugetlbfs::hugetlbfs PROPERTIES
    IMPORTED_LINK_INTERFACE_LANGUAGES "C"
    IMPORTED_LOCATION "${HUGETLBFS_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${HUGETLBFS_INCLUDE_DIR}"
    )
endif()
