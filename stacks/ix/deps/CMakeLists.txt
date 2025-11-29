cmake_minimum_required(VERSION 3.15)
project(deps)
include(ExternalProject)

add_subdirectory(cmake/dpdk)

if (DUNE_MODE)
ExternalProject_Add(dune
    GIT_REPOSITORY "https://github.com/minhuw/dune.git"
    GIT_TAG "jammy"
    PREFIX "deps"
    CONFIGURE_COMMAND ""
    BUILD_COMMAND make
    BUILD_IN_SOURCE true
    INSTALL_COMMAND ""
)
endif()
