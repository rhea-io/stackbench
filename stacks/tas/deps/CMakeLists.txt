
cmake_minimum_required(VERSION 3.15)
project(deps)
include(ExternalProject)

set(DPDK_OPTIONS "-Ddisable_libs=flow_classify")
add_subdirectory(cmake/dpdk)
