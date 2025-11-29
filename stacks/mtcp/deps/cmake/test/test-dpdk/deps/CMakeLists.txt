cmake_minimum_required(VERSION 3.15)
project(deps)
include(ExternalProject)

add_subdirectory(${CMAKE_CURRENT_LIST_DIR}/../../../dpdk ${CMAKE_CURRENT_BINARY_DIR}/cmake/dpdk)
