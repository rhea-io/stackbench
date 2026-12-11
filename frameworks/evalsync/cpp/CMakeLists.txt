cmake_minimum_required(VERSION 3.10)
project(evalsync VERSION 0.1.0 LANGUAGES C CXX)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(PKG_CONFIG_REQUIRES "")
set(PKG_CONFIG_REQUIRES_PRIVATE "boost >= 29.2, zmq >= 4.3")
set(EVALSYNC_VERSION "0.1.0")

enable_testing()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Find required packages
find_package(Protobuf REQUIRED)
find_package(cppzmq CONFIG REQUIRED)

# Set up protobuf generation
set(PROTO_SRC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../proto")
set(PROTO_BINARY_DIR "${CMAKE_CURRENT_BINARY_DIR}")

# Generate protobuf files
protobuf_generate_cpp(PROTO_SRCS PROTO_HDRS ${PROTO_SRC_DIR}/sync.proto)

# Create a library for the generated protobuf code
add_library(evalsync_proto OBJECT ${PROTO_SRCS} ${PROTO_HDRS})
# Its objects go into the shared libevalsync, so they are position independent.
set_target_properties(evalsync_proto PROPERTIES POSITION_INDEPENDENT_CODE ON)

target_link_libraries(evalsync_proto PUBLIC ${Protobuf_LIBRARIES})

target_include_directories(evalsync_proto PUBLIC 
    "$<BUILD_INTERFACE:${PROTO_BINARY_DIR}>"
    "$<BUILD_INTERFACE:${Protobuf_INCLUDE_DIRS}>"
)

add_subdirectory(src)
add_subdirectory(examples)
add_subdirectory(test)