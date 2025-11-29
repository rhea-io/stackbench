set(EVALSYNC_SOURCES
    evalsync.cc
)

add_library(evalsync SHARED
    ${EVALSYNC_SOURCES}
)

target_include_directories(evalsync
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
)

target_link_libraries(evalsync PRIVATE
    evalsync_proto
    libzmq
)

install(TARGETS evalsync evalsync_proto
    EXPORT evalsync-targets
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(DIRECTORY include/
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    FILES_MATCHING PATTERN "*.h"
                   PATTERN "*.hpp"
)

configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/evalsync-config.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/evalsync-config.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/evalsync
)

write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/evalsync-config-version.cmake
    VERSION 0.1.0
    COMPATIBILITY SameMajorVersion
)

# Install cmake config files
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/evalsync-config.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/evalsync-config-version.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/evalsync
)

install(EXPORT evalsync-targets
    FILE evalsync-targets.cmake
    NAMESPACE evalsync::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/evalsync
)

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/evalsync.pc.in"
    "${CMAKE_CURRENT_BINARY_DIR}/evalsync.pc"
    @ONLY
)

install(
    FILES "${CMAKE_CURRENT_BINARY_DIR}/evalsync.pc"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig"
)