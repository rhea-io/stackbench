add_library(tas
    conn.c
    connect.c
    init.c
    kernel.c
)

install(TARGETS tas EXPORT TASTargets)

target_compile_options(tas PUBLIC
    ${PROFILING_FLAGS}
    ${SANITIZER_FLAGS}
)

target_link_options(tas PUBLIC
    ${SANITIZER_FLAGS}
)

target_include_directories(tas
PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_FULL_INCLUDEDIR}>
PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../../include
)

target_link_libraries(tas PUBLIC
    rt
)

if (PROFILING)
target_compile_definitions(tas PUBLIC
    UTILIZATION_TRACKING
    PROFILING
)
endif()
