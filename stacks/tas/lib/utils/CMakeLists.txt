add_library(tas_utils
    rng.c
    timeout.c
    utils.c
)

install(TARGETS tas_utils EXPORT TASTargets)

target_include_directories(tas_utils PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_FULL_INCLUDEDIR}>
)

target_compile_options(tas_utils PRIVATE
    -fPIC
    ${PROFILING_FLAGS}
    ${SANITIZER_FLAGS}
)

target_link_options(tas_utils PUBLIC
    ${SANITIZER_FLAGS}
)

if (PROFILING)
target_compile_definitions(tas_utils PUBLIC
    UTILIZATION_TRACKING
)
endif()
