add_executable(perf
    client.c
)

target_link_libraries(perf PUBLIC
    mtcp
)

target_include_directories(perf PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/../../mtcp/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../../util/include
)
