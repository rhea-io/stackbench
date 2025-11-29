add_library(utils STATIC
    cpu.c
    http_parsing.c
    netlib.c
    ring_buffer.c
    rss.c
    tdate_parse.c
)

target_include_directories(utils PUBLIC
    ${CMAKE_CURRENT_LIST_DIR}/include
    ${CMAKE_CURRENT_LIST_DIR}/../mtcp/include
)

target_compile_options(utils PUBLIC
    ${PROFILING_FLAGS}
    ${SANITIZER_FLAGS}
)
