add_library(ix STATIC
    ixev_timer.c
    ixev.c
    main.c
    mem.c
    mempool.c
)

target_include_directories(ix PUBLIC
    ${CMAKE_CURRENT_LIST_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../inc
)
