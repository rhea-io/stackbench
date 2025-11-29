add_executable(echoclient
    echoclient.c
)

target_compile_options(echoclient PRIVATE
    -Wno-address-of-packed-member
)

target_include_directories(echoclient PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/inc
    ${CMAKE_CURRENT_SOURCE_DIR}/libix
)

target_link_libraries(echoclient PRIVATE
    Threads::Threads
    ix
)

add_executable(echoserver
    echoserver.c
)

target_include_directories(echoserver PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/inc
    ${CMAKE_CURRENT_SOURCE_DIR}/libix
)

target_link_libraries(echoserver PRIVATE
    Threads::Threads
    ix
)
