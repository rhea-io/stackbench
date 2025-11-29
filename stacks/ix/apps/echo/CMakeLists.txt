add_executable(echo
    echo.c
)

target_link_libraries(echo PUBLIC
    ix_socket
)
