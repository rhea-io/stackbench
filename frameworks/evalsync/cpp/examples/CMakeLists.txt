add_executable(simplebench
    simplebench.c
)

target_link_libraries(simplebench PUBLIC
    evalsync
)