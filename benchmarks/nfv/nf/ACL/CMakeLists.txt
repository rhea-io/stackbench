project(ACL)

add_executable(${PROJECT_NAME} 
    "src/main.c"
)


target_link_libraries(${PROJECT_NAME} PUBLIC
    common
)

# target_link_options(common PUBLIC
#     ${DPDK_STATIC_LDFLAGS_OTHER}
# )

target_include_directories(${PROJECT_NAME} PUBLIC
    ${CMAKE_SOURCE_DIR}/nf/common
)

target_compile_options(common PUBLIC 
    ${DPDK_STATIC_CFLAGS_OTHER}
)

install(PROGRAMS ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME} DESTINATION bin)
install(DIRECTORY config DESTINATION share/${PROJECT_NAME})
