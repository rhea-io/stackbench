project(VPN)

add_executable(${PROJECT_NAME} 
    "src/ipsec-secgw.c"
    "src/ipsec_process.c"
    "src/ipsec.c"
    "src/parser.c"
    "src/rt.c"
    "src/sa.c"
    "src/sp4.c"
    "src/sp6.c"
)

target_link_libraries(${PROJECT_NAME} PUBLIC
    common
    rt
)

target_include_directories(${PROJECT_NAME} PUBLIC
    ${CMAKE_SOURCE_DIR}/nf/common
)

target_compile_options(common PUBLIC 
    ${DPDK_STATIC_CFLAGS_OTHER}
    "-DALLOW_EXPERIMENTAL_API"
)

install(PROGRAMS ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME} DESTINATION bin)
install(DIRECTORY config DESTINATION share/${PROJECT_NAME})
