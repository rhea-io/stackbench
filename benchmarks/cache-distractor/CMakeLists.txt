cmake_minimum_required(VERSION 3.15)
project(cache-distractor LANGUAGES CXX)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_executable(cache-distractor
    main.cc
)

target_compile_options(cache-distractor PRIVATE
    -Wall
    -Wextra
    $<$<CONFIG:Release>:-O3>
)
