find_package(GTest REQUIRED)

enable_testing()
include(GoogleTest)

add_executable(normal_flow normal_flow.cc)
target_link_libraries(normal_flow
    GTest::GTest
    GTest::Main
    evalsync
)

gtest_discover_tests(normal_flow)