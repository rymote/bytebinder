# Builds and runs a small program against an installed bytebinder, the way another project would.
cmake_minimum_required(VERSION 3.28)

project(bytebinder_package_check LANGUAGES CXX)

set(BYTEBINDER_LINK_TYPE static CACHE STRING "static or shared")

find_package(bytebinder CONFIG REQUIRED)

add_executable(package-check package_check.cpp)
target_link_libraries(package-check PRIVATE bytebinder::${BYTEBINDER_LINK_TYPE})

if(WIN32 AND BYTEBINDER_LINK_TYPE STREQUAL "shared")
    add_custom_command(TARGET package-check POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:package-check> $<TARGET_FILE_DIR:package-check>
        COMMAND_EXPAND_LISTS)
endif()

enable_testing()
add_test(NAME package-check COMMAND package-check)
