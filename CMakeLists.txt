cmake_minimum_required(VERSION 3.18)
project(vdgb LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(CTest)

function(configure_crash_fixture target source_file)
    add_executable(${target} ${source_file})
    if(MSVC)
        target_compile_options(${target} PRIVATE /Zi /Od)
        target_link_options(${target} PRIVATE /DEBUG)
    endif()
endfunction()

configure_crash_fixture(crash_test crash.cpp)
configure_crash_fixture(locals_crash locals_crash.cpp)

if(BUILD_TESTING)
    find_package(Python3 COMPONENTS Interpreter REQUIRED)

    add_test(
        NAME vdbg_unit
        COMMAND ${Python3_EXECUTABLE} -m unittest discover -s tests -p test_vdbg_unit.py
    )
    set_tests_properties(vdbg_unit PROPERTIES
        LABELS "unit"
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        ENVIRONMENT "VDBG_SOURCE_DIR=${CMAKE_SOURCE_DIR};VDBG_BUILD_DIR=${CMAKE_BINARY_DIR}"
    )

    add_test(
        NAME vdbg_integration
        COMMAND ${Python3_EXECUTABLE} -m unittest discover -s tests -p test_vdbg_integration.py
    )
    set_tests_properties(vdbg_integration PROPERTIES
        LABELS "integration"
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        ENVIRONMENT "VDBG_SOURCE_DIR=${CMAKE_SOURCE_DIR};VDBG_BUILD_DIR=${CMAKE_BINARY_DIR}"
    )

    add_test(
        NAME vdbg_live
        COMMAND ${Python3_EXECUTABLE} -m unittest discover -s tests -p test_vdbg_live.py
    )
    set_tests_properties(vdbg_live PROPERTIES
        LABELS "live"
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        ENVIRONMENT "VDBG_SOURCE_DIR=${CMAKE_SOURCE_DIR};VDBG_BUILD_DIR=${CMAKE_BINARY_DIR}"
    )
endif()
