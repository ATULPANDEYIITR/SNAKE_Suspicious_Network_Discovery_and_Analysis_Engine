cmake_minimum_required(VERSION 3.20)

project(SNAKE VERSION 0.1.1 DESCRIPTION "Defensive private-network TCP inventory" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(snake-scanner main.cpp)
target_compile_features(snake-scanner PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(snake-scanner PRIVATE /W4 /WX /permissive-)
else()
    target_compile_options(snake-scanner PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Werror)
endif()
if(WIN32)
    target_link_libraries(snake-scanner PRIVATE ws2_32)
endif()

include(GNUInstallDirs)
install(TARGETS snake-scanner RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

include(CTest)
if(BUILD_TESTING)
    find_package(Python3 COMPONENTS Interpreter REQUIRED)
    add_test(
        NAME analyzer-unit-tests
        COMMAND ${Python3_EXECUTABLE} -m unittest discover -s ${CMAKE_SOURCE_DIR}/tests -p test_analyzer.py
    )
    add_test(
        NAME scanner-integration-tests
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_scanner_integration.py $<TARGET_FILE:snake-scanner>
    )
    set_tests_properties(analyzer-unit-tests PROPERTIES WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
endif()
