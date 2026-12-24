cmake_minimum_required(VERSION 3.16)
project(fsguard_consumer LANGUAGES CXX)

set(FSGUARD_CONSUMER_MODE "package" CACHE STRING "package or subdirectory")

if(FSGUARD_CONSUMER_MODE STREQUAL "package")
  find_package(fsguard 1.0 REQUIRED)
else()
  add_subdirectory(${FSGUARD_SOURCE_DIR} fsguard)
  if(TARGET fsguard_unit_tests)
    message(FATAL_ERROR "tests must not be built when fsguard is not the top-level project")
  endif()
endif()

add_executable(consumer main.cpp)
target_link_libraries(consumer PRIVATE fsguard::fsguard)

enable_testing()
add_test(NAME consumer COMMAND consumer)
