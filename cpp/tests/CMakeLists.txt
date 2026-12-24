# The conformance runner reads vectors/, suite.json, capabilities.json and expected-failures.json.
set(FSGUARD_CONFORMANCE_DIR "${PROJECT_SOURCE_DIR}/../conformance")
get_filename_component(FSGUARD_CONFORMANCE_DIR "${FSGUARD_CONFORMANCE_DIR}" ABSOLUTE)

function(fsguard_test_program name)
  add_executable(${name} ${ARGN})
  target_link_libraries(${name} PRIVATE fsguard::fsguard)
  # The tests reuse the library's JSON reader.
  target_include_directories(${name} PRIVATE ${PROJECT_SOURCE_DIR}/src)
  target_compile_definitions(${name} PRIVATE FSGUARD_CONFORMANCE_DIR="${FSGUARD_CONFORMANCE_DIR}")
  fsguard_warnings(${name})
  if(WIN32)
    target_compile_definitions(${name} PRIVATE UNICODE _UNICODE)
  endif()
  find_package(Threads REQUIRED)
  target_link_libraries(${name} PRIVATE Threads::Threads)
endfunction()

fsguard_test_program(fsguard_unit_tests unit_tests.cpp)
fsguard_test_program(fsguard_conformance conformance.cpp)

add_test(NAME unit COMMAND fsguard_unit_tests)
# One FSGUARD-CONFORMANCE line per vector; CI runs this test with ctest -V so that the lines
# reach the log also when it passes. FSGUARD_CONFORMANCE_STRICT and _FILTER come from the
# environment.
add_test(NAME conformance COMMAND fsguard_conformance "${FSGUARD_CONFORMANCE_DIR}")

# Consumers: one through the installed package (find_package), one through add_subdirectory,
# each configured, built and run as a separate project.
set(consumer_options)
if(NOT MSVC)
  list(APPEND consumer_options -DCMAKE_CXX_COMPILER=${CMAKE_CXX_COMPILER})
endif()
set(consumer_generator --build-generator ${CMAKE_GENERATOR})
if(CMAKE_GENERATOR_PLATFORM)
  list(APPEND consumer_generator --build-generator-platform ${CMAKE_GENERATOR_PLATFORM})
endif()

add_test(NAME consumer_install
  COMMAND ${CMAKE_COMMAND} --install ${PROJECT_BINARY_DIR} --prefix ${CMAKE_CURRENT_BINARY_DIR}/prefix
          --config $<CONFIG>)
set_tests_properties(consumer_install PROPERTIES FIXTURES_SETUP fsguard_installed)

add_test(NAME consumer_find_package
  COMMAND ${CMAKE_CTEST_COMMAND} --build-and-test
    ${CMAKE_CURRENT_SOURCE_DIR}/consumer ${CMAKE_CURRENT_BINARY_DIR}/consumer-package
    ${consumer_generator}
    --build-config $<CONFIG>
    --build-options -DFSGUARD_CONSUMER_MODE=package
                    -DCMAKE_PREFIX_PATH=${CMAKE_CURRENT_BINARY_DIR}/prefix
                    -DCMAKE_BUILD_TYPE=$<CONFIG>
                    ${consumer_options}
    --test-command ${CMAKE_CTEST_COMMAND} -C $<CONFIG> --output-on-failure)
set_tests_properties(consumer_find_package PROPERTIES FIXTURES_REQUIRED fsguard_installed)

add_test(NAME consumer_add_subdirectory
  COMMAND ${CMAKE_CTEST_COMMAND} --build-and-test
    ${CMAKE_CURRENT_SOURCE_DIR}/consumer ${CMAKE_CURRENT_BINARY_DIR}/consumer-subdirectory
    ${consumer_generator}
    --build-config $<CONFIG>
    --build-options -DFSGUARD_CONSUMER_MODE=subdirectory
                    -DFSGUARD_SOURCE_DIR=${PROJECT_SOURCE_DIR}
                    -DCMAKE_BUILD_TYPE=$<CONFIG>
                    ${consumer_options}
    --test-command ${CMAKE_CTEST_COMMAND} -C $<CONFIG> --output-on-failure)
