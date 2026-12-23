cmake_minimum_required(VERSION 3.16)

project(fsguard VERSION 0.1.0 LANGUAGES CXX
        DESCRIPTION "Deny-by-default file-system guard"
        HOMEPAGE_URL "https://github.com/johnnyjack123/fsguard")

if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
  set(FSGUARD_TOP_LEVEL ON)
else()
  set(FSGUARD_TOP_LEVEL OFF)
endif()

option(FSGUARD_BUILD_TESTS "Build the fsguard tests" ${FSGUARD_TOP_LEVEL})
option(FSGUARD_INSTALL "Generate install and export rules" ${FSGUARD_TOP_LEVEL})
option(FSGUARD_WERROR "Treat compiler warnings as errors" ${FSGUARD_TOP_LEVEL})

include(GNUInstallDirs)

add_library(fsguard
  src/guard.cpp
  src/json.cpp
  src/paths.cpp
  src/platform_posix.cpp
  src/platform_win.cpp
  src/policy.cpp
  src/sandbox.cpp
)
add_library(fsguard::fsguard ALIAS fsguard)

target_compile_features(fsguard PUBLIC cxx_std_17)
set_target_properties(fsguard PROPERTIES
  CXX_EXTENSIONS OFF
  VERSION ${PROJECT_VERSION}
  SOVERSION ${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}
  WINDOWS_EXPORT_ALL_SYMBOLS ON
  POSITION_INDEPENDENT_CODE ON)
target_include_directories(fsguard PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)

function(fsguard_warnings target)
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 /permissive- /utf-8)
    if(FSGUARD_WERROR)
      target_compile_options(${target} PRIVATE /WX)
    endif()
  else()
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    if(FSGUARD_WERROR)
      target_compile_options(${target} PRIVATE -Werror)
    endif()
  endif()
endfunction()

fsguard_warnings(fsguard)
if(WIN32)
  target_compile_definitions(fsguard PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
endif()

# GCC 8 and older keep std::filesystem in a separate library.
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
  target_link_libraries(fsguard PUBLIC stdc++fs)
endif()

if(FSGUARD_INSTALL)
  include(CMakePackageConfigHelpers)
  install(TARGETS fsguard EXPORT fsguardTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
  install(DIRECTORY include/fsguard DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
  install(EXPORT fsguardTargets
    NAMESPACE fsguard::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/fsguard)
  configure_package_config_file(cmake/fsguardConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/fsguardConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/fsguard)
  write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/fsguardConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMinorVersion)
  install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/fsguardConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/fsguardConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/fsguard)
endif()

if(FSGUARD_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
