cmake_minimum_required(VERSION 3.20)
project(NexusRESetup LANGUAGES CXX RC)

set(NEXUSRE_VERSION "0.0.0" CACHE STRING "Version shown in the installer")
set(PAYLOAD "" CACHE FILEPATH "Zip of the project to embed (created by build.py)")
if(NOT EXISTS "${PAYLOAD}")
  message(FATAL_ERROR "PAYLOAD not found. Run: python installer/build.py")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")   # no VC++ redistributable needed
configure_file(setup.rc.in "${CMAKE_BINARY_DIR}/setup.rc" @ONLY)

add_executable(NexusRE-Setup WIN32 setup.cpp "${CMAKE_BINARY_DIR}/setup.rc")
target_compile_definitions(NexusRE-Setup PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN
  NEXUSRE_VERSION=L"${NEXUSRE_VERSION}")
target_compile_options(NexusRE-Setup PRIVATE /W4 /utf-8 /EHsc)
target_link_options(NexusRE-Setup PRIVATE /MANIFEST:NO)
target_link_libraries(NexusRE-Setup PRIVATE comctl32 shell32 ole32 bcrypt urlmon gdi32 user32)
