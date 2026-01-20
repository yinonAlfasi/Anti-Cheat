cmake_minimum_required(VERSION 3.14)

project(MyProject VERSION 1.0 DESCRIPTION "Anti-cheat testing tool" LANGUAGES CXX)

# C++20 is required for <format>
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED True)

file(GLOB_RECURSE SOURCES "src/*.cpp")
add_executable(actt ${SOURCES})
target_include_directories(actt PRIVATE
  "${CMAKE_SOURCE_DIR}/src/"
  "${CMAKE_SOURCE_DIR}/dependencies"
)
target_link_libraries(actt PRIVATE
  "${CMAKE_SOURCE_DIR}/dependencies/yaml-cpp/lib/yaml-cpp.lib"
  shell32
)
