cmake_minimum_required(VERSION 3.24)
project(HyroGramm VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(HYROGRAMM_BUILD_APPS "Build experimental Qt client and server" ON)
option(HYROGRAMM_BUILD_TESTS "Build crypto smoke tests" ON)

add_library(HyroCrypto STATIC
    crypto/src/Byte.cpp
    crypto/src/Camellia.cpp
    crypto/src/RC6.cpp
    crypto/src/SymmetricContext.cpp
)
target_include_directories(HyroCrypto PUBLIC crypto/include)
target_compile_features(HyroCrypto PUBLIC cxx_std_20)

if(HYROGRAMM_BUILD_TESTS)
    include(CTest)
    if(BUILD_TESTING)
        add_executable(hyro_crypto_tests tests/crypto_smoke.cpp)
        target_link_libraries(hyro_crypto_tests PRIVATE HyroCrypto)
        add_test(NAME HyroCryptoSmokeTest COMMAND hyro_crypto_tests)

        add_executable(hyro_camellia_tests tests/camellia_tests.cpp)
        target_link_libraries(hyro_camellia_tests PRIVATE HyroCrypto)
        add_test(NAME HyroCamelliaTest COMMAND hyro_camellia_tests)

        add_executable(hyro_camellia_demo tools/camellia_demo.cpp)
        target_link_libraries(hyro_camellia_demo PRIVATE HyroCrypto)

        add_executable(hyro_rc6_tests tests/rc6_tests.cpp)
        target_link_libraries(hyro_rc6_tests PRIVATE HyroCrypto)
        add_test(NAME HyroRC6Test COMMAND hyro_rc6_tests)

        add_executable(hyro_rc6_demo tools/rc6_demo.cpp)
        target_link_libraries(hyro_rc6_demo PRIVATE HyroCrypto)
    endif()
endif()

if(HYROGRAMM_BUILD_APPS)
    find_package(Qt6 6.4 QUIET COMPONENTS Core Network Widgets HttpServer WebSockets Sql)
    if(Qt6_FOUND AND TARGET Qt6::HttpServer AND TARGET Qt6::Widgets)
        add_executable(HyroGrammServer server/main.cpp)
        target_link_libraries(HyroGrammServer PRIVATE
            Qt6::Core Qt6::Network Qt6::HttpServer)

        add_executable(HyroGrammClient WIN32 client/main.cpp)
        target_link_libraries(HyroGrammClient PRIVATE
            Qt6::Core Qt6::Widgets Qt6::Network)
    else()
        message(WARNING "Qt 6.4+ with Core, Network, Widgets, HttpServer, WebSockets, Sql not found. Only HyroCrypto/tests will be built. See README.md")
    endif()
endif()
