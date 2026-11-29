cmake_minimum_required(VERSION 3.24)
project(HyroGramm VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(HYROGRAMM_BUILD_APPS "Build Qt client and server" ON)
option(HYROGRAMM_BUILD_TESTS "Build crypto smoke tests" ON)
option(HYROGRAMM_ENABLE_RABBITMQ "Enable RabbitMQ transport in server" ON)

add_library(HyroCrypto STATIC
    crypto/src/Byte.cpp
    crypto/src/Camellia.cpp
    crypto/src/RC6.cpp
    crypto/src/SecureRandom.cpp
    crypto/src/SecureMessage.cpp
    crypto/src/KeyDerivation.cpp
    crypto/src/DiffieHellman.cpp
    crypto/src/SymmetricContext.cpp
)
target_include_directories(HyroCrypto PUBLIC crypto/include)
target_compile_features(HyroCrypto PUBLIC cxx_std_20)

# Boost.Multiprecision is header-only and used for integer arithmetic only.
# Install on MSYS2 UCRT64: pacman -S --needed mingw-w64-ucrt-x86_64-boost
include(CheckIncludeFileCXX)
check_include_file_cxx("boost/multiprecision/cpp_int.hpp" HYRO_HAS_BOOST_CPP_INT)
if(NOT HYRO_HAS_BOOST_CPP_INT)
    message(FATAL_ERROR "Boost.Multiprecision headers are required for Diffie-Hellman. On MSYS2 UCRT64 install mingw-w64-ucrt-x86_64-boost")
endif()

if(WIN32)
    target_link_libraries(HyroCrypto PRIVATE bcrypt)
endif()

if(HYROGRAMM_BUILD_TESTS)
    include(CTest)
    if(BUILD_TESTING)
        add_executable(hyro_password_kdf_tests tests/password_kdf_tests.cpp)
        target_link_libraries(hyro_password_kdf_tests PRIVATE HyroCrypto)
        add_test(NAME HyroPasswordKdfTest COMMAND hyro_password_kdf_tests)

        add_executable(hyro_parallel_progress_tests tests/parallel_progress_tests.cpp)
        target_link_libraries(hyro_parallel_progress_tests PRIVATE HyroCrypto)
        add_test(NAME HyroParallelProgressTest COMMAND hyro_parallel_progress_tests)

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

        add_executable(hyro_secure_message_tests tests/secure_message_tests.cpp)
        target_link_libraries(hyro_secure_message_tests PRIVATE HyroCrypto)
        add_test(NAME HyroSecureMessageTest COMMAND hyro_secure_message_tests)

        add_executable(hyro_secure_message_demo tools/secure_message_demo.cpp)
        target_link_libraries(hyro_secure_message_demo PRIVATE HyroCrypto)

        add_executable(hyro_diffie_hellman_tests tests/diffie_hellman_tests.cpp)
        target_link_libraries(hyro_diffie_hellman_tests PRIVATE HyroCrypto)
        add_test(NAME HyroDiffieHellmanTest COMMAND hyro_diffie_hellman_tests)

        add_executable(hyro_diffie_hellman_demo tools/diffie_hellman_demo.cpp)
        target_link_libraries(hyro_diffie_hellman_demo PRIVATE HyroCrypto)

        add_executable(hyro_room_public_keygen tools/room_public_keygen.cpp)
        target_link_libraries(hyro_room_public_keygen PRIVATE HyroCrypto)
        add_executable(hyro_room_crypto_demo tools/room_crypto_demo.cpp)
        target_link_libraries(hyro_room_crypto_demo PRIVATE HyroCrypto)
    endif()
endif()

if(HYROGRAMM_BUILD_APPS)
    find_package(Qt6 6.8 QUIET COMPONENTS Core Network Widgets HttpServer WebSockets Sql Concurrent)
    if(Qt6_FOUND AND TARGET Qt6::HttpServer AND TARGET Qt6::Widgets)
        if(HYROGRAMM_ENABLE_RABBITMQ)
            find_package(amqpcpp CONFIG REQUIRED)
        endif()
        add_executable(HyroGrammServer
            server/main.cpp
            server/src/AuthSecurity.cpp
            server/src/AuthStore.cpp
            server/src/ContactStore.cpp
            server/src/RoomStore.cpp
            server/src/RoomSessions.cpp)
        if(HYROGRAMM_ENABLE_RABBITMQ)
            target_sources(HyroGrammServer PRIVATE server/src/RabbitRelay.cpp)
            target_compile_definitions(HyroGrammServer PRIVATE HYROGRAMM_ENABLE_RABBITMQ=1 NOMINMAX)
            target_link_libraries(HyroGrammServer PRIVATE amqpcpp)
        endif()
        target_include_directories(HyroGrammServer PRIVATE server/include)
        target_compile_definitions(HyroGrammServer PRIVATE HYROGRAMM_VERSION="${PROJECT_VERSION}")
        target_link_libraries(HyroGrammServer PRIVATE
            Qt6::Core Qt6::Network Qt6::HttpServer Qt6::Sql HyroCrypto)
        configure_file(server/sql/001_auth.sql "${CMAKE_CURRENT_BINARY_DIR}/001_auth.sql" COPYONLY)
        configure_file(server/sql/002_contacts.sql "${CMAKE_CURRENT_BINARY_DIR}/002_contacts.sql" COPYONLY)
        configure_file(server/sql/003_rooms.sql "${CMAKE_CURRENT_BINARY_DIR}/003_rooms.sql" COPYONLY)
        configure_file(server/sql/004_contact_events.sql "${CMAKE_CURRENT_BINARY_DIR}/004_contact_events.sql" COPYONLY)
        if(HYROGRAMM_BUILD_TESTS AND BUILD_TESTING)
            add_executable(hyro_auth_security_tests
                server/tests/auth_security_tests.cpp
                server/src/AuthSecurity.cpp)
            target_include_directories(hyro_auth_security_tests PRIVATE server/include)
            target_link_libraries(hyro_auth_security_tests PRIVATE Qt6::Core HyroCrypto)
            add_test(NAME HyroAuthSecurityTest COMMAND hyro_auth_security_tests)

            add_executable(hyro_request_limiter_tests server/tests/request_limiter_tests.cpp)
            target_include_directories(hyro_request_limiter_tests PRIVATE server/include)
            target_link_libraries(hyro_request_limiter_tests PRIVATE Qt6::Core)
            add_test(NAME HyroRequestLimiterTest COMMAND hyro_request_limiter_tests)

            add_executable(hyro_contact_rules_tests server/tests/contact_rules_tests.cpp)
            target_include_directories(hyro_contact_rules_tests PRIVATE server/include)
            target_link_libraries(hyro_contact_rules_tests PRIVATE Qt6::Core)
            add_test(NAME HyroContactRulesTest COMMAND hyro_contact_rules_tests)

            add_executable(hyro_fragment_protocol_tests server/tests/fragment_protocol_tests.cpp)
            target_include_directories(hyro_fragment_protocol_tests PRIVATE server/include)
            target_link_libraries(hyro_fragment_protocol_tests PRIVATE Qt6::Core)
            add_test(NAME HyroFragmentProtocolTest COMMAND hyro_fragment_protocol_tests)

            add_executable(hyro_room_rules_tests
                server/tests/room_rules_tests.cpp server/src/RoomSessions.cpp)
            target_include_directories(hyro_room_rules_tests PRIVATE server/include)
            target_link_libraries(hyro_room_rules_tests PRIVATE Qt6::Core Qt6::Sql)
            add_test(NAME HyroRoomRulesTest COMMAND hyro_room_rules_tests)
        endif()

        add_executable(HyroGrammClient WIN32
            client/main.cpp
            client/src/ApiClient.cpp
            client/src/ChatCrypto.cpp
            client/src/AttachmentCodec.cpp
            client/src/LocalHistoryStore.cpp
            client/src/MainWindow.cpp
            client/resources/hyro_ui.qrc)
        set_target_properties(HyroGrammClient PROPERTIES AUTORCC ON)
        if(WIN32)
            enable_language(RC)
            configure_file(client/resources/hyrogramm.rc.in
                "${CMAKE_CURRENT_BINARY_DIR}/hyrogramm.rc" @ONLY)
            target_sources(HyroGrammClient PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/hyrogramm.rc")
            set_property(SOURCE "${CMAKE_CURRENT_BINARY_DIR}/hyrogramm.rc" APPEND PROPERTY
                OBJECT_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/client/resources/hyrogramm.ico")
        endif()
        target_include_directories(HyroGrammClient PRIVATE client/include)
        target_compile_definitions(HyroGrammClient PRIVATE NOMINMAX HYROGRAMM_VERSION="${PROJECT_VERSION}")
        target_link_libraries(HyroGrammClient PRIVATE
            Qt6::Core Qt6::Widgets Qt6::Network Qt6::Sql Qt6::Concurrent HyroCrypto)

        if(HYROGRAMM_BUILD_TESTS AND BUILD_TESTING)
            add_executable(hyro_network_endpoint_tests
                client/tests/network_endpoint_tests.cpp client/src/ApiClient.cpp)
            target_include_directories(hyro_network_endpoint_tests PRIVATE client/include)
            target_link_libraries(hyro_network_endpoint_tests PRIVATE Qt6::Core Qt6::Network)
            add_test(NAME HyroNetworkEndpointTest COMMAND hyro_network_endpoint_tests)
        endif()

        if(HYROGRAMM_BUILD_TESTS AND BUILD_TESTING)
            add_executable(hyro_chat_crypto_tests
                client/tests/chat_crypto_tests.cpp
                client/src/ChatCrypto.cpp
                client/src/AttachmentCodec.cpp)
            target_include_directories(hyro_chat_crypto_tests PRIVATE client/include)
            target_link_libraries(hyro_chat_crypto_tests PRIVATE Qt6::Core HyroCrypto)
            add_test(NAME HyroChatCryptoTest COMMAND hyro_chat_crypto_tests)

            add_executable(hyro_local_history_tests
                client/tests/local_history_tests.cpp
                client/src/LocalHistoryStore.cpp
                client/src/AttachmentCodec.cpp)
            target_include_directories(hyro_local_history_tests PRIVATE
                client/include)
            target_link_libraries(hyro_local_history_tests PRIVATE
                Qt6::Core Qt6::Sql HyroCrypto)
            add_test(NAME HyroLocalHistoryTest COMMAND hyro_local_history_tests)

            add_executable(hyro_attachment_tests
                client/tests/attachment_tests.cpp
                client/src/AttachmentCodec.cpp
                client/src/ChatCrypto.cpp
                client/src/LocalHistoryStore.cpp)
            target_include_directories(hyro_attachment_tests PRIVATE client/include)
            target_link_libraries(hyro_attachment_tests PRIVATE
                Qt6::Core Qt6::Sql HyroCrypto)
            add_test(NAME HyroAttachmentTest COMMAND hyro_attachment_tests)
        endif()
    else()
        message(WARNING "Qt 6.8+ with Core, Network, Widgets, HttpServer, WebSockets, Sql, Concurrent not found. Only HyroCrypto/tests will be built. See README.md")
    endif()
endif()
