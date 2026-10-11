cmake_minimum_required(VERSION 3.20)
project(spark CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_compile_definitions(UNICODE _UNICODE)

set(SPARK_COMMON
  src/utils/str.cpp
  src/utils/url.cpp
  src/utils/crypto.cpp
  src/net/http.cpp
  src/net/multipart.cpp
  src/modules/sysinfo.cpp
  src/modules/geo.cpp
  src/modules/clipboard.cpp
  src/modules/screenshot.cpp
  src/modules/minidb.cpp
  src/modules/minijson.cpp
  src/modules/appbound.cpp
  src/modules/inject.cpp
  src/modules/fhandle.cpp
  src/modules/browser.cpp
  src/modules/gecko.cpp
  src/modules/package.cpp
  src/modules/report.cpp
  src/modules/dtoken.cpp
  src/modules/tgsteal.cpp
  src/modules/ssh.cpp
  src/modules/crypto.cpp
  src/modules/exodus.cpp
  src/modules/gaming.cpp
  src/modules/wifi.cpp
  src/modules/vpn.cpp
  src/modules/mail.cpp
  src/modules/passman.cpp
  src/modules/totp.cpp
  src/modules/corp.cpp
  src/modules/files.cpp
  src/modules/stealpass.cpp
  src/modules/rat.cpp
  src/modules/telegram.cpp
  src/modules/discord.cpp
)

add_executable(spark src/main.cpp ${SPARK_COMMON})

# DLL: rundll32 spark.dll,Run  |  rundll32 spark.dll,StealOnce
add_library(sparkdll SHARED src/dllmain.cpp src/sparkdll.def ${SPARK_COMMON})
set_target_properties(sparkdll PROPERTIES OUTPUT_NAME "spark")

target_include_directories(spark PRIVATE src)

add_library(abdec SHARED src/abdec/abdec.cpp)
target_include_directories(abdec PRIVATE src)
target_link_libraries(abdec PRIVATE ole32 oleaut32)

# DLL embebida cifrada: abdec.dll -> abdec_blob.cpp (kAbdec) via powershell
find_program(POWERSHELL_EXE powershell)
if(POWERSHELL_EXE)
  add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/abdec_blob.cpp
    COMMAND ${POWERSHELL_EXE} -NoProfile -ExecutionPolicy Bypass
            -File ${CMAKE_CURRENT_SOURCE_DIR}/tools/enc_abdec.ps1
            -In $<TARGET_FILE:abdec> -Out ${CMAKE_CURRENT_BINARY_DIR}/abdec_blob.cpp
    DEPENDS abdec ${CMAKE_CURRENT_SOURCE_DIR}/tools/enc_abdec.ps1
    COMMENT "Cifrando abdec.dll embebida"
    VERBATIM)
  target_sources(spark PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/abdec_blob.cpp)
  add_dependencies(spark abdec)
  target_sources(sparkdll PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/abdec_blob.cpp)
  add_dependencies(sparkdll abdec)
endif()

if(MSVC)
  target_compile_options(spark PRIVATE /O1 /EHsc)
  set_target_properties(spark PROPERTIES MSVC_RUNTIME_LIBRARY "MultiThreaded")
  target_compile_options(sparkdll PRIVATE /O1 /EHsc)
  set_target_properties(sparkdll PROPERTIES MSVC_RUNTIME_LIBRARY "MultiThreaded")
else()
  target_compile_options(spark PRIVATE -O2 -s)
  target_link_options(spark PRIVATE -static-libstdc++ -static-libgcc -s)
  target_compile_options(sparkdll PRIVATE -O2 -s)
  target_link_options(sparkdll PRIVATE -static-libstdc++ -static-libgcc -s)
endif()

target_link_libraries(spark PRIVATE
  winhttp gdiplus gdi32 user32 advapi32 ws2_32 iphlpapi ole32 oleaut32 crypt32 bcrypt psapi)
target_link_libraries(sparkdll PRIVATE
  winhttp gdiplus gdi32 user32 advapi32 ws2_32 iphlpapi ole32 oleaut32 crypt32 bcrypt psapi)
