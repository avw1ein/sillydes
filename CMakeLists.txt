# SPDX-License-Identifier: MIT
# Copyright (c) 1993-1994, 2026 Andy van Wezel
#
# Build:  cmake --preset default && cmake --build --preset default && ctest --preset default

cmake_minimum_required(VERSION 3.16)
project(SillyDES LANGUAGES CXX)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
  message(FATAL_ERROR "SillyDES builds for 64-bit targets only")
endif()

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(SILLYDES_WERROR "Treat compiler warnings as errors" OFF)
option(SILLYDES_BUILD_TESTS "Build the tests" ON)
option(SILLYDES_HARDEN "Compile and link with the hardening flags of STRUCTURE.md section 12" ON)
set(SILLYDES_OPT_LEVEL "2" CACHE STRING "Optimisation level (-O<level>) of the Release build; the constant-time checks run it at 0, 2 and 3")
option(SILLYDES_TIMING_TESTS "Add the statistical timing test ct_timing (takes seconds and is sensitive to a busy machine; the constant-time workflow turns it on)" OFF)
set(SILLYDES_TIMING_SCALE "1" CACHE STRING "Sample multiplier of ct_timing; 10 for the nightly run")
option(SILLYDES_STATIC "Linux: link the program statically (a static PIE: no library of the system is needed at run time). The tests that need the dynamic loader (the preloaded residue scan) are left out" OFF)
option(SILLYDES_CODESIGN "macOS: sign the program with the hardened runtime and without entitlements (STRUCTURE.md section 12)" ON)
set(SILLYDES_CODESIGN_IDENTITY "-" CACHE STRING "macOS: the codesign identity; - is an ad hoc signature, a Developer ID name signs for distribution")
option(SILLYDES_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer (GCC and Clang)" OFF)
option(SILLYDES_FUZZ "Clang on Linux: add fuzz_parsers, which feeds random bytes to the code that reads the e-mail text and the container of both formats and the phrase for a minute (libFuzzer with AddressSanitizer and UndefinedBehaviorSanitizer)" OFF)
option(SILLYDES_HW_AES "Build the AES code for the AES instructions of the CPU (AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64), which the program uses where the CPU has them; OFF builds the portable bitsliced AES only" ON)
option(SILLYDES_SHA512 "Build the SHA-512 code with the SHA-512 instructions of x86-64 and arm64, which the program uses where the CPU can run it; OFF builds the portable SHA-512 only" ON)
option(SILLYDES_SHA512_REQUIRED "Stop when the compiler cannot build the code with the SHA-512 instructions (the workflows); OFF builds the portable SHA-512 only then" OFF)
option(SILLYDES_TSAN "Build with ThreadSanitizer (GCC and Clang on Linux; not together with SILLYDES_SANITIZE), for the threads that compute the tweaks ahead: the tests run the ciphers and the program with them" OFF)
option(SILLYDES_REGENERATE_SBOX "Add the target regenerate_sbox, which rewrites src/des_sbox_ct.h" OFF)
option(SILLYDES_ANALYSIS_TOOLS "Add the target check_analysis and the test analysis_check: the measurements behind the analysis of the bare core, for format 5.2.0 (tools/core_structure.cpp, tools/core_model.cpp, tools/core_scale.cpp; ANALYSIS-5.2.0.md sections 6.2 and 12.4) and for format 5.3.0 (tools/aes_structure.cpp; ANALYSIS.md section 6.2), the target check_design: the design study of format 5.3.0 (tools/mix_*.cpp; ANALYSIS.md sections 6.2, 6.7 and 12.4), and the target check_ladder: the figures of the first attempt at a formal proof for format 5.3.0 (tools/ladder_values.cpp, tools/ladder_tables.cpp; ANALYSIS.md section 5.9)" OFF)
option(SILLYDES_GUESS_COST "Add the target guess_cost (tools/guess_cost.cpp): the time of one key guess against SillyDES in both formats and against AES-256, section 5.4 of ANALYSIS.md and of ANALYSIS-5.2.0.md. Needs x86-64 with AES-NI and the OpenSSL 3 development files of the system" OFF)
option(SILLYDES_BOOK "Add the targets book, which builds the book SillyDES.pdf from the manuscript in doc/book into book/ of the build directory (needs pandoc and LuaLaTeX), and book_check, which lists the sections of the documents that changed since the book was written (doc/README.md)" OFF)
set(SILLYDES_REGENERATE_UNICODE "" CACHE PATH
    "Directory with the Unicode data files of the pinned version (tools/fetch_ucd.sh fills it); adds the targets regenerate_unicode and check_unicode and the test unicode_check")
option(SILLYDES_BIG_ENDIAN_TEST "Test build for Linux on s390x, a big-endian CPU, under QEMU user mode (the preset s390x): the program, the unit tests and the interop test against a little-endian build only. Not a target of a release" OFF)
set(SILLYDES_INTEROP_PEER "" CACHE PATH "With SILLYDES_BIG_ENDIAN_TEST: the build directory of a little-endian build (build/ci) whose program the interop test exchanges files with")

if(SILLYDES_BIG_ENDIAN_TEST)
  include(CheckCXXSourceCompiles)
  check_cxx_source_compiles("#ifndef __s390x__\n#error not s390x\n#endif\nint main() { return 0; }" SILLYDES_TARGET_S390X)
  if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT SILLYDES_TARGET_S390X)
    message(FATAL_ERROR "SILLYDES_BIG_ENDIAN_TEST is for Linux on s390x (the preset s390x)")
  endif()
  if(NOT SILLYDES_INTEROP_PEER)
    message(FATAL_ERROR "SILLYDES_BIG_ENDIAN_TEST needs SILLYDES_INTEROP_PEER, the build directory of a little-endian build")
  endif()
  set(SILLYDES_HW_AES OFF CACHE BOOL "" FORCE)
  set(SILLYDES_SHA512 OFF CACHE BOOL "" FORCE)
endif()

# -O2 (not -O3), and no -DNDEBUG.
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  set(CMAKE_CXX_FLAGS_RELEASE "-O${SILLYDES_OPT_LEVEL}")
  add_compile_options(-Wall -Wextra)
  if(SILLYDES_WERROR)
    add_compile_options(-Werror)
  endif()
  # No DLLs to ship next to the program: the C and C++ runtimes are linked in.
  if(MINGW)
    add_link_options(-static)
  endif()
elseif(MSVC)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
  set(CMAKE_CXX_FLAGS_RELEASE "/O2 /Ob2")  # no /DNDEBUG, as on Linux
  add_compile_options(/W4 /utf-8)
  if(SILLYDES_WERROR)
    add_compile_options(/WX)
  endif()
endif()

# One platform file per OS (src/platform.h): the only code that includes OS headers.
if(WIN32)
  set(SILLYDES_PLATFORM_SOURCE src/platform_win32.cpp)
  set(SILLYDES_TEST_OS_SOURCE test/test_os_win32.cpp)
else()
  set(SILLYDES_PLATFORM_SOURCE src/platform_posix.cpp)
  set(SILLYDES_TEST_OS_SOURCE test/test_os_posix.cpp)
endif()

include(cmake/harden.cmake)

set(SILLYDES_CORE_SOURCES
  src/aes.cpp
  src/armor.cpp
  src/blake2b.cpp
  src/common.cpp
  src/container.cpp
  src/crc32.cpp
  src/des.cpp
  src/kdf.cpp
  src/keys.cpp
  ${SILLYDES_PLATFORM_SOURCE}
  src/sha512.cpp
  src/sillyaes_cipher.cpp
  src/sillydes_cipher.cpp
  src/text.cpp
  src/tweak_ring.cpp)

# The architecture of the code for the instructions of the CPU is asked of the compiler, not of
# CMAKE_SYSTEM_PROCESSOR, which names the machine of the build. A universal macOS build compiles every
# file for both architectures.
include(CheckCXXSourceCompiles)
include(CheckCXXCompilerFlag)
list(LENGTH CMAKE_OSX_ARCHITECTURES sillydes_osx_archs)
if(APPLE AND sillydes_osx_archs GREATER 1)
  set(SILLYDES_TARGET_X86_64 ON)
  set(SILLYDES_TARGET_ARM64 ON)
else()
  check_cxx_source_compiles("#if !defined(__x86_64__) && !defined(_M_X64)\n#error not x86-64\n#endif\nint main() { return 0; }" SILLYDES_TARGET_X86_64)
  check_cxx_source_compiles("#if !defined(__aarch64__) && !defined(_M_ARM64)\n#error not arm64\n#endif\nint main() { return 0; }" SILLYDES_TARGET_ARM64)
endif()

# AES with the instructions of the CPU: one file per architecture, and the compiler flag for those
# instructions on that file only, so that no other code can come to hold one. Which of the two is used
# is decided when the program runs (cpu_has_aes in the platform layer). A universal macOS build gets
# both files (each is empty for the architecture that is not its own) and the x86-64 flag for the x86-64
# half only.
if(SILLYDES_HW_AES)
  if(SILLYDES_TARGET_X86_64)
    list(APPEND SILLYDES_CORE_SOURCES src/aes_x86.cpp)
    if(APPLE)
      set_source_files_properties(src/aes_x86.cpp PROPERTIES COMPILE_OPTIONS "-Xarch_x86_64;-maes")
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
      set_source_files_properties(src/aes_x86.cpp PROPERTIES COMPILE_OPTIONS "-maes")
    endif()
  endif()
  if(SILLYDES_TARGET_ARM64)
    list(APPEND SILLYDES_CORE_SOURCES src/aes_arm.cpp)
    # Apple's compiler has the instructions in its baseline for arm64, and so has Microsoft's.
    if(NOT APPLE AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
      # The test compiles the intrinsics, not only the flag: GCC before 12 takes +aes as a flag and has
      # the AES intrinsics of arm_neon.h under +crypto, which makes a call to them an error with +aes.
      set(CMAKE_REQUIRED_FLAGS "-march=armv8-a+aes")
      check_cxx_source_compiles("#include <arm_neon.h>\nint main() { uint8x16_t x = vdupq_n_u8(1); x = vaesmcq_u8(vaeseq_u8(x, x)); x = vaesimcq_u8(vaesdq_u8(x, x)); return vgetq_lane_u8(x, 0); }" SILLYDES_MARCH_AES_COMPILES)
      unset(CMAKE_REQUIRED_FLAGS)
      if(SILLYDES_MARCH_AES_COMPILES)
        set_source_files_properties(src/aes_arm.cpp PROPERTIES COMPILE_OPTIONS "-march=armv8-a+aes")
      else()
        set_source_files_properties(src/aes_arm.cpp PROPERTIES COMPILE_OPTIONS "-march=armv8-a+crypto")
      endif()
    endif()
  endif()
  if(SILLYDES_TARGET_X86_64 OR SILLYDES_TARGET_ARM64)
    set_source_files_properties(src/aes.cpp PROPERTIES COMPILE_DEFINITIONS SILLYDES_HW_AES)
  endif()
endif()

# The SHA-512 instructions of x86-64 and arm64, by the same rules: one file per architecture, its flag on that
# file only, and the choice made when the program runs (cpu_has_sha512 in the platform layer). GCC has the
# intrinsics of x86-64 from version 14 and Clang from 17. A compiler without them builds the portable code
# only, or nothing with SILLYDES_SHA512_REQUIRED, which the workflows set, so that a release cannot come to
# lack them unseen. No Mac with an Intel CPU has the instructions, so a macOS build has the arm64 file only. A
# MinGW build has the portable code only: GCC for Windows does not align the stack for 256-bit registers (GCC
# bug 54412), and no CPU of the checks would show a crash in this code.
set(SILLYDES_HAVE_SHA512 OFF)
if(SILLYDES_SHA512)
  function(sillydes_sha512_file file code)  # the flags follow
    set(flags ${ARGN})
    string(REPLACE ";" " " CMAKE_REQUIRED_FLAGS "${flags}")
    set(var SILLYDES_HAVE_${file})
    check_cxx_source_compiles("${code}" ${var})
    if(${var})
      set(SILLYDES_CORE_SOURCES ${SILLYDES_CORE_SOURCES} src/${file}.cpp PARENT_SCOPE)
      set_source_files_properties(src/${file}.cpp PROPERTIES COMPILE_OPTIONS "${flags}")
      string(TOUPPER "SILLYDES_${file}" definition)  # SILLYDES_SHA512_X86 or SILLYDES_SHA512_ARM
      set_source_files_properties(src/sha512.cpp PROPERTIES COMPILE_DEFINITIONS ${definition})
      set(SILLYDES_HAVE_SHA512 ON PARENT_SCOPE)
    elseif(SILLYDES_SHA512_REQUIRED)
      message(FATAL_ERROR "SILLYDES_SHA512_REQUIRED: this compiler cannot build src/${file}.cpp")
    else()
      message(STATUS "This compiler has no SHA-512 instructions: portable SHA-512 only")
    endif()
  endfunction()
  if(SILLYDES_TARGET_X86_64 AND NOT APPLE AND NOT MINGW)
    set(flags -mavx2 -msha512)
    if(MSVC)
      set(flags "")
    endif()
    sillydes_sha512_file(sha512_x86 "#include <immintrin.h>
      int main() {
        __m256i x = _mm256_setzero_si256();
        x = _mm256_sha512rnds2_epi64(x, x, _mm_setzero_si128());
        x = _mm256_sha512msg2_epi64(_mm256_sha512msg1_epi64(x, _mm_setzero_si128()), x);
        return _mm_cvtsi128_si32(_mm256_castsi256_si128(x));
      }" ${flags})
  endif()
  if(SILLYDES_TARGET_ARM64)
    set(flags -march=armv8.2-a+sha3)  # the compilers have the SHA-512 instructions in the group sha3
    if(MSVC)
      set(flags "")
    elseif(APPLE)
      set(flags -Xarch_arm64 -march=armv8.2-a+sha3)
    endif()
    sillydes_sha512_file(sha512_arm "#if defined(__aarch64__) || defined(_M_ARM64)
      #include <arm_neon.h>
      int main() {
        uint64x2_t x = vdupq_n_u64(0);
        x = vsha512h2q_u64(vsha512hq_u64(x, x, x), x, x);
        x = vsha512su1q_u64(vsha512su0q_u64(x, x), x, x);
        return (int)vgetq_lane_u64(x, 0);
      }
      #else
      int main() { return 0; }
      #endif" ${flags})
  endif()
endif()

add_library(sillydes_core STATIC ${SILLYDES_CORE_SOURCES})
target_include_directories(sillydes_core PUBLIC src)
# The threads that compute tweaks ahead (src/platform.h); Windows has its own.
if(NOT WIN32)
  set(THREADS_PREFER_PTHREAD_FLAG ON)
  find_package(Threads REQUIRED)
  set(SILLYDES_THREADS Threads::Threads)
  target_link_libraries(sillydes_core PUBLIC ${SILLYDES_THREADS})
endif()

add_executable(sillydes src/main.cpp)
target_link_libraries(sillydes PRIVATE sillydes_core)
if(SILLYDES_STATIC)
  if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "SILLYDES_STATIC is for Linux (Windows builds link their runtime statically already)")
  endif()
  # Only the programs that are shipped or scanned; the test programs stay dynamic (Valgrind and the
  # preloaded scanner need the dynamic loader). CMake puts -pie after the link options, and -pie after
  # -static-pie makes a dynamic executable, so the flag goes in with the libraries, at the end.
  function(sillydes_make_static target)
    target_link_libraries(${target} PRIVATE -static-pie)
  endfunction()
  sillydes_make_static(sillydes)
endif()

if(WIN32)
  target_link_libraries(sillydes_core PUBLIC bcrypt advapi32)  # advapi32: the access control list of the process
  if(MINGW)
    target_link_options(sillydes PRIVATE -municode)  # wmain, the wide arguments
  endif()
endif()
if(APPLE AND SILLYDES_CODESIGN)
  find_program(SILLYDES_CODESIGN_TOOL codesign)
  if(NOT SILLYDES_CODESIGN_TOOL)
    message(FATAL_ERROR "codesign not found (SILLYDES_CODESIGN=OFF builds without signing)")
  endif()
  # The hardened runtime is what refuses a debugger and injected code to a process that is not
  # signed to allow it; no --entitlements, so no get-task-allow either. An ad hoc signature carries
  # the flag as well; a real identity adds the secure timestamp that notarization asks for.
  set(sillydes_sign_args --force --options runtime --sign "${SILLYDES_CODESIGN_IDENTITY}")
  if(NOT SILLYDES_CODESIGN_IDENTITY STREQUAL "-")
    list(APPEND sillydes_sign_args --timestamp)
  endif()
  add_custom_command(TARGET sillydes POST_BUILD
    COMMAND ${SILLYDES_CODESIGN_TOOL} ${sillydes_sign_args} $<TARGET_FILE:sillydes>
    COMMENT "Signing sillydes (hardened runtime)"
    VERBATIM)
endif()
install(TARGETS sillydes RUNTIME DESTINATION bin)
install(FILES README.md LICENSE LICENSE.Unicode DESTINATION share/doc/sillydes)

# Runs TOOL with ARGS and writes what it prints to a file (a shell redirection that works everywhere).
set(SILLYDES_GENERATE ${CMAKE_CURRENT_SOURCE_DIR}/cmake/generate.cmake)

if(SILLYDES_REGENERATE_SBOX)
  add_executable(gen_des_sbox EXCLUDE_FROM_ALL tools/gen_des_sbox.cpp)
  # The output is committed, so this is never part of a normal build.
  add_custom_target(regenerate_sbox
    COMMAND ${CMAKE_COMMAND} -DTOOL=$<TARGET_FILE:gen_des_sbox> -DOUT=${CMAKE_BINARY_DIR}/des_sbox_ct.h -P ${SILLYDES_GENERATE}
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${CMAKE_BINARY_DIR}/des_sbox_ct.h ${CMAKE_CURRENT_SOURCE_DIR}/src/des_sbox_ct.h
    DEPENDS gen_des_sbox
    COMMENT "Regenerating src/des_sbox_ct.h"
    VERBATIM)
endif()

# The measurements that the analysis of the bare core rests on: for format 5.2.0 ANALYSIS-5.2.0.md sections
# 6.2 and 12.4, for format 5.3.0 the structure of the AES core, ANALYSIS.md section 6.2. They test the
# analysis, not the program, so they are not part of a normal build.
if(SILLYDES_ANALYSIS_TOOLS)
  add_executable(core_structure EXCLUDE_FROM_ALL tools/core_structure.cpp)
  target_link_libraries(core_structure PRIVATE sillydes_core)
  add_executable(core_model EXCLUDE_FROM_ALL tools/core_model.cpp)
  add_executable(core_scale EXCLUDE_FROM_ALL tools/core_scale.cpp)
  add_executable(aes_structure EXCLUDE_FROM_ALL tools/aes_structure.cpp)
  target_link_libraries(aes_structure PRIVATE sillydes_core)
  add_custom_target(check_analysis
    COMMAND core_structure
    COMMAND core_model
    COMMAND core_scale
    COMMAND aes_structure
    DEPENDS core_structure core_model core_scale aes_structure
    COMMENT "Checking the structure of the cipher cores of both formats"
    VERBATIM)

  # The design study for format 5.3.0: three keyless mixings on a block of four AES words, for 2 to 10
  # layers. The words are random permutations; no AES is needed. Not part of check_analysis.
  add_executable(mix_chain EXCLUDE_FROM_ALL tools/mix_chain.cpp tools/mix_study.h)
  add_executable(mix_model EXCLUDE_FROM_ALL tools/mix_model.cpp tools/mix_study.h)
  add_executable(mix_shared EXCLUDE_FROM_ALL tools/mix_shared.cpp tools/mix_study.h)
  add_executable(mix_integral EXCLUDE_FROM_ALL tools/mix_integral.cpp tools/mix_study.h)
  add_executable(mix_linear EXCLUDE_FROM_ALL tools/mix_linear.cpp tools/mix_study.h)
  add_executable(mix_keys EXCLUDE_FROM_ALL tools/mix_keys.cpp tools/mix_study.h)
  add_custom_target(check_design
    COMMAND mix_chain
    COMMAND mix_shared
    COMMAND mix_integral
    COMMAND mix_linear
    COMMAND mix_keys
    COMMAND mix_model
    DEPENDS mix_chain mix_shared mix_integral mix_linear mix_keys mix_model
    COMMENT "Design study for format 5.3.0: the mixings between the AES layers"
    VERBATIM)

  # The figures of ANALYSIS.md section 5.9, a first attempt at a formal proof for format 5.3.0: the equal
  # values of the core at random points, and what a part of the table of the layer cipher shows of one
  # block. Scaled models again, with the core of mix_study.h. Not part of check_analysis.
  add_executable(ladder_values EXCLUDE_FROM_ALL tools/ladder_values.cpp tools/mix_study.h)
  add_executable(ladder_tables EXCLUDE_FROM_ALL tools/ladder_tables.cpp)
  add_custom_target(check_ladder
    COMMAND ladder_values
    COMMAND ladder_tables
    DEPENDS ladder_values ladder_tables
    COMMENT "The figures of the first attempt at a formal proof, ANALYSIS.md section 5.9"
    VERBATIM)
endif()

if(SILLYDES_GUESS_COST)
  if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
    message(FATAL_ERROR "SILLYDES_GUESS_COST needs x86-64 with AES-NI")
  endif()
  find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)
  add_executable(guess_cost EXCLUDE_FROM_ALL tools/guess_cost.cpp)
  target_link_libraries(guess_cost PRIVATE sillydes_core OpenSSL::Crypto)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(guess_cost PRIVATE -maes -mssse3)
  endif()
endif()

if(SILLYDES_REGENERATE_UNICODE)
  set(UCD "${SILLYDES_REGENERATE_UNICODE}")
  add_executable(gen_unicode EXCLUDE_FROM_ALL tools/gen_unicode.cpp)
  add_executable(unicode_conformance EXCLUDE_FROM_ALL test/unicode_conformance.cpp test/text_reference.cpp)
  target_include_directories(unicode_conformance PRIVATE test)
  target_link_libraries(unicode_conformance PRIVATE sillydes_core)
  set(GENERATED_TABLES ${CMAKE_BINARY_DIR}/unicode_tables.h)
  # The tables are part of the file format: regenerating them is for a new format only.
  add_custom_target(regenerate_unicode
    COMMAND ${CMAKE_COMMAND} -DTOOL=$<TARGET_FILE:gen_unicode> "-DARGS=${UCD}$<SEMICOLON>${CMAKE_CURRENT_SOURCE_DIR}/LICENSE.Unicode"
            -DOUT=${GENERATED_TABLES} -P ${SILLYDES_GENERATE}
    COMMAND ${CMAKE_COMMAND} -E copy_if_different ${GENERATED_TABLES} ${CMAKE_CURRENT_SOURCE_DIR}/src/unicode_tables.h
    COMMAND unicode_conformance ${UCD}/NormalizationTest.txt
    DEPENDS gen_unicode unicode_conformance
    COMMENT "Regenerating src/unicode_tables.h"
    VERBATIM)
  # The committed tables must be what the generator makes of the data, and must pass the conformance file.
  add_custom_target(check_unicode
    COMMAND ${CMAKE_COMMAND} -DTOOL=$<TARGET_FILE:gen_unicode> "-DARGS=${UCD}$<SEMICOLON>${CMAKE_CURRENT_SOURCE_DIR}/LICENSE.Unicode"
            -DOUT=${GENERATED_TABLES} -P ${SILLYDES_GENERATE}
    COMMAND ${CMAKE_COMMAND} -E compare_files ${GENERATED_TABLES} ${CMAKE_CURRENT_SOURCE_DIR}/src/unicode_tables.h
    COMMAND unicode_conformance ${UCD}/NormalizationTest.txt
    DEPENDS gen_unicode unicode_conformance
    COMMENT "Checking src/unicode_tables.h against the Unicode data"
    VERBATIM)
endif()

# The book: SillyDES.pdf, set from the manuscript in doc/book (doc/README.md). The release workflow
# builds it for a release, so this is never part of a normal build.
if(SILLYDES_BOOK)
  find_program(SILLYDES_BOOK_BASH bash REQUIRED)
  set(SILLYDES_BOOK_BUILD ${CMAKE_COMMAND} -E env BOOK_BUILD=${CMAKE_BINARY_DIR}/book
      ${SILLYDES_BOOK_BASH} ${CMAKE_CURRENT_SOURCE_DIR}/doc/book/build.sh)
  add_custom_target(book
    COMMAND ${SILLYDES_BOOK_BUILD} pdf
    COMMENT "Building the book"
    USES_TERMINAL
    VERBATIM)
  add_custom_target(book_check
    COMMAND ${SILLYDES_BOOK_BUILD} check
    COMMENT "Checking the book against the documents"
    USES_TERMINAL
    VERBATIM)
endif()

# CycloneDX SBOM of the binary just built; it holds the binary's hash, so it is generated, not committed.
find_program(SILLYDES_BASH bash)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT SILLYDES_BIG_ENDIAN_TEST)
  if(SILLYDES_BASH)
    add_custom_target(sbom
      COMMAND ${CMAKE_COMMAND} -DTOOL=${SILLYDES_BASH} -DCXX=${CMAKE_CXX_COMPILER}
              "-DARGS=${CMAKE_CURRENT_SOURCE_DIR}/tools/gen_sbom.sh$<SEMICOLON>$<TARGET_FILE:sillydes>"
              -DOUT=${CMAKE_BINARY_DIR}/sillydes.cdx.json -P ${SILLYDES_GENERATE}
      DEPENDS sillydes
      COMMENT "Writing sillydes.cdx.json"
      VERBATIM)
  endif()
endif()

# The fuzzer (TESTING.md section 1), independent of the other tests. It compiles the sources of the
# library itself: libFuzzer and the sanitizers need their instrumentation in every one of them.
if(SILLYDES_FUZZ)
  if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang" OR NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR CMAKE_CROSSCOMPILING)
    message(FATAL_ERROR "SILLYDES_FUZZ is for Clang on Linux (libFuzzer), not for a cross build")
  endif()
  enable_testing()
  set(FUZZ_FLAGS -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined)
  add_executable(fuzz_parsers test/fuzz_parsers.cpp ${SILLYDES_CORE_SOURCES})
  # The control: the same with a fault in it that the fuzzer must find.
  add_executable(fuzz_control test/fuzz_parsers.cpp ${SILLYDES_CORE_SOURCES})
  target_compile_definitions(fuzz_control PRIVATE SILLYDES_FUZZ_CONTROL)
  foreach(target fuzz_parsers fuzz_control)
    target_include_directories(${target} PRIVATE src)
    target_link_libraries(${target} PRIVATE ${SILLYDES_THREADS})
    target_compile_options(${target} PRIVATE ${FUZZ_FLAGS} -fno-omit-frame-pointer -U_FORTIFY_SOURCE)
    target_link_options(${target} PRIVATE ${FUZZ_FLAGS})
  endforeach()

  # The seeds: the fixtures of both formats behind the byte that chooses the case (2 is 50, case 0, and
  # so on), a phrase, and for each round trip a text in each format (5 and : are case 3, 6 and ; case 4;
  # the first of each pair is format 5.2.0). What the fuzzer finds goes to corpus/, for the next run.
  set(FUZZ_DIR ${CMAKE_BINARY_DIR}/fuzz)
  file(MAKE_DIRECTORY ${FUZZ_DIR}/seeds ${FUZZ_DIR}/corpus ${FUZZ_DIR}/control)
  file(GLOB FUZZ_FIXTURES ${CMAKE_CURRENT_SOURCE_DIR}/hello.sdes ${CMAKE_CURRENT_SOURCE_DIR}/test/format-5.2.0/*
       ${CMAKE_CURRENT_SOURCE_DIR}/test/format-5.3.0/*)
  foreach(case 2 3)
    file(WRITE ${FUZZ_DIR}/case-${case} ${case})
    foreach(fixture ${FUZZ_FIXTURES})
      file(RELATIVE_PATH name ${CMAKE_CURRENT_SOURCE_DIR} ${fixture})
      string(REPLACE "/" "-" name ${name})
      execute_process(COMMAND cat ${FUZZ_DIR}/case-${case} ${fixture} OUTPUT_FILE ${FUZZ_DIR}/seeds/${case}-${name}
                      RESULT_VARIABLE failed)
      if(failed)
        message(FATAL_ERROR "cannot write the seeds of the fuzzer")
      endif()
    endforeach()
  endforeach()
  file(WRITE ${FUZZ_DIR}/seeds/4-phrase "4a phrase of more than twenty characters")
  file(WRITE ${FUZZ_DIR}/seeds/5-text-520 "5some data for the e-mail text")
  file(WRITE ${FUZZ_DIR}/seeds/5-text-530 ":some data for the e-mail text")
  file(WRITE ${FUZZ_DIR}/seeds/6-data-520 "6some data for the container")
  file(WRITE ${FUZZ_DIR}/seeds/6-data-530 ";some data for the container")

  # -close_fd_mask=2 silences the error messages of the program, not those of the fuzzer.
  add_test(NAME fuzz_parsers COMMAND fuzz_parsers -max_len=4096 -close_fd_mask=2 -max_total_time=60
    -artifact_prefix=${FUZZ_DIR}/ ${FUZZ_DIR}/corpus ${FUZZ_DIR}/seeds)
  add_test(NAME fuzz_parsers_detects_a_fault COMMAND fuzz_control -max_len=64 -close_fd_mask=2 -max_total_time=60
    -artifact_prefix=${FUZZ_DIR}/control/)
  set_tests_properties(fuzz_parsers_detects_a_fault PROPERTIES PASS_REGULAR_EXPRESSION "heap-buffer-overflow")
endif()

if(SILLYDES_BUILD_TESTS AND SILLYDES_BIG_ENDIAN_TEST)
  # s390x (TESTING.md section 1): the unit tests, and files of both formats exchanged with a
  # little-endian build. The end-to-end test is not run: QEMU does not hold a child to an address-space
  # limit, and the residue scan reads little-endian marks.
  enable_testing()
  add_executable(test_primitives test/test_primitives.cpp test/text_reference.cpp ${SILLYDES_TEST_OS_SOURCE})
  target_link_libraries(test_primitives PRIVATE sillydes_core)
  add_test(NAME primitives COMMAND test_primitives)
  add_executable(test_e2e test/test_e2e.cpp ${SILLYDES_TEST_OS_SOURCE})
  target_link_libraries(test_e2e PRIVATE sillydes_core)
  add_test(NAME interop
    COMMAND ${CMAKE_COMMAND} -DSOURCE=${CMAKE_CURRENT_SOURCE_DIR} -DDIR=${CMAKE_BINARY_DIR}/interop
            -DSELF_E2E=$<TARGET_FILE:test_e2e> -DSELF_EXE=$<TARGET_FILE:sillydes> -DSELF_LABEL=s390x
            -DPEER_E2E=${SILLYDES_INTEROP_PEER}/test_e2e -DPEER_EXE=${SILLYDES_INTEROP_PEER}/sillydes -DPEER_LABEL=linux-x64
            -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/interop_test.cmake)
elseif(SILLYDES_BUILD_TESTS)
  enable_testing()

  add_executable(test_primitives test/test_primitives.cpp test/text_reference.cpp ${SILLYDES_TEST_OS_SOURCE})
  target_link_libraries(test_primitives PRIVATE sillydes_core)
  if(WIN32)
    target_link_libraries(test_primitives PRIVATE psapi advapi32)  # QueryWorkingSetEx: which pages are locked; advapi32: the access control list
  endif()
  if(MSVC)
    # The test blocks reuse the names msg, a, b on purpose; each block stands alone.
    target_compile_options(test_primitives PRIVATE /wd4456)
  endif()
  add_test(NAME primitives COMMAND test_primitives)
  if(SILLYDES_HARDEN)
    add_test(NAME hardening
      COMMAND ${CMAKE_COMMAND} -DBINARY=$<TARGET_FILE:sillydes> -DCOMPILER_ID=${CMAKE_CXX_COMPILER_ID}
              "-DARCHS=${CMAKE_OSX_ARCHITECTURES}" -DSIGNED=${SILLYDES_CODESIGN} -DSTATIC=${SILLYDES_STATIC}
              -DBTI=${SILLYDES_BTI} -DREADELF=${CMAKE_READELF} -DOBJDUMP=${CMAKE_OBJDUMP}
              -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/check_hardening.cmake)
  endif()
  # End-to-end tests: the real binary, on every OS the same way.
  add_executable(test_e2e test/test_e2e.cpp ${SILLYDES_TEST_OS_SOURCE})
  target_link_libraries(test_e2e PRIVATE sillydes_core)
  if(MSVC)
    target_compile_options(test_e2e PRIVATE /wd4456)
  endif()
  set(SILLYDES_E2E_ARGS $<TARGET_FILE:sillydes> ${CMAKE_CURRENT_SOURCE_DIR})
  if(SILLYDES_SANITIZE OR SILLYDES_TSAN OR CMAKE_CROSSCOMPILING)
    # The sanitizers reserve address space (a limit would stop them), and QEMU user mode, which runs
    # the programs of a cross build, does not hold its guest to the limit.
    list(APPEND SILLYDES_E2E_ARGS --no-address-limit)
  endif()
  if(NOT SILLYDES_SANITIZE AND NOT SILLYDES_TSAN)
    # The residue scan (does a secret survive in the memory of the exited process?). The scan binary is
    # the program built so that exit_process searches the memory first (SILLYDES_RESIDUE_SCAN); it works
    # on every OS. The preload library does the same to the real binary and is Linux only. Both share
    # test/residue_core.cpp. A sanitizer brings its own allocator and shadow memory: no scan there.
    add_library(sillydes_core_scan STATIC ${SILLYDES_CORE_SOURCES})
    target_include_directories(sillydes_core_scan PUBLIC src)
    target_link_libraries(sillydes_core_scan PUBLIC ${SILLYDES_THREADS})
    target_compile_definitions(sillydes_core_scan PUBLIC SILLYDES_RESIDUE_SCAN)
    add_executable(sillydes_scan src/main.cpp test/residue_core.cpp)
    target_link_libraries(sillydes_scan PRIVATE sillydes_core_scan)
    if(SILLYDES_STATIC)
      sillydes_make_static(sillydes_scan)
    endif()
    if(WIN32)
      target_link_libraries(sillydes_core_scan PUBLIC bcrypt advapi32)
      if(MINGW)
        target_link_options(sillydes_scan PRIVATE -municode)
      endif()
    endif()
    list(APPEND SILLYDES_E2E_ARGS --scan-exe $<TARGET_FILE:sillydes_scan>)
    # The preload library is shown a shell of the build machine as its control, so not in a cross build.
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT SILLYDES_STATIC AND NOT CMAKE_CROSSCOMPILING)
      add_library(residue_scan SHARED test/residue_scan.cpp test/residue_core.cpp)
      set_target_properties(residue_scan PROPERTIES PREFIX "" SUFFIX ".so" POSITION_INDEPENDENT_CODE ON)
      list(APPEND SILLYDES_E2E_ARGS --scan-lib $<TARGET_FILE:residue_scan>)
    endif()
  endif()
  add_test(NAME e2e COMMAND test_e2e ${SILLYDES_E2E_ARGS})

  # Constant-time check with Valgrind's Memcheck (ctgrind style, TESTING.md section 5); needs valgrind
  # on the machine the program is built for, so not in a cross build, and a binary without the
  # sanitizers, whose runtime Valgrind cannot run.
  find_program(SILLYDES_VALGRIND valgrind)
  include(CheckIncludeFileCXX)
  check_include_file_cxx(valgrind/memcheck.h SILLYDES_HAVE_MEMCHECK_H)
  if(SILLYDES_VALGRIND AND SILLYDES_HAVE_MEMCHECK_H AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT CMAKE_CROSSCOMPILING AND NOT SILLYDES_SANITIZE AND NOT SILLYDES_TSAN)
    add_executable(ct_valgrind test/ct_valgrind.cpp)
    target_link_libraries(ct_valgrind PRIVATE sillydes_core)
    add_test(NAME ct_valgrind COMMAND ${SILLYDES_VALGRIND} --error-exitcode=99 --exit-on-first-error=no -q $<TARGET_FILE:ct_valgrind>)
    add_test(NAME ct_valgrind_detects_a_leak COMMAND ${SILLYDES_VALGRIND} --error-exitcode=99 -q $<TARGET_FILE:ct_valgrind> --leak)
    set_tests_properties(ct_valgrind_detects_a_leak PROPERTIES WILL_FAIL TRUE)
    set_tests_properties(ct_valgrind ct_valgrind_detects_a_leak PROPERTIES LABELS constant-time)
  endif()

  if(SILLYDES_TIMING_TESTS)
    add_executable(ct_timing test/ct_timing.cpp ${SILLYDES_TEST_OS_SOURCE})
    target_link_libraries(ct_timing PRIVATE sillydes_core)
    add_test(NAME ct_timing COMMAND ct_timing ${SILLYDES_TIMING_SCALE})
    # Measures time: nothing else of this build runs beside it (ctest -j).
    set_tests_properties(ct_timing PROPERTIES LABELS constant-time RUN_SERIAL TRUE)
  endif()

  # The disassembly gate: conditional branches per function, enforced for the branch-free ones.
  if(SILLYDES_BASH AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_test(NAME ct_branches COMMAND ${SILLYDES_BASH} ${CMAKE_CURRENT_SOURCE_DIR}/tools/ct_branches.sh $<TARGET_FILE:sillydes>)
    set_tests_properties(ct_branches PROPERTIES LABELS constant-time ENVIRONMENT "OBJDUMP=${CMAKE_OBJDUMP};SHA512=${SILLYDES_HAVE_SHA512}")
  endif()

  if(SILLYDES_REGENERATE_UNICODE)
    add_test(NAME unicode_check
      COMMAND ${CMAKE_COMMAND} --build ${CMAKE_BINARY_DIR} --target check_unicode --config $<CONFIG>)
  endif()

  if(SILLYDES_ANALYSIS_TOOLS)
    add_test(NAME analysis_check
      COMMAND ${CMAKE_COMMAND} --build ${CMAKE_BINARY_DIR} --target check_analysis --config $<CONFIG>)
  endif()
endif()
