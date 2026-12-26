cmake_minimum_required(VERSION 3.20)

project(MergenV2 LANGUAGES CXX)

find_package(LLVM REQUIRED CONFIG)

# Instruction decoding is delegated to Zydis behind src/decode (ADR 0002).
include(FetchContent)
set(ZYDIS_BUILD_SHARED_LIB OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
set(ZYDIS_FEATURE_FORMATTER OFF CACHE BOOL "" FORCE)
set(ZYDIS_FEATURE_ENCODER OFF CACHE BOOL "" FORCE)
FetchContent_Declare(zydis
    GIT_REPOSITORY https://github.com/zyantific/zydis.git
    GIT_TAG a2278f1d254e492f6a6b39f6cb5d1f5d515659dc # v4.1.1
)
FetchContent_MakeAvailable(zydis)

add_library(mergen_v2_core STATIC
    src/LiftService.cpp
    src/decode/Decoder.cpp
    src/ir/LlvmEmitter.cpp
    src/ir/EqualValues.cpp
    src/ir/FiniteStateThreading.cpp
    src/ir/MbaSimplification.cpp
    src/ir/PrivateSlotFolding.cpp
    src/pe/PeImage.cpp
)

target_compile_features(mergen_v2_core PUBLIC cxx_std_20)
target_include_directories(mergen_v2_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    SYSTEM PRIVATE
        ${LLVM_INCLUDE_DIRS}
)
target_compile_definitions(mergen_v2_core PRIVATE ${LLVM_DEFINITIONS})

llvm_map_components_to_libnames(mergen_v2_llvm_libraries Core Support Analysis Passes AsmParser)
target_link_libraries(mergen_v2_core PUBLIC ${mergen_v2_llvm_libraries} PRIVATE Zydis)

add_executable(mergen_v2 app/main.cpp)
target_link_libraries(mergen_v2 PRIVATE mergen_v2_core)
add_executable(mergen_v2_run_example app/RunExample.cpp)
target_include_directories(mergen_v2_run_example PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
target_link_libraries(mergen_v2_run_example PRIVATE mergen_v2_core)
target_include_directories(mergen_v2_run_example SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
target_compile_definitions(mergen_v2_run_example PRIVATE ${LLVM_DEFINITIONS})
llvm_map_components_to_libnames(mergen_v2_run_example_llvm_libraries OrcJIT AsmParser native)
target_link_libraries(mergen_v2_run_example PRIVATE ${mergen_v2_run_example_llvm_libraries})


enable_testing()

# Labels: `ctest -L fast` is the edit loop and takes seconds; `full` marks the
# suites that take longer. A run without -L covers both.
function(add_mergen_v2_test name source)
    set(target "mergen_v2_${name}_tests")
    add_executable(${target} ${source})
    target_link_libraries(${target} PRIVATE mergen_v2_core)
    add_test(NAME ${name} COMMAND ${target})
    set_tests_properties(${name} PROPERTIES LABELS fast)
endfunction()

add_mergen_v2_test(pe tests/PeImageTests.cpp)
add_mergen_v2_test(decoder tests/DecoderTests.cpp)
add_mergen_v2_test(service tests/LiftServiceTests.cpp)

# Executes lifted IR with ORC and compares it against the host CPU.
add_mergen_v2_test(semantics tests/SemanticsTests.cpp)
target_include_directories(mergen_v2_semantics_tests SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
target_compile_definitions(mergen_v2_semantics_tests PRIVATE ${LLVM_DEFINITIONS})
llvm_map_components_to_libnames(mergen_v2_jit_libraries OrcJIT AsmParser native)
target_link_libraries(mergen_v2_semantics_tests PRIVATE ${mergen_v2_jit_libraries})

# Exercises symbolic control flow through the lifted guest ABI.
add_mergen_v2_test(symbolic tests/SymbolicTests.cpp)
target_include_directories(mergen_v2_symbolic_tests SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
target_compile_definitions(mergen_v2_symbolic_tests PRIVATE ${LLVM_DEFINITIONS})
target_link_libraries(mergen_v2_symbolic_tests PRIVATE ${mergen_v2_jit_libraries})

add_mergen_v2_test(stack_precision tests/StackPrecisionTests.cpp)
target_include_directories(mergen_v2_stack_precision_tests SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
target_compile_definitions(mergen_v2_stack_precision_tests PRIVATE ${LLVM_DEFINITIONS})
target_link_libraries(mergen_v2_stack_precision_tests PRIVATE ${mergen_v2_jit_libraries})
add_mergen_v2_test(private_section tests/PrivateSectionTests.cpp)
target_include_directories(mergen_v2_private_section_tests SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
target_compile_definitions(mergen_v2_private_section_tests PRIVATE ${LLVM_DEFINITIONS})
target_link_libraries(mergen_v2_private_section_tests PRIVATE ${mergen_v2_jit_libraries})

# Small guest programs for known weak spots. Open defects are pinned with their
# current outcome; run the executable with --strict to list them as failures.
add_mergen_v2_test(weak_spots tests/WeakSpotTests.cpp)
target_include_directories(mergen_v2_weak_spots_tests SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
target_compile_definitions(mergen_v2_weak_spots_tests PRIVATE ${LLVM_DEFINITIONS})
target_link_libraries(mergen_v2_weak_spots_tests PRIVATE ${mergen_v2_jit_libraries})
set_tests_properties(weak_spots PROPERTIES TIMEOUT 300)
set_tests_properties(semantics symbolic weak_spots PROPERTIES LABELS full)

# On-demand comparison with the host CPU on random programs; see
# tests/native_fuzz.py. Guest code runs at fixed addresses from 0x140000000, so
# the executable itself is linked elsewhere.
if(WIN32)
    add_executable(mergen_v2_native_fuzz EXCLUDE_FROM_ALL tests/NativeFuzz.cpp)
    target_include_directories(mergen_v2_native_fuzz SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
    target_compile_definitions(mergen_v2_native_fuzz PRIVATE ${LLVM_DEFINITIONS})
    target_link_libraries(mergen_v2_native_fuzz PRIVATE mergen_v2_core ${mergen_v2_jit_libraries})
    target_link_options(mergen_v2_native_fuzz PRIVATE /BASE:0x7FF600000000 /STACK:0x20000000,0x4000000)
endif()

# Protected sample binaries are local-only (see .gitignore). Each suite is
# registered when its fixture directory exists; an incomplete directory still
# fails its tests rather than skipping them.
foreach(local_suite IN ITEMS vmp themida)
    if(NOT IS_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/testcases/${local_suite}")
        message(STATUS
            "MergenV2: local suite '${local_suite}' unavailable (testcases/${local_suite}/ not present)")
    endif()
endforeach()

# Flat guest VAs require fixed Windows mappings. CTest bounds execution of the
# generated code independently of the lifter's instruction/byte budgets.
if(WIN32 AND IS_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/testcases/vmp")
    add_mergen_v2_test(vmp tests/VmpTests.cpp)
    target_include_directories(mergen_v2_vmp_tests SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
    target_compile_definitions(mergen_v2_vmp_tests PRIVATE
        ${LLVM_DEFINITIONS}
        MERGEN_V2_VMP_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/testcases/vmp")
    target_link_libraries(mergen_v2_vmp_tests PRIVATE ${mergen_v2_jit_libraries})
    set_tests_properties(vmp PROPERTIES TIMEOUT 120 LABELS full)
endif()

# Lift protected samples without executing their native or generated code.
if(IS_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/testcases/themida")
    add_mergen_v2_test(themida tests/ThemidaTests.cpp)
    target_include_directories(mergen_v2_themida_tests SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
    target_compile_definitions(mergen_v2_themida_tests PRIVATE
        ${LLVM_DEFINITIONS}
        MERGEN_V2_THEMIDA_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/testcases/themida")
    set_tests_properties(themida PROPERTIES LABELS full)
endif()

add_executable(mergen_v2_cli_tests tests/CliTests.cpp)
target_link_libraries(mergen_v2_cli_tests PRIVATE mergen_v2_core)
add_dependencies(mergen_v2_cli_tests mergen_v2)

set(mergen_v2_cli_working_directory
    "${CMAKE_CURRENT_BINARY_DIR}/tests/cli")
file(MAKE_DIRECTORY "${mergen_v2_cli_working_directory}")
add_test(NAME cli
    COMMAND mergen_v2_cli_tests "$<TARGET_FILE:mergen_v2>")
set_tests_properties(cli PROPERTIES
    LABELS fast
    WORKING_DIRECTORY "${mergen_v2_cli_working_directory}")

# Launches the real CLI, checks its --json/--output-dir contract, and executes
# the published IR against expected values computed by the test. It uses its
# own scratch directory under the system temp path. Passing `--bench` after the
# executable times the same lifts on demand; no CTest asserts on time.
# `--compare-v1 <v1 lifter.exe>` runs the original lifter on the same cases.
add_executable(mergen_v2_cli_baseline_tests tests/CliBaselineTests.cpp)
target_link_libraries(mergen_v2_cli_baseline_tests PRIVATE
    mergen_v2_core ${mergen_v2_jit_libraries})
target_include_directories(mergen_v2_cli_baseline_tests SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
target_compile_definitions(mergen_v2_cli_baseline_tests PRIVATE ${LLVM_DEFINITIONS})
add_dependencies(mergen_v2_cli_baseline_tests mergen_v2)
add_test(NAME cli_baseline
    COMMAND mergen_v2_cli_baseline_tests "$<TARGET_FILE:mergen_v2>")
set_tests_properties(cli_baseline PROPERTIES TIMEOUT 300 LABELS fast)
# Build and JIT-compare the C/C++ rewrite_smoke corpus when clang-cl is
# available. NASM-only samples are not included in this test.
# cpp_mba_* samples exercise linear/nested MBA and opaque predicates at /Od.
# Their mains also compare native results with plain unsigned references;
# rewrite_smoke checks full-ABI lifted/native equivalence. deobfuscation checks
# --static --flat --live-out=rax equivalence on the same corpus and also
# requires canonical MBA arithmetic and removal of bounded VM interpretation.
# prefer_loops repeats the deobfuscation checks with --prefer-loops.
# obf_* and loop_* add flattened dispatch, opaque/MBA while conditions,
# encrypted constants, bounded do/while nests, irreducible cycles, and exits.
# vm_*_bytecode_bounded adds stack/register, encoded, handler-table, nested,
# and self-patching bytecode interpreters. Their standalone mains check
# unsigned arithmetic references, including zero and UINT_MAX.
if(WIN32)
    find_program(MERGEN_V2_CLANG_CL NAMES clang-cl
        HINTS "${LLVM_TOOLS_BINARY_DIR}" "$ENV{LLVM_DIR}/../../../bin")
    if(MERGEN_V2_CLANG_CL)
        set(rewrite_smoke_source_dir "${CMAKE_CURRENT_SOURCE_DIR}/testcases/rewrite_smoke")
        set(rewrite_smoke_binary_dir "${CMAKE_CURRENT_BINARY_DIR}/rewrite_smoke")
        file(GLOB rewrite_smoke_sources CONFIGURE_DEPENDS
            "${rewrite_smoke_source_dir}/*.c"
            "${rewrite_smoke_source_dir}/*.cpp")
        # Standalone stress programs compile alongside the smoke corpus but are
        # not native-equivalence tests: their handoffs may need a richer host.
        # Run these executables manually from build/rewrite_smoke/<sample>/;
        # each source identifies its Lift target for CLI/map-file experiments.
        file(GLOB cpp_program_sources CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/testcases/cpp_programs/*.cpp")
        list(APPEND rewrite_smoke_sources ${cpp_program_sources})
        set(rewrite_smoke_outputs)
        foreach(source IN LISTS rewrite_smoke_sources)
            get_filename_component(sample "${source}" NAME_WE)
            set(sample_dir "${rewrite_smoke_binary_dir}/${sample}")
            set(object "${sample_dir}/${sample}.obj")
            set(executable "${sample_dir}/${sample}.exe")
            set(map_file "${sample_dir}/${sample}.map")
            set(compile_flags /nologo /GS-)
            if(sample MATCHES "_jumptable")
                list(APPEND compile_flags /O2)
            else()
                list(APPEND compile_flags /Od)
            endif()
            if(source MATCHES "\\.cpp$")
                list(APPEND compile_flags /EHsc)
            endif()
            add_custom_command(
                OUTPUT "${executable}" "${map_file}"
                COMMAND "${CMAKE_COMMAND}" -E make_directory "${sample_dir}"
                COMMAND "${MERGEN_V2_CLANG_CL}" ${compile_flags} /c "/Fo${object}" "${source}"
                COMMAND "${MERGEN_V2_CLANG_CL}" /nologo "${object}"
                    /link /subsystem:console "/out:${executable}" "/map:${map_file}"
                DEPENDS "${source}"
                VERBATIM)
            list(APPEND rewrite_smoke_outputs "${executable}" "${map_file}")
            if(sample MATCHES "^cpp_mba_|^obf_opaque_mba_while$|^vm_.*_bytecode_bounded$")
                add_test(NAME "deobfuscation_native_${sample}" COMMAND "${executable}")
                set_tests_properties("deobfuscation_native_${sample}" PROPERTIES
                    TIMEOUT 20 LABELS full)
            endif()
        endforeach()

        add_custom_target(mergen_v2_rewrite_smoke_samples ALL DEPENDS ${rewrite_smoke_outputs})
        add_executable(mergen_v2_rewrite_smoke_tests tests/RewriteSmokeTests.cpp)
        target_link_libraries(mergen_v2_rewrite_smoke_tests PRIVATE
            mergen_v2_core ${mergen_v2_jit_libraries})
        target_include_directories(mergen_v2_rewrite_smoke_tests SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
        target_compile_definitions(mergen_v2_rewrite_smoke_tests PRIVATE ${LLVM_DEFINITIONS})
        add_dependencies(mergen_v2_rewrite_smoke_tests mergen_v2_rewrite_smoke_samples)
        add_test(NAME rewrite_smoke
            COMMAND mergen_v2_rewrite_smoke_tests
                "${rewrite_smoke_source_dir}" "${rewrite_smoke_binary_dir}")
        add_test(NAME deobfuscation
            COMMAND mergen_v2_rewrite_smoke_tests
                "${rewrite_smoke_source_dir}" "${rewrite_smoke_binary_dir}" --deobfuscate)
        add_test(NAME prefer_loops
            COMMAND mergen_v2_rewrite_smoke_tests
                "${rewrite_smoke_source_dir}" "${rewrite_smoke_binary_dir}" --prefer-loops)
        set_tests_properties(deobfuscation prefer_loops PROPERTIES TIMEOUT 600)
        set_tests_properties(rewrite_smoke deobfuscation prefer_loops PROPERTIES LABELS full)

        # Third-party algorithm adaptations use the same per-source PE/map
        # layout at both optimization levels, with native known-vector checks.
        set(real_world_source_dir "${CMAKE_CURRENT_SOURCE_DIR}/testcases/real_world")
        file(GLOB real_world_sources CONFIGURE_DEPENDS "${real_world_source_dir}/*.c")
        set(real_world_outputs)
        foreach(optimization IN ITEMS od o2)
            set(real_world_binary_dir "${CMAKE_CURRENT_BINARY_DIR}/real_world_${optimization}")
            foreach(source IN LISTS real_world_sources)
                get_filename_component(sample "${source}" NAME_WE)
                set(sample_dir "${real_world_binary_dir}/${sample}")
                set(object "${sample_dir}/${sample}.obj")
                set(executable "${sample_dir}/${sample}.exe")
                set(map_file "${sample_dir}/${sample}.map")
                if(optimization STREQUAL "od")
                    set(compile_flags /nologo /GS- /Od)
                else()
                    set(compile_flags /nologo /GS- /O2)
                endif()
                add_custom_command(
                    OUTPUT "${executable}" "${map_file}"
                    COMMAND "${CMAKE_COMMAND}" -E make_directory "${sample_dir}"
                    COMMAND "${MERGEN_V2_CLANG_CL}" ${compile_flags} /c "/Fo${object}" "${source}"
                    COMMAND "${MERGEN_V2_CLANG_CL}" /nologo "${object}"
                        /link /subsystem:console "/out:${executable}" "/map:${map_file}"
                    DEPENDS "${source}"
                    VERBATIM)
                list(APPEND real_world_outputs "${executable}" "${map_file}")
                # One lift test per sample, so ctest -j can spread the slow ones.
                add_test(NAME "real_world_${optimization}_${sample}" COMMAND "${executable}")
                add_test(NAME "real_world_${optimization}_${sample}_lift"
                    COMMAND mergen_v2_rewrite_smoke_tests
                        "${real_world_source_dir}" "${real_world_binary_dir}"
                        "--sample=${sample}")
                set_tests_properties(
                    "real_world_${optimization}_${sample}"
                    "real_world_${optimization}_${sample}_lift"
                    PROPERTIES LABELS full)
            endforeach()
        endforeach()
        add_custom_target(mergen_v2_real_world_samples ALL DEPENDS ${real_world_outputs})
        add_dependencies(mergen_v2_rewrite_smoke_tests mergen_v2_real_world_samples)

        # Optional genuine OLLVM builds; never download/replace a compiler as
        # part of configure. The same compiler/optimization builds the control.
        set(MERGEN_V2_OLLVM_CLANG_CL "" CACHE FILEPATH
            "Optional OLLVM17 clang-cl executable for obfuscation experiments")
        if(MERGEN_V2_OLLVM_CLANG_CL)
            set(obfuscation_source_dir "${CMAKE_CURRENT_BINARY_DIR}/obfuscation_sources")
            file(GLOB obfuscation_sources CONFIGURE_DEPENDS
                "${CMAKE_CURRENT_SOURCE_DIR}/testcases/obfuscation/*.c")
            list(APPEND obfuscation_sources
                "${real_world_source_dir}/oss_crc32.c"
                "${real_world_source_dir}/oss_xtea.c")
            foreach(source IN LISTS obfuscation_sources)
                get_filename_component(sample "${source}" NAME_WE)
                configure_file("${source}" "${obfuscation_source_dir}/${sample}.c" COPYONLY)
            endforeach()
            set(obfuscation_outputs)
            foreach(mode IN ITEMS plain sub fla bcf combined)
                set(obfuscation_binary_dir "${CMAKE_CURRENT_BINARY_DIR}/obfuscation_${mode}")
                set(obfuscation_flags /nologo /GS- /O1)
                if(mode STREQUAL "sub" OR mode STREQUAL "combined")
                    list(APPEND obfuscation_flags -mllvm -sub -mllvm -sub_loop=1)
                endif()
                if(mode STREQUAL "fla" OR mode STREQUAL "combined")
                    list(APPEND obfuscation_flags -mllvm -fla)
                endif()
                if(mode STREQUAL "bcf" OR mode STREQUAL "combined")
                    list(APPEND obfuscation_flags -mllvm -bcf
                        -mllvm -bcf_prob=100 -mllvm -bcf_loop=1)
                endif()
                foreach(source IN LISTS obfuscation_sources)
                    get_filename_component(sample "${source}" NAME_WE)
                    set(sample_dir "${obfuscation_binary_dir}/${sample}")
                    set(object "${sample_dir}/${sample}.obj")
                    set(executable "${sample_dir}/${sample}.exe")
                    set(map_file "${sample_dir}/${sample}.map")
                    add_custom_command(
                        OUTPUT "${executable}" "${map_file}"
                        COMMAND "${CMAKE_COMMAND}" -E make_directory "${sample_dir}"
                        COMMAND "${MERGEN_V2_OLLVM_CLANG_CL}" ${obfuscation_flags}
                            /c "/Fo${object}" "${source}"
                        COMMAND "${MERGEN_V2_CLANG_CL}" /nologo "${object}"
                            /link /subsystem:console "/out:${executable}" "/map:${map_file}"
                        DEPENDS "${source}"
                        VERBATIM)
                    list(APPEND obfuscation_outputs "${executable}" "${map_file}")
                    add_test(NAME "obfuscation_${mode}_${sample}" COMMAND "${executable}")
                    set_tests_properties("obfuscation_${mode}_${sample}" PROPERTIES
                        TIMEOUT 30 LABELS full WORKING_DIRECTORY "${sample_dir}")
                endforeach()
                add_test(NAME "obfuscation_${mode}"
                    COMMAND mergen_v2_rewrite_smoke_tests
                        "${obfuscation_source_dir}" "${obfuscation_binary_dir}"
                        "${CMAKE_CURRENT_BINARY_DIR}/obfuscation_plain")
                set_tests_properties("obfuscation_${mode}" PROPERTIES
                    TIMEOUT 300 LABELS full WORKING_DIRECTORY "${obfuscation_binary_dir}")
            endforeach()
            add_custom_target(mergen_v2_obfuscation_samples ALL DEPENDS ${obfuscation_outputs})
            add_dependencies(mergen_v2_rewrite_smoke_tests mergen_v2_obfuscation_samples)
        endif()

        add_executable(mergen_v2_cpp_imports_tests tests/CppImportsTests.cpp)
        target_link_libraries(mergen_v2_cpp_imports_tests PRIVATE
            mergen_v2_core ${mergen_v2_jit_libraries})
        target_include_directories(mergen_v2_cpp_imports_tests SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
        target_compile_definitions(mergen_v2_cpp_imports_tests PRIVATE ${LLVM_DEFINITIONS})
        add_dependencies(mergen_v2_cpp_imports_tests mergen_v2_rewrite_smoke_samples)
        set(cpp_imports_working_directory "${CMAKE_CURRENT_BINARY_DIR}/tests/cpp_imports")
        file(MAKE_DIRECTORY "${cpp_imports_working_directory}")
        add_test(NAME cpp_imports
            COMMAND mergen_v2_cpp_imports_tests "${rewrite_smoke_binary_dir}")
        set_tests_properties(cpp_imports PROPERTIES
            LABELS fast
            WORKING_DIRECTORY "${cpp_imports_working_directory}")
    endif()
endif()
