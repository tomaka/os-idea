# Compiles ANGLE, with its Vulkan backend only, for `wasm32-wasip1-threads`.
#
# ANGLE's own build system, GN, needs Chromium's build configuration and compiler. Neither supports
# WASI. Instead, this file reads the lists of source files from ANGLE's `.gni` files, and sets the
# same definitions as the `BUILD.gn` files of ANGLE do for a static library.
#
# `ANGLE_DIR` must be a copy of ANGLE prepared with `prepare.sh`.
cmake_minimum_required(VERSION 3.20)
project(angle C CXX)

set(ANGLE_DIR "" CACHE PATH "Copy of ANGLE prepared with prepare.sh")
if(NOT EXISTS "${ANGLE_DIR}/src/libGLESv2.gni")
    message(FATAL_ERROR "ANGLE_DIR must be a copy of ANGLE prepared with prepare.sh")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_EXTENSIONS OFF)

# Finds the list named `name` in a `.gni` file, and appends the C and C++ files that it contains to
# the variable `out`. Only the assignments that aren't within an `if` are taken into account.
function(append_gni_sources out gni_file prefix name)
    file(READ "${ANGLE_DIR}/${gni_file}" content)
    # Square brackets and semicolons have a special meaning in the lists of CMake.
    string(REPLACE ";" "," content "${content}")
    string(REPLACE "[" "<" content "${content}")
    string(REPLACE "]" ">" content "${content}")
    string(REGEX MATCHALL "\n${name} [+]?=[^<\"]*<[^>]*>" assignments "\n${content}")
    if(NOT assignments)
        message(FATAL_ERROR "${name} not found in ${gni_file}")
    endif()
    string(REGEX MATCHALL "\"[^\"]*[.](c|cc|cpp)\"" files "${assignments}")
    set(sources ${${out}})
    foreach(file IN LISTS files)
        string(REPLACE "\"" "" file "${file}")
        list(APPEND sources "${ANGLE_DIR}/${prefix}${file}")
    endforeach()
    set(${out} ${sources} PARENT_SCOPE)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${ANGLE_DIR}/${gni_file}")
endfunction()

foreach(name IN ITEMS
    libangle_common_sources
    libangle_common_shader_state_sources
    xxhash_sources
    libangle_image_util_sources
    libangle_gpu_info_util_sources
    libangle_gpu_info_util_vulkan_sources
    libangle_sources
    libglesv2_entry_point_sources
    libglesv2_sources
    libegl_sources
)
    append_gni_sources(sources src/libGLESv2.gni "" ${name})
endforeach()
foreach(name IN ITEMS
    angle_preprocessor_sources
    angle_translator_sources
    angle_translator_essl_symbol_table_sources
    angle_translator_glsl_base_sources
    angle_translator_glsl_and_vulkan_base_sources
    angle_translator_lib_spirv_sources
)
    append_gni_sources(sources src/compiler.gni "" ${name})
endforeach()
append_gni_sources(sources
    src/libANGLE/renderer/vulkan/vulkan_backend.gni src/libANGLE/renderer/vulkan/
    vulkan_backend_sources)

# Files that the `.gni` files only list within an `if`, or that are listed in a `BUILD.gn` file.
list(APPEND sources
    "${ANGLE_DIR}/src/common/angle_version_info.cpp"
    "${ANGLE_DIR}/src/common/backtrace_utils_noop.cpp"
    "${ANGLE_DIR}/src/common/spirv/angle_spirv_utils.cpp"
    "${ANGLE_DIR}/src/common/spirv/spirv_instruction_builder_autogen.cpp"
    "${ANGLE_DIR}/src/common/spirv/spirv_instruction_parser_autogen.cpp"
    "${ANGLE_DIR}/src/common/system_utils_wasi.cpp"
    "${ANGLE_DIR}/src/common/vulkan/libvulkan_loader.cpp"
    "${ANGLE_DIR}/src/common/vulkan/vulkan_icd.cpp"
    "${ANGLE_DIR}/src/image_util/AstcDecompressorNoOp.cpp"
    "${ANGLE_DIR}/src/libANGLE/capture/FrameCapture_mock.cpp"
    "${ANGLE_DIR}/src/libANGLE/capture/serialize_mock.cpp"
    "${ANGLE_DIR}/src/libANGLE/renderer/vulkan/null/DisplayVkNull.cpp"
    "${ANGLE_DIR}/src/libANGLE/renderer/vulkan/vk_mem_alloc_wrapper.cpp"
    "${ANGLE_DIR}/third_party/vulkan_memory_allocator/vma.cpp"
)

set(zlib_dir "${ANGLE_DIR}/third_party/zlib")
list(APPEND sources
    "${zlib_dir}/adler32.c"
    "${zlib_dir}/compress.c"
    "${zlib_dir}/cpu_features.c"
    "${zlib_dir}/crc32.c"
    "${zlib_dir}/deflate.c"
    "${zlib_dir}/inffast.c"
    "${zlib_dir}/inflate.c"
    "${zlib_dir}/inftrees.c"
    "${zlib_dir}/trees.c"
    "${zlib_dir}/uncompr.c"
    "${zlib_dir}/zutil.c"
    "${zlib_dir}/google/compression_utils_portable.cc"
)

list(REMOVE_DUPLICATES sources)
add_library(angle STATIC ${sources})

# ANGLE refuses to load programs that were cached by a different version of itself. The scripts that
# normally generate these two files hash the source code and read the Git history. The commit and the
# patch determine the source code, so hashing these two is enough.
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/COMMIT" commit LIMIT_COUNT 1)
file(MD5 "${CMAKE_CURRENT_SOURCE_DIR}/angle.patch" patch_hash)
string(MD5 program_version "${commit}${patch_hash}")
string(SUBSTRING "${commit}" 0 12 short_commit)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/COMMIT" "${CMAKE_CURRENT_SOURCE_DIR}/angle.patch")
file(CONFIGURE OUTPUT generated/ANGLEShaderProgramVersion.h CONTENT
"#define ANGLE_PROGRAM_VERSION \"@program_version@\"
#define ANGLE_PROGRAM_VERSION_HASH_SIZE 16
" @ONLY)
file(CONFIGURE OUTPUT generated/angle_commit.h CONTENT
"#define ANGLE_COMMIT_HASH \"@short_commit@\"
#define ANGLE_COMMIT_HASH_SIZE 12
#define ANGLE_COMMIT_DATE \"\"
#define ANGLE_COMMIT_POSITION 0
" @ONLY)

target_include_directories(angle PRIVATE
    "${CMAKE_CURRENT_BINARY_DIR}/generated"
    "${ANGLE_DIR}/include"
    "${ANGLE_DIR}/src"
    "${ANGLE_DIR}/src/common/base"
    "${ANGLE_DIR}/src/common/third_party/xxhash/src"
    "${ANGLE_DIR}/third_party/spirv-headers/src/include"
    "${ANGLE_DIR}/third_party/spirv-tools/src/include"
    "${ANGLE_DIR}/third_party/vulkan-headers/src/include"
    "${ANGLE_DIR}/third_party/vulkan_memory_allocator/include"
    "${zlib_dir}"
    "${zlib_dir}/google"
)

target_compile_definitions(angle PRIVATE
    ANGLE_CAPTURE_ENABLED=0
    ANGLE_ENABLE_CONTEXT_MUTEX=1
    ANGLE_ENABLE_CRC_FOR_PIPELINE_CACHE
    ANGLE_ENABLE_SHARE_CONTEXT_LOCK=1
    ANGLE_ENABLE_VULKAN
    ANGLE_OUTSIDE_WEBKIT
    ANGLE_USE_CUSTOM_VULKAN_OUTSIDE_RENDER_PASS_CMD_BUFFERS=1
    ANGLE_USE_CUSTOM_VULKAN_RENDER_PASS_CMD_BUFFERS=1
    # Redshirt programs show images through the `vulkan` interface, not through a `VkSurfaceKHR`.
    ANGLE_USE_VULKAN_NULL_DISPLAY
    ANGLE_VK_LAYERS_DIR=""
    ANGLE_VK_MOCK_ICD_JSON=""
    ANGLE_VULKAN_API_PERF_COUNTERS_MODE=0
    EGL_NO_X11
    LIBANGLE_IMPLEMENTATION

    # Static linking.
    ANGLE_EXPORT=
    ANGLE_PLATFORM_EXPORT=
    ANGLE_STATIC=1
    ANGLE_UTIL_EXPORT=
    EGLAPI=
    GL_API=
    GL_APICALL=

    # Names of dynamic libraries, which don't exist.
    ANGLE_EGL_LIBRARY_NAME="libEGL"
    ANGLE_GLESV2_LIBRARY_NAME="libGLESv2"
    ANGLE_VULKAN_SECONDARIES_EGL_LIBRARY_NAME="libEGL_vulkan_secondaries"
    ANGLE_VULKAN_SECONDARIES_GLESV2_LIBRARY_NAME="libGLESv2_vulkan_secondaries"

    VMA_DYNAMIC_VULKAN_FUNCTIONS=0
    VMA_STATIC_VULKAN_FUNCTIONS=0
    VMA_USE_STL_CONTAINERS=1
)

target_compile_options(angle PRIVATE
    -fno-strict-aliasing
    -fvisibility=hidden
    $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>
    $<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>
    $<$<COMPILE_LANGUAGE:CXX>:-fvisibility-inlines-hidden>
    -Wno-nullability-completeness
)
