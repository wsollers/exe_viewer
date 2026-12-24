# Decoders for compressed debug sections (SHF_COMPRESSED). Linux distributions ship nearly all of
# their separate debug files this way. Only the decoding half of each library is built.
include(FetchContent)

FetchContent_Declare(
        zlib_src
        URL      https://github.com/madler/zlib/releases/download/v1.3.1/zlib-1.3.1.tar.gz
        URL_HASH SHA256=9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
        SOURCE_SUBDIR peelf-builds-its-own-target
)
FetchContent_Declare(
        zstd_src
        URL      https://github.com/facebook/zstd/releases/download/v1.5.6/zstd-1.5.6.tar.gz
        URL_HASH SHA256=8c29e06cf42aacc1eafc4077ae2ec6c6fcb96a626157e0593d5e82a34fd403c1
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
        SOURCE_SUBDIR peelf-builds-its-own-target
)
FetchContent_MakeAvailable(zlib_src zstd_src)

file(GLOB _peelf_zstd_sources CONFIGURE_DEPENDS
        ${zstd_src_SOURCE_DIR}/lib/common/*.c
        ${zstd_src_SOURCE_DIR}/lib/decompress/*.c)

add_library(peelf_debug_compression STATIC
        ${zlib_src_SOURCE_DIR}/adler32.c
        ${zlib_src_SOURCE_DIR}/crc32.c
        ${zlib_src_SOURCE_DIR}/inffast.c
        ${zlib_src_SOURCE_DIR}/inflate.c
        ${zlib_src_SOURCE_DIR}/inftrees.c
        ${zlib_src_SOURCE_DIR}/zutil.c
        ${_peelf_zstd_sources}
)
target_include_directories(peelf_debug_compression SYSTEM PUBLIC
        ${zlib_src_SOURCE_DIR}
        ${zstd_src_SOURCE_DIR}/lib)
target_compile_definitions(peelf_debug_compression PRIVATE ZSTD_DISABLE_ASM=1)
# Hidden, so that a zlib or zstd loaded by a graphics driver or desktop library stays separate.
set_target_properties(peelf_debug_compression PROPERTIES
        POSITION_INDEPENDENT_CODE ON
        C_VISIBILITY_PRESET hidden)
if(MSVC)
        target_compile_definitions(peelf_debug_compression PRIVATE _CRT_SECURE_NO_WARNINGS)
        target_compile_options(peelf_debug_compression PRIVATE /W0 /FS)
else()
        target_compile_options(peelf_debug_compression PRIVATE -w)
endif()
