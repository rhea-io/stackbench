cmake_minimum_required(VERSION 3.18)

project(nginx LANGUAGES C)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE "RelWithDebInfo")
endif()

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "This CMake build is intended for Linux only (matches stackbench targets).")
endif()

set(USE_SANITIZER "" CACHE STRING "Sanitizer: address, thread, undefined, memory, or empty for off")
option(PROFILING "Enable profiling-friendly compile flags" OFF)
option(NGINX_STRICT_WARNINGS "Treat warnings as errors (-Werror)" ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(PCRE2 REQUIRED libpcre2-8)
find_package(ZLIB REQUIRED)
find_package(evalsync CONFIG REQUIRED)
find_package(SocketMux CONFIG REQUIRED)

include(CheckCSourceCompiles)

set(CMAKE_REQUIRED_INCLUDES ${PCRE2_INCLUDE_DIRS})
set(CMAKE_REQUIRED_LIBRARIES ${PCRE2_LIBRARIES})
check_c_source_compiles(
    "#define PCRE2_CODE_UNIT_WIDTH 8
     #include <pcre2.h>
     int main(void) {
       uint32_t j = 0;
       (void) pcre2_config(PCRE2_CONFIG_JIT, &j);
       return 0;
     }"
    NGX_HAVE_PCRE_JIT
)

set(NGX_CFLAGS
    -pipe
    -Wall
    -Wpointer-arith
    -Wno-unused-parameter
    -g
)

if(CMAKE_BUILD_TYPE STREQUAL "Release")
    list(APPEND NGX_CFLAGS -O2)
elseif(CMAKE_BUILD_TYPE STREQUAL "Debug")
    list(APPEND NGX_CFLAGS -O0)
else()
    list(APPEND NGX_CFLAGS -O2)
endif()

set(NGX_LDFLAGS -Wl,-E)

if(USE_SANITIZER)
    if(USE_SANITIZER STREQUAL "address")
        list(APPEND NGX_CFLAGS -fsanitize=address -fno-sanitize-recover=all -fno-omit-frame-pointer)
        list(APPEND NGX_LDFLAGS -fsanitize=address)
    elseif(USE_SANITIZER STREQUAL "thread")
        list(APPEND NGX_CFLAGS -fsanitize=thread -fno-sanitize-recover=all -fno-omit-frame-pointer)
        list(APPEND NGX_LDFLAGS -fsanitize=thread)
    elseif(USE_SANITIZER STREQUAL "undefined")
        list(APPEND NGX_CFLAGS -fsanitize=undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
        list(APPEND NGX_LDFLAGS -fsanitize=undefined)
    elseif(USE_SANITIZER STREQUAL "memory")
        if(CMAKE_C_COMPILER_ID MATCHES "Clang")
            list(APPEND NGX_CFLAGS -fsanitize=memory -fsanitize-memory-track-origins=2 -fno-sanitize-recover=all -fno-omit-frame-pointer)
            list(APPEND NGX_LDFLAGS -fsanitize=memory)
        else()
            message(FATAL_ERROR "MemorySanitizer requires Clang")
        endif()
    else()
        message(FATAL_ERROR "USE_SANITIZER must be one of: address, thread, undefined, memory")
    endif()
    if(CMAKE_BUILD_TYPE STREQUAL "Debug")
        # Nix (and glibc) default hardening uses _FORTIFY_SOURCE with -O0, which breaks -Werror builds.
        list(APPEND NGX_CFLAGS -U_FORTIFY_SOURCE)
    endif()
endif()

set(_nginx_werror ${NGINX_STRICT_WARNINGS})
if(USE_SANITIZER)
    set(_nginx_werror OFF)
endif()
if(_nginx_werror)
    list(APPEND NGX_CFLAGS -Werror)
endif()

if(PROFILING)
    list(APPEND NGX_CFLAGS
        -fno-omit-frame-pointer
        -fno-optimize-sibling-calls
        -fno-shrink-wrap
    )
endif()

# NGX_PREFIX is baked into the binary as the default for -p (logs, temp dirs, etc.).
# Upstream auto/configure uses a single --prefix for both install layout and NGX_PREFIX
# (default /usr/local/nginx when --prefix is omitted). CMake --install still uses
# CMAKE_INSTALL_PREFIX (e.g. Nix store), so we keep that separate from NGX_PREFIX.
set(NGX_DEFAULT_PREFIX "/usr/local/nginx" CACHE PATH
    "Default NGX_PREFIX when -p is omitted (match upstream configure; writable on normal systems)")

string(REGEX REPLACE "/+$" "" _ngx_default_prefix "${NGX_DEFAULT_PREFIX}")
set(NGX_PREFIX_STR "\"${_ngx_default_prefix}/\"")

set(NGX_CONFIGURE_STR "\"CMake\"")
set(NGX_COMPILER_STR "\"${CMAKE_C_COMPILER_ID} ${CMAKE_C_COMPILER_VERSION} \"")

set(NGX_EXTRA_AUTOCONF "
#ifndef NGX_PCRE
#define NGX_PCRE 1
#endif

#ifndef NGX_PCRE2
#define NGX_PCRE2 1
#endif
")

if(NGX_HAVE_PCRE_JIT)
    string(APPEND NGX_EXTRA_AUTOCONF "
#ifndef NGX_HAVE_PCRE_JIT
#define NGX_HAVE_PCRE_JIT 1
#endif
")
else()
    string(APPEND NGX_EXTRA_AUTOCONF "
#ifndef NGX_HAVE_PCRE_JIT
#define NGX_HAVE_PCRE_JIT 0
#endif
")
endif()

string(APPEND NGX_EXTRA_AUTOCONF "
#ifndef NGX_THREADS
#define NGX_THREADS 1
#endif

#ifndef NGX_ZLIB
#define NGX_ZLIB 1
#endif

#ifndef NGX_HTTP_GZIP
#define NGX_HTTP_GZIP 1
#endif
")

configure_file(
    ${CMAKE_SOURCE_DIR}/cmake/ngx_auto_config.h.in
    ${CMAKE_BINARY_DIR}/ngx_auto_config.h
    @ONLY
)

configure_file(
    ${CMAKE_SOURCE_DIR}/cmake/ngx_auto_headers.h.in
    ${CMAKE_BINARY_DIR}/ngx_auto_headers.h
    COPYONLY
)

set(NGX_SOURCES
    cmake/ngx_modules.c
    src/core/nginx.c
    src/core/ngx_array.c
    src/core/ngx_bpf.c
    src/core/ngx_buf.c
    src/core/ngx_conf_file.c
    src/core/ngx_connection.c
    src/core/ngx_cpuinfo.c
    src/core/ngx_crc32.c
    src/core/ngx_crypt.c
    src/core/ngx_cycle.c
    src/core/ngx_evalsync.c
    src/core/ngx_file.c
    src/core/ngx_hash.c
    src/core/ngx_inet.c
    src/core/ngx_list.c
    src/core/ngx_log.c
    src/core/ngx_md5.c
    src/core/ngx_module.c
    src/core/ngx_murmurhash.c
    src/core/ngx_open_file_cache.c
    src/core/ngx_output_chain.c
    src/core/ngx_palloc.c
    src/core/ngx_parse.c
    src/core/ngx_parse_time.c
    src/core/ngx_proxy_protocol.c
    src/core/ngx_queue.c
    src/core/ngx_radix_tree.c
    src/core/ngx_rbtree.c
    src/core/ngx_regex.c
    src/core/ngx_resolver.c
    src/core/ngx_rwlock.c
    src/core/ngx_sha1.c
    src/core/ngx_shmtx.c
    src/core/ngx_slab.c
    src/core/ngx_spinlock.c
    src/core/ngx_string.c
    src/core/ngx_syslog.c
    src/core/ngx_thread_pool.c
    src/core/ngx_times.c
    src/event/modules/ngx_epoll_module.c
    src/event/ngx_event.c
    src/event/ngx_event_accept.c
    src/event/ngx_event_connect.c
    src/event/ngx_event_pipe.c
    src/event/ngx_event_posted.c
    src/event/ngx_event_timer.c
    src/event/ngx_event_udp.c
    src/http/modules/ngx_http_access_module.c
    src/http/modules/ngx_http_auth_basic_module.c
    src/http/modules/ngx_http_autoindex_module.c
    src/http/modules/ngx_http_browser_module.c
    src/http/modules/ngx_http_charset_filter_module.c
    src/http/modules/ngx_http_chunked_filter_module.c
    src/http/modules/ngx_http_empty_gif_module.c
    src/http/modules/ngx_http_fastcgi_module.c
    src/http/modules/ngx_http_geo_module.c
    src/http/modules/ngx_http_gzip_filter_module.c
    src/http/modules/ngx_http_headers_filter_module.c
    src/http/modules/ngx_http_index_module.c
    src/http/modules/ngx_http_limit_conn_module.c
    src/http/modules/ngx_http_limit_req_module.c
    src/http/modules/ngx_http_log_module.c
    src/http/modules/ngx_http_map_module.c
    src/http/modules/ngx_http_memcached_module.c
    src/http/modules/ngx_http_mirror_module.c
    src/http/modules/ngx_http_not_modified_filter_module.c
    src/http/modules/ngx_http_proxy_module.c
    src/http/modules/ngx_http_range_filter_module.c
    src/http/modules/ngx_http_referer_module.c
    src/http/modules/ngx_http_rewrite_module.c
    src/http/modules/ngx_http_scgi_module.c
    src/http/modules/ngx_http_split_clients_module.c
    src/http/modules/ngx_http_ssi_filter_module.c
    src/http/modules/ngx_http_static_module.c
    src/http/modules/ngx_http_try_files_module.c
    src/http/modules/ngx_http_upstream_hash_module.c
    src/http/modules/ngx_http_upstream_ip_hash_module.c
    src/http/modules/ngx_http_upstream_keepalive_module.c
    src/http/modules/ngx_http_upstream_least_conn_module.c
    src/http/modules/ngx_http_upstream_random_module.c
    src/http/modules/ngx_http_upstream_sticky_module.c
    src/http/modules/ngx_http_upstream_zone_module.c
    src/http/modules/ngx_http_userid_filter_module.c
    src/http/modules/ngx_http_uwsgi_module.c
    src/http/ngx_http.c
    src/http/ngx_http_copy_filter_module.c
    src/http/ngx_http_core_module.c
    src/http/ngx_http_file_cache.c
    src/http/ngx_http_header_filter_module.c
    src/http/ngx_http_parse.c
    src/http/ngx_http_postpone_filter_module.c
    src/http/ngx_http_request_body.c
    src/http/ngx_http_request.c
    src/http/ngx_http_script.c
    src/http/ngx_http_special_response.c
    src/http/ngx_http_upstream.c
    src/http/ngx_http_upstream_round_robin.c
    src/http/ngx_http_variables.c
    src/http/ngx_http_write_filter_module.c
    src/os/unix/ngx_alloc.c
    src/os/unix/ngx_channel.c
    src/os/unix/ngx_daemon.c
    src/os/unix/ngx_dlopen.c
    src/os/unix/ngx_errno.c
    src/os/unix/ngx_files.c
    src/os/unix/ngx_linux_init.c
    src/os/unix/ngx_linux_sendfile_chain.c
    src/os/unix/ngx_posix_init.c
    src/os/unix/ngx_process.c
    src/os/unix/ngx_process_cycle.c
    src/os/unix/ngx_readv_chain.c
    src/os/unix/ngx_recv.c
    src/os/unix/ngx_send.c
    src/os/unix/ngx_setaffinity.c
    src/os/unix/ngx_setproctitle.c
    src/os/unix/ngx_shmem.c
    src/os/unix/ngx_socket.c
    src/os/unix/ngx_time.c
    src/os/unix/ngx_udp_recv.c
    src/os/unix/ngx_udp_send.c
    src/os/unix/ngx_udp_sendmsg_chain.c
    src/os/unix/ngx_user.c
    src/os/unix/ngx_thread_cond.c
    src/os/unix/ngx_thread_id.c
    src/os/unix/ngx_thread_mutex.c
    src/os/unix/ngx_writev_chain.c
)

add_executable(nginx ${NGX_SOURCES})
socket_mux_configure_workers(nginx)

target_compile_options(nginx PRIVATE ${NGX_CFLAGS} ${PCRE2_CFLAGS_OTHER})
target_link_options(nginx PRIVATE ${NGX_LDFLAGS} ${PCRE2_LDFLAGS_OTHER})

target_include_directories(nginx PRIVATE
    ${CMAKE_BINARY_DIR}
    ${CMAKE_SOURCE_DIR}/src/core
    ${CMAKE_SOURCE_DIR}/src/event
    ${CMAKE_SOURCE_DIR}/src/event/modules
    ${CMAKE_SOURCE_DIR}/src/event/quic
    ${CMAKE_SOURCE_DIR}/src/os/unix
    ${CMAKE_SOURCE_DIR}/src/http
    ${CMAKE_SOURCE_DIR}/src/http/modules
    ${PCRE2_INCLUDE_DIRS}
)

target_link_libraries(nginx PRIVATE
    evalsync
    ZLIB::ZLIB
    ${PCRE2_LIBRARIES}
    crypt
    pthread
    dl
    m
)

install(TARGETS nginx RUNTIME DESTINATION bin)
install(DIRECTORY ${CMAKE_SOURCE_DIR}/conf DESTINATION share/nginx)
install(DIRECTORY ${CMAKE_SOURCE_DIR}/docs/html/ DESTINATION share/nginx/html)
