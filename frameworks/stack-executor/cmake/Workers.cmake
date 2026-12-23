# Opt-in executable libc safety.
add_library(stack_executor_workers INTERFACE)
target_link_libraries(stack_executor_workers INTERFACE stack_executor)
add_library(stack_executor_workers_errno INTERFACE)
target_link_libraries(stack_executor_workers_errno INTERFACE stack_executor)
# Refuse accidental transitive linkage of both wrapper variants.
set_property(TARGET stack_executor_workers PROPERTY INTERFACE_STACK_WORKER_LIBC_VARIANT ordinary)
set_property(TARGET stack_executor_workers_errno PROPERTY INTERFACE_STACK_WORKER_LIBC_VARIANT errno)
set_property(TARGET stack_executor_workers stack_executor_workers_errno APPEND PROPERTY
    COMPATIBLE_INTERFACE_STRING STACK_WORKER_LIBC_VARIANT)
if(BACKEND STREQUAL "caladan" OR BACKEND STREQUAL "seastar")
    enable_language(CXX)
    add_library(stack_executor_worker_libc STATIC src/worker_libc.cc)
    target_link_libraries(stack_executor_worker_libc PUBLIC stack_executor stdc++)
    target_compile_options(stack_executor_worker_libc PRIVATE -fno-builtin)
    target_link_libraries(stack_executor_workers INTERFACE stack_executor_worker_libc)
    add_library(stack_executor_worker_libc_errno STATIC src/worker_libc.cc)
    target_link_libraries(stack_executor_worker_libc_errno PUBLIC stack_executor stdc++)
    target_compile_definitions(stack_executor_worker_libc_errno PRIVATE STACK_EXEC_WORKER_ERRNO)
    target_compile_options(stack_executor_worker_libc_errno PRIVATE -fno-builtin)
    target_link_libraries(stack_executor_workers_errno INTERFACE stack_executor_worker_libc_errno)
    # What the linker wraps, in both variants and in the errno one only.
    set(worker_symbols malloc calloc realloc free posix_memalign
            strdup fopen fclose getaddrinfo freeaddrinfo
            _Znwm _Znam _ZdlPv _ZdaPv _ZdlPvm _ZdaPvm
            fflush puts fputs fwrite fputc putchar perror
            strtod strtol strtoll strtoul strtoull
            printf fprintf sprintf snprintf vsnprintf vsprintf vfprintf vprintf
            __isoc23_strtol __isoc23_strtoll __isoc23_strtoul __isoc23_strtoull
            __printf_chk __fprintf_chk __sprintf_chk __snprintf_chk
            __vfprintf_chk __vsprintf_chk __vsnprintf_chk)
    set(worker_errno_symbols __errno_location
            read write readv writev recv send recvmsg sendmsg accept accept4
            socket socketpair bind connect listen getpeername getsockname getsockopt setsockopt
            close fcntl ioctl epoll_create epoll_create1 epoll_ctl epoll_wait
            open __open_2 access opendir readdir closedir readlink unlink flock ftruncate lseek stat fstat mmap munmap
            fread fgets __read_chk __fread_chk aligned_alloc reallocarray strndup)
    # No wrapped call may become an unwrapped one: every wrapped name is also no
    # builtin. All other builtins (memcpy, strlen, ...) stay, to be inlined. A
    # compiler ignores names it doesn't know; the stdio names Clang ignores, its
    # optimizer still rewrites, but only into each other.
    # Seastar still turns off every builtin, as when its programs were measured.
    function(stack_executor_wrap target)
        if(BACKEND STREQUAL "seastar")
            target_compile_options(${target} INTERFACE -fno-builtin)
        endif()
        foreach(symbol IN LISTS ARGN)
            target_link_options(${target} INTERFACE "LINKER:--wrap=${symbol}")
            if(BACKEND STREQUAL "caladan" AND NOT symbol MATCHES "^_Z") # mangled operators are no builtin names
                target_compile_options(${target} INTERFACE "-fno-builtin-${symbol}")
            endif()
        endforeach()
    endfunction()
    stack_executor_wrap(stack_executor_workers ${worker_symbols})
    stack_executor_wrap(stack_executor_workers_errno ${worker_symbols} ${worker_errno_symbols})
    install(TARGETS stack_executor_worker_libc stack_executor_worker_libc_errno EXPORT StackExecutorTargets)
endif()
install(TARGETS stack_executor_workers stack_executor_workers_errno EXPORT StackExecutorTargets)
