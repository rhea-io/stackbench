# Puts the recorder into an adapter's archive, and the calls of every program that links the archive through sb_io.c.
# prefix: mux (socket-mux) or lem (libevent-mux). The names are the functions sb_io.c wraps for it.
function(sb_record target prefix)
    if(prefix STREQUAL "lem")
        set(calls accept read sendmsg write)
        target_compile_definitions(${target} PRIVATE SB_LIBEVENT_MUX)
    elseif(prefix STREQUAL "mux")
        set(calls accept read readv recv send sendmsg writev)
    else()
        message(FATAL_ERROR "sb_record: unknown adapter prefix '${prefix}'")
    endif()
    set(record "${CMAKE_CURRENT_FUNCTION_LIST_DIR}")
    target_sources(${target} PRIVATE "${record}/sb_marks.c" "${record}/sb_io.c")
    target_include_directories(${target} PRIVATE "${record}")
    target_compile_definitions(${target} PRIVATE SB_RECORD)
    # The executor's archive, linked after this one, calls the worker's init and fini: take sb_io.c's
    # object, and with it the writer that the stack's own objects use, whatever the program calls.
    # A stack in a shared library (Demikernel) must find the program's writer.
    target_link_options(${target} INTERFACE
        "LINKER:--undefined=__wrap_stack_exec_backend_thread_init" "LINKER:--export-dynamic-symbol=sb_marks_*"
        "LINKER:--wrap=stack_exec_backend_thread_init" "LINKER:--wrap=stack_exec_backend_thread_fini")
    foreach(call IN LISTS calls)
        target_link_options(${target} INTERFACE "LINKER:--wrap=${prefix}_${call}")
    endforeach()
endfunction()
