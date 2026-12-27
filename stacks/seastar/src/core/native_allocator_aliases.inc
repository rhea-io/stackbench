
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmissing-attributes"
#endif

// Private C ABI allocator aliases: exact function entry points, no forwarding cost.
extern "C" void* sb_seastar__Znwm(size_t) __attribute__((visibility("default"), alias("_Znwm")));
extern "C" void* sb_seastar__Znam(size_t) __attribute__((visibility("default"), alias("_Znam")));
extern "C" void sb_seastar__ZdlPv(void*) noexcept __attribute__((visibility("default"), alias("_ZdlPv")));
extern "C" void sb_seastar__ZdaPv(void*) noexcept __attribute__((visibility("default"), alias("_ZdaPv")));
extern "C" void sb_seastar__ZdlPvm(void*, size_t) noexcept __attribute__((visibility("default"), alias("_ZdlPvm")));
extern "C" void sb_seastar__ZdaPvm(void*, size_t) noexcept __attribute__((visibility("default"), alias("_ZdaPvm")));
extern "C" void* sb_seastar__ZnwmSt9nothrow_t(size_t, std::nothrow_t) noexcept __attribute__((visibility("default"), alias("_ZnwmSt9nothrow_t")));
extern "C" void* sb_seastar__ZnamSt9nothrow_t(size_t, std::nothrow_t) noexcept __attribute__((visibility("default"), alias("_ZnamSt9nothrow_t")));
extern "C" void sb_seastar__ZdlPvSt9nothrow_t(void*, std::nothrow_t) noexcept __attribute__((visibility("default"), alias("_ZdlPvSt9nothrow_t")));
extern "C" void sb_seastar__ZdaPvSt9nothrow_t(void*, std::nothrow_t) noexcept __attribute__((visibility("default"), alias("_ZdaPvSt9nothrow_t")));
extern "C" void sb_seastar__ZdlPvmSt9nothrow_t(void*, size_t, std::nothrow_t) noexcept __attribute__((visibility("default"), alias("_ZdlPvmSt9nothrow_t")));
extern "C" void sb_seastar__ZdaPvmSt9nothrow_t(void*, size_t, std::nothrow_t) noexcept __attribute__((visibility("default"), alias("_ZdaPvmSt9nothrow_t")));
extern "C" void* sb_seastar__ZnwmSt11align_val_t(size_t, std::align_val_t) __attribute__((visibility("default"), alias("_ZnwmSt11align_val_t")));
extern "C" void* sb_seastar__ZnamSt11align_val_t(size_t, std::align_val_t) __attribute__((visibility("default"), alias("_ZnamSt11align_val_t")));
extern "C" void* sb_seastar__ZnwmSt11align_val_tRKSt9nothrow_t(size_t, std::align_val_t, const std::nothrow_t&) noexcept __attribute__((visibility("default"), alias("_ZnwmSt11align_val_tRKSt9nothrow_t")));
extern "C" void* sb_seastar__ZnamSt11align_val_tRKSt9nothrow_t(size_t, std::align_val_t, const std::nothrow_t&) noexcept __attribute__((visibility("default"), alias("_ZnamSt11align_val_tRKSt9nothrow_t")));
extern "C" void sb_seastar__ZdlPvSt11align_val_t(void*, std::align_val_t) noexcept __attribute__((visibility("default"), alias("_ZdlPvSt11align_val_t")));
extern "C" void sb_seastar__ZdaPvSt11align_val_t(void*, std::align_val_t) noexcept __attribute__((visibility("default"), alias("_ZdaPvSt11align_val_t")));
extern "C" void sb_seastar__ZdlPvmSt11align_val_t(void*, size_t, std::align_val_t) noexcept __attribute__((visibility("default"), alias("_ZdlPvmSt11align_val_t")));
extern "C" void sb_seastar__ZdaPvmSt11align_val_t(void*, size_t, std::align_val_t) noexcept __attribute__((visibility("default"), alias("_ZdaPvmSt11align_val_t")));
extern "C" void sb_seastar__ZdlPvSt11align_val_tRKSt9nothrow_t(void*, std::align_val_t, const std::nothrow_t&) noexcept __attribute__((visibility("default"), alias("_ZdlPvSt11align_val_tRKSt9nothrow_t")));
extern "C" void sb_seastar__ZdaPvSt11align_val_tRKSt9nothrow_t(void*, std::align_val_t, const std::nothrow_t&) noexcept __attribute__((visibility("default"), alias("_ZdaPvSt11align_val_tRKSt9nothrow_t")));

// Private native C allocator aliases, preserving exact original function types.
extern "C" __typeof__(::malloc) sb_seastar_malloc __attribute__((visibility("default"), alias("malloc")));
extern "C" __typeof__(::free) sb_seastar_free __attribute__((visibility("default"), alias("free")));
extern "C" __typeof__(::calloc) sb_seastar_calloc __attribute__((visibility("default"), alias("calloc")));
extern "C" __typeof__(::realloc) sb_seastar_realloc __attribute__((visibility("default"), alias("realloc")));
extern "C" __typeof__(::posix_memalign) sb_seastar_posix_memalign __attribute__((visibility("default"), alias("posix_memalign")));
extern "C" __typeof__(::aligned_alloc) sb_seastar_aligned_alloc __attribute__((visibility("default"), alias("aligned_alloc")));
extern "C" __typeof__(::memalign) sb_seastar_memalign __attribute__((visibility("default"), alias("memalign")));
extern "C" __typeof__(::malloc_usable_size) sb_seastar_malloc_usable_size __attribute__((visibility("default"), alias("malloc_usable_size")));
extern "C" __typeof__(::malloc_trim) sb_seastar_malloc_trim __attribute__((visibility("default"), alias("malloc_trim")));
extern "C" __typeof__(::free_sized) sb_seastar_free_sized __attribute__((visibility("default"), alias("free_sized")));
extern "C" __typeof__(::free_aligned_sized) sb_seastar_free_aligned_sized __attribute__((visibility("default"), alias("free_aligned_sized")));

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif
