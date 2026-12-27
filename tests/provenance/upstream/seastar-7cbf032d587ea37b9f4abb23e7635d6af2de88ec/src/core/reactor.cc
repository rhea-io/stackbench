    // default and the description from the same result: probing again may
    // give a different answer (e.g., creating an io_uring can fail when
    // memory is short), and then the default may not be one of the candidates.
    auto available = reactor_backend_selector::available();
    // asymmetric_io_uring needs --async-workers-cpuset, so it can't be the
    // default (it is only first if the io_uring probe failed).
    auto default_backend = std::ranges::find_if(available, [] (const reactor_backend_selector& be) {
        return be.name() != "asymmetric_io_uring";
    })->name();
    auto description = fmt::format("Internal reactor implementation ({})", available);
    for (auto&& be : available) {
        auto name = be.name();
        candidates.push_back({std::move(name), {new reactor_backend_selector(std::move(be)), deleter}, {}});
    }
    return value_type(zis, "reactor-backend", std::move(candidates), std::move(default_backend), std::move(description));
}
smp_options::smp_options(program_options::option_group* parent_group)
    : program_options::option_group(parent_group, "SMP options")
    , smp(*this, "smp", {}, "number of threads (default: one per CPU)")
    , cpuset(*this, "cpuset", {}, "CPUs to use (in cpuset(7) list format (ex: 0,1-3,7); default: all))")
    , memory(*this, "memory", std::nullopt, "memory to use, in bytes (ex: 4G) (default: all)")
    , reserve_memory(*this, "reserve-memory", {}, "memory reserved to OS (if --memory not specified)")
    , hugepages(*this, "hugepages", {}, "path to accessible hugetlbfs mount (typically /dev/hugepages/something)")
    , lock_memory(*this, "lock-memory", {}, "lock all memory (prevents swapping)")
    , thread_affinity(*this, "thread-affinity", true, "pin threads to their cpus (disable for overprovisioning)")
